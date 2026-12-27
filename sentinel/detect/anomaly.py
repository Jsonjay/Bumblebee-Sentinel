"""统计异常检测：滑动窗口 + 基线偏离，给规则引擎补上"没有固定签名"的攻击。

规则引擎能抓有明确特征的载荷；这里抓行为层面的异常——速率突增、404 占比、
路径/端口枚举、撞库成功。两者互补。
"""
from __future__ import annotations

import re
import threading
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from ..config import Config
from ..models import Alert, Event

BROWSER_UA = re.compile(r"mozilla|chrome|safari|firefox|edge|opera|trident|webkit",
                        re.IGNORECASE)


class Window:
    """固定时长的滑动窗口，存放 (ts, value)。"""

    __slots__ = ("seconds", "items")

    def __init__(self, seconds: float):
        self.seconds = seconds
        self.items: Deque[Tuple[float, Any]] = deque()

    def add(self, ts: float, value: Any = 1) -> None:
        self.items.append((ts, value))
        self._prune(ts)

    def _prune(self, now: float) -> None:
        limit = now - self.seconds
        while self.items and self.items[0][0] < limit:
            self.items.popleft()

    def count(self, now: float) -> int:
        self._prune(now)
        return len(self.items)

    def distinct(self, now: float) -> Set[Any]:
        self._prune(now)
        return {v for _, v in self.items}

    def values(self, now: float) -> List[Any]:
        self._prune(now)
        return [v for _, v in self.items]


class AnomalyDetector:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.rate_threshold = int(cfg.get("detect.rate_threshold", 60))
        self.fail_threshold = int(cfg.get("detect.fail_threshold", 6))
        self.portscan_threshold = int(cfg.get("detect.portscan_threshold", 6))
        self.notfound_ratio = float(cfg.get("detect.notfound_ratio", 0.6))
        self.notfound_min = int(cfg.get("detect.notfound_min", 8))
        self.cooldown = float(cfg.get("detect.anomaly_cooldown", 45))

        self._lock = threading.Lock()
        self._win: Dict[Tuple[str, str], Window] = defaultdict(lambda: Window(60))
        self._cooldown: Dict[Tuple[str, str], float] = {}
        self._ua_counts: Dict[str, int] = defaultdict(int)
        self._total = 0

    # ------------------------------------------------------------------
    def analyze(self, ev: Event) -> List[Alert]:
        with self._lock:
            self._total += 1
            if ev.source == "web" and ev.kind == "http_request":
                return self._web(ev)
            if ev.source == "auth":
                return self._auth(ev)
            if ev.source == "net":
                return self._net(ev)
            return []

    def _w(self, key: str, entity: str, seconds: float) -> Window:
        k = (key, entity)
        w = self._win.get(k)
        if w is None or w.seconds != seconds:
            w = Window(seconds)
            self._win[k] = w
        return w

    def _cool(self, rule_id: str, entity: str, now: float) -> bool:
        """同一实体同一规则在冷却期内只报一次。"""
        k = (rule_id, entity)
        last = self._cooldown.get(k)
        if last is not None and now - last < self.cooldown:
            return False
        self._cooldown[k] = now
        return True

    def _alert(self, ev: Event, rule_id: str, name: str, score: int, tags: List[str],
               mitre: str, desc: str, evidence: str = "") -> Optional[Alert]:
        if not self._cool(rule_id, ev.entity(), ev.ts):
            return None
        return Alert(
            event_id=ev.id, rule_id=rule_id, rule_name=name, source=ev.source,
            entity=ev.entity(), severity=(
                "critical" if score >= 80 else "high" if score >= 60
                else "medium" if score >= 40 else "low"),
            score=score, ts=ev.ts, tags=tags, mitre=mitre, desc=desc, evidence=evidence,
        )

    # ------------------------------------------------------------------
    def _web(self, ev: Event) -> List[Alert]:
        ip = str(ev.get("src_ip") or "")
        if not ip:
            return []
        out: List[Alert] = []
        now = ev.ts
        status = int(ev.get("status") or 0)
        path = str(ev.get("path") or "")

        rate = self._w("web_rate", ip, 60)
        rate.add(now)
        n = rate.count(now)
        if n >= self.rate_threshold:
            a = self._alert(
                ev, "ANO-001", "请求速率异常", 46, ["CC攻击", "扫描"], "T1499",
                f"1 分钟内来自同一 IP 的请求数达到 {n} 次，超过阈值 {self.rate_threshold}",
                f"rate={n}/min",
            )
            if a:
                out.append(a)

        nf = self._w("web_status", ip, 120)
        nf.add(now, status)
        vals = nf.values(now)
        if len(vals) >= self.notfound_min:
            notfound = sum(1 for v in vals if v in (404, 403, 401))
            ratio = notfound / len(vals)
            if ratio >= self.notfound_ratio:
                a = self._alert(
                    ev, "ANO-002", "目录枚举行为", 58, ["目录扫描", "扫描"], "T1595.003",
                    f"近 2 分钟 {len(vals)} 次请求中 {notfound} 次为 4xx，占比 {ratio:.0%}",
                    f"4xx_ratio={ratio:.2f}",
                )
                if a:
                    out.append(a)

        paths = self._w("web_path", ip, 60)
        paths.add(now, path)
        distinct = len(paths.distinct(now))
        if distinct >= max(15, self.portscan_threshold * 3):
            a = self._alert(
                ev, "ANO-003", "路径枚举", 50, ["目录扫描", "扫描"], "T1595.003",
                f"1 分钟内访问 {distinct} 个不同路径，呈现枚举特征",
                f"distinct_paths={distinct}",
            )
            if a:
                out.append(a)

        ua = str(ev.get("ua") or "")
        if ua:
            self._ua_counts[ua] += 1
            if (self._ua_counts[ua] == 1 and self._total > 150
                    and ua != "-" and not BROWSER_UA.search(ua)):
                a = self._alert(
                    ev, "ANO-004", "罕见 User-Agent", 20, ["异常行为"], "T1071",
                    "出现此前未观测到、且不属于常见浏览器的 User-Agent",
                    ua[:120],
                )
                if a:
                    out.append(a)
        return out

    # ------------------------------------------------------------------
    def _auth(self, ev: Event) -> List[Alert]:
        out: List[Alert] = []
        now = ev.ts
        ip = str(ev.get("src_ip") or "")
        user = str(ev.get("user") or "")
        if ev.kind == "login_fail" and ip:
            fails = self._w("auth_fail", ip, 300)
            fails.add(now)
            n = fails.count(now)
            if n >= self.fail_threshold:
                a = self._alert(
                    ev, "ANO-005", "暴力破解", 68, ["暴力破解", "凭据访问"], "T1110",
                    f"5 分钟内同一 IP 登录失败 {n} 次，超过阈值 {self.fail_threshold}",
                    f"fails={n}",
                )
                if a:
                    out.append(a)
            if user:
                ufail = self._w("auth_fail_user", user, 300)
                ufail.add(now, ip)
                ips = ufail.distinct(now)
                if len(ips) >= 4:
                    a = self._alert(
                        ev, "ANO-006", "分布式撞库", 72, ["暴力破解", "凭据访问"], "T1110.004",
                        f"账号 {user} 在 5 分钟内被 {len(ips)} 个不同 IP 尝试登录",
                        f"distinct_ips={len(ips)}",
                    )
                    if a:
                        out.append(a)
        elif ev.kind == "login_ok" and ip:
            fails = self._w("auth_fail", ip, 300)
            n = fails.count(now)
            if n >= self.fail_threshold:
                a = self._alert(
                    ev, "ANO-007", "疑似撞库成功", 86, ["账号失陷", "凭据访问"], "T1078",
                    f"该 IP 在多次失败（{n} 次）后登录成功，高度疑似凭据被攻破",
                    f"fails_before_success={n}",
                )
                if a:
                    out.append(a)
        return out

    # ------------------------------------------------------------------
    def _net(self, ev: Event) -> List[Alert]:
        out: List[Alert] = []
        now = ev.ts
        ip = str(ev.get("src_ip") or "")
        if not ip:
            return out
        try:
            port = int(ev.get("dst_port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not port:
            return out
        if ev.kind == "conn" and str(ev.get("direction")) != "inbound":
            return out
        span = 60 if ev.kind == "conn" else 120
        ports = self._w("net_ports", ip, span)
        ports.add(now, port)
        distinct = len(ports.distinct(now))
        if distinct >= self.portscan_threshold:
            a = self._alert(
                ev, "ANO-008", "端口扫描", 64, ["端口扫描", "扫描"], "T1046",
                f"{int(span)} 秒内同一来源触达 {distinct} 个不同端口，呈现扫描特征",
                f"distinct_ports={distinct}",
            )
            if a:
                out.append(a)
        return out

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "windows": len(self._win),
                "ua_seen": len(self._ua_counts),
                "events_seen": self._total,
            }
