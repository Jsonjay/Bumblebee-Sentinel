"""智能体主控：把采集 → 检测 → 关联 → 研判 → 响应串成一条流水线。

数据流：
    采集器 --event--> 总线 --> [落库] --> [规则 + 异常检测] --> [实体关联]
                                              ↓
                                     事件单(Incident)
                                              ↓ 异步，不阻塞检测
                                    [LLM / 启发式研判]
                                              ↓
                                    [处置剧本] --> 封禁/杀进程/隔离/通知
                                              ↓
                                        SSE 推给看板
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time
import traceback
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Deque, Dict, List, Optional, Tuple

from .brain import Analyst
from .bus import Bus
from .collectors import ALL as COLLECTOR_CLASSES
from .config import Config
from .detect import ALL_RULES, AnomalyDetector, Correlator, RuleEngine
from .models import Alert, Event, Incident
from .response import Firewall, Notifier, Playbook, ProcessGuard, Quarantine
from .sse import SSEHub
from .store import Store

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class Agent:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.name = str(cfg.get("agent.name", "Sentinel"))
        self.bus = Bus()
        self.store = Store(cfg.path(str(cfg.get("agent.db", "data/sentinel.db"))))
        self.sse = SSEHub()

        self.engine = RuleEngine(ALL_RULES)
        self.anomaly = AnomalyDetector(cfg)
        self.correlator = Correlator(cfg, on_update=self._on_incident)
        self.analyst = Analyst(cfg)

        self.firewall = Firewall(cfg, self.store)
        self.guard = ProcessGuard(cfg)
        self.quarantine = Quarantine(cfg)
        self.notifier = Notifier(cfg)
        self.playbook = Playbook(cfg, self.store, self.firewall, self.guard,
                                 self.quarantine, self.notifier)

        self.collectors = [cls(cfg, self.bus) for cls in COLLECTOR_CLASSES]
        self.bus.subscribe("event", self._on_event)

        self._executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="triage")
        self._recent_web: Deque[Event] = deque(maxlen=400)
        self._cur_targets: Dict[str, List[Any]] = {"pids": [], "files": []}
        self._maint: Optional[threading.Thread] = None
        self._running = False
        self.started_at = time.time()
        self.stats = {"events": 0, "alerts": 0, "incidents": 0, "triage": 0, "errors": 0}

    # ------------------------------------------------------------------ 生命周期
    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self.bus.start()
        for c in self.collectors:
            c.start()
        self._maint = threading.Thread(target=self._maintenance, name="maint", daemon=True)
        self._maint.start()

    def stop(self) -> None:
        self._running = False
        for c in self.collectors:
            c.stop()
        self.bus.stop()
        self._executor.shutdown(wait=False)

    def _maintenance(self) -> None:
        while self._running:
            time.sleep(20)
            try:
                released = self.firewall.expire_due()
                for ip in released:
                    self.sse.publish("block_released", {"ip": ip})
            except Exception:  # noqa: BLE001
                self.stats["errors"] += 1

    # ------------------------------------------------------------------ 事件入口
    def ingest(self, ev: Event) -> None:
        """同步处理一条事件（也供测试与离线分析直接调用）。"""
        self._on_event(ev)

    def _on_event(self, ev: Event) -> None:
        try:
            self.stats["events"] += 1
            self.store.save_event(ev)
            if ev.source == "web" and ev.kind == "http_request":
                self._recent_web.append(ev)

            alerts = self.engine.evaluate(ev) + self.anomaly.analyze(ev)
            if not alerts:
                return

            self._cur_targets = self._collect_targets(ev)
            for alert in alerts:
                self.stats["alerts"] += 1
                self.store.save_alert(alert)
                self._relink_entity(alert, ev)
                self.correlator.ingest(alert, ev)
                self.sse.publish("alert", alert.to_dict())
        except Exception:  # noqa: BLE001
            self.stats["errors"] += 1
            traceback.print_exc()

    # ------------------------------------------------------------------ 跨源关联
    def _collect_targets(self, ev: Event) -> Dict[str, List[Any]]:
        """从事件里提取可处置对象：进程 PID 与文件路径。"""
        targets: Dict[str, List[Any]] = {"pids": [], "files": []}
        if ev.source == "host" and ev.kind == "process_start":
            pid = ev.get("pid")
            if pid:
                targets["pids"].append((
                    int(pid), str(ev.get("process_name") or ""),
                    str(ev.get("exe") or ""), "命中高危进程特征",
                ))
        elif ev.source == "host" and ev.kind == "file_write":
            path = ev.get("path")
            if path:
                targets["files"].append((str(path), "Web 目录中落地可疑可执行脚本"))
        return targets

    def _relink_entity(self, alert: Alert, ev: Event) -> None:
        """把主机侧告警挂到攻击者 IP 上，否则 Webshell 落地会成为孤岛事件。

        - 文件落地：找最近 60 秒内往 upload 类路径写入的 Web 请求，用它的源 IP。
        - 可疑进程：命令行里出现已有事件单的 IP，就归到那个 IP。
        """
        if alert.source != "host":
            return
        if ev.kind == "file_write":
            ip = self._recent_upload_ip(ev)
            if ip:
                alert.entity = ip
        elif ev.kind == "process_start":
            cmdline = str(ev.get("cmdline") or "")
            for cand in set(IP_RE.findall(cmdline)):
                if self.correlator.get(cand) is not None:
                    alert.entity = cand
                    break

    def _recent_upload_ip(self, ev: Event, window: float = 90.0) -> Optional[str]:
        path = str(ev.get("path") or "").lower()
        dir_name = str(ev.get("dir") or "").lower().replace("\\", "/")
        best: Optional[Event] = None
        for web in reversed(self._recent_web):
            if ev.ts - web.ts > window or web.ts - ev.ts > 5:
                continue
            wpath = str(web.get("path") or "").lower()
            if str(web.get("method", "")).upper() not in ("POST", "PUT"):
                continue
            if "upload" in wpath or "upload" in dir_name or wpath == "/upload":
                if best is None or web.ts > best.ts:
                    best = web
        return str(best.get("src_ip")) if best and best.get("src_ip") else None

    # ------------------------------------------------------------------ 事件单
    def _on_incident(self, inc: Incident, is_new: bool) -> None:
        try:
            self.stats["incidents"] += 1
            self.store.save_incident(inc)
            targets = {"pids": list(self._cur_targets.get("pids", [])),
                       "files": list(self._cur_targets.get("files", []))}
            self.sse.publish("incident", inc.to_dict())
            self._executor.submit(self._triage, inc, targets)
        except Exception:  # noqa: BLE001
            self.stats["errors"] += 1
            traceback.print_exc()

    def _triage(self, inc: Incident, targets: Dict[str, List[Any]]) -> None:
        """异步研判 + 处置。不阻塞事件处理。"""
        try:
            self.stats["triage"] += 1
            evidence = self.store.get_events(inc.event_ids[-20:])
            verdict = self.analyst.analyze(inc, evidence)
            inc.verdict = verdict
            inc.analyst = str(verdict.get("analyst", "none"))
            if verdict.get("kill_chain"):
                inc.kill_chain = list(verdict["kill_chain"])
            self.store.save_incident(inc)
            self.sse.publish("verdict", {"incident": inc.to_dict()})

            actions = self.playbook.execute(inc, targets)
            for a in actions:
                self.sse.publish("action", a.to_dict())
            if actions:
                self.sse.publish("incident", inc.to_dict())
        except Exception:  # noqa: BLE001
            self.stats["errors"] += 1
            traceback.print_exc()

    # ------------------------------------------------------------------ 人工操作
    def manual_block(self, ip: str, minutes: int, reason: str) -> Dict[str, Any]:
        res = self.firewall.block(ip, minutes, reason or "人工封禁", "manual")
        self.sse.publish("action", {"action": "block_ip", "target": ip,
                                    "result": res.get("output", ""), "manual": True})
        return res

    def manual_unblock(self, ip: str) -> Dict[str, Any]:
        res = self.firewall.unblock(ip)
        self.sse.publish("block_released", {"ip": ip})
        return res

    def mark_verdict(self, inc_id: str, verdict: str, note: str = "") -> Dict[str, Any]:
        row = self.store.get_incident(inc_id)
        if not row:
            return {"ok": False, "error": "事件单不存在"}
        v = dict(row.get("verdict") or {})
        v.update({"verdict": verdict, "human_note": note,
                  "analyst": "human", "updated_at": time.time()})
        status = "false_positive" if verdict == "误报" else row.get("status", "open")
        self.store.update_incident_verdict(inc_id, v, "human", status)
        row["verdict"] = v
        row["analyst"] = "human"
        row["status"] = status
        self.sse.publish("verdict", {"incident": row})
        return {"ok": True, "incident": row}

    # ------------------------------------------------------------------ 状态
    def status(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "uptime": round(time.time() - self.started_at, 1),
            "running": self._running,
            "bus": dict(self.bus.stats),
            "store": self.store.counts(),
            "collectors": [c.status() for c in self.collectors],
            "anomaly": self.anomaly.stats(),
            "correlator": self.correlator.stats(),
            "analyst": self.analyst.status(),
            "firewall": self.firewall.status(),
            "process_guard": self.guard.status(),
            "quarantine": self.quarantine.status(),
            "notifier": self.notifier.status(),
            "playbook": self.playbook.status(),
            "sse_clients": self.sse.clients,
            "rules": len(self.engine.rules),
            **self.stats,
        }
