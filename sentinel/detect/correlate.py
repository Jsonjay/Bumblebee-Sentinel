"""关联引擎：把同一实体的零散告警聚合成"事件单"，并识别多阶段攻击链。

单条告警往往只是噪声（一次 404、一次登录失败），但同一个 IP 连续命中
扫描 → 注入 → Webshell，就是一次完整入侵。关联层负责把这件事说清楚。
"""
from __future__ import annotations

import ipaddress
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

from ..config import Config
from ..models import Alert, Event, Incident, severity_from_score

# 标签 → ATT&CK 攻击阶段
TAG_STAGE: Dict[str, str] = {
    "扫描": "侦察", "目录扫描": "侦察", "端口扫描": "侦察", "路径枚举": "侦察",
    "敏感文件探测": "侦察", "扫描器": "侦察", "配置缺陷": "侦察",
    "SQL注入": "初始访问", "XSS": "初始访问", "命令注入": "初始访问",
    "文件包含": "初始访问", "SSRF": "初始访问", "反序列化": "初始访问",
    "漏洞利用": "初始访问",
    "执行": "执行", "可疑执行": "执行", "恶意工具": "执行", "可疑落地": "执行",
    "暴力破解": "凭据访问", "弱口令": "凭据访问", "凭据转储": "凭据访问",
    "凭据访问": "凭据访问", "账号失陷": "凭据访问",
    "Webshell": "持久化", "持久化": "持久化",
    "提权": "权限提升",
    "横向移动": "横向移动", "高危端口": "横向移动",
    "反弹Shell": "命令控制", "命令控制": "命令控制", "可疑外联": "命令控制",
    "数据外传": "数据渗出", "隧道": "数据渗出",
    "勒索软件": "影响", "影响": "影响",
    "CC攻击": "影响",
}

STAGE_ORDER = [
    "侦察", "初始访问", "执行", "凭据访问", "持久化",
    "权限提升", "横向移动", "命令控制", "数据渗出", "影响",
]


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class Correlator:
    def __init__(self, cfg: Config, on_update: Optional[Callable[[Incident, bool], None]] = None):
        self.cfg = cfg
        self.window = float(cfg.get("detect.incident_window", 600))
        self.per_tag = int(cfg.get("detect.escalate_per_tag", 8))
        self.multi_stage_bonus = int(cfg.get("detect.multi_stage_bonus", 15))
        self.recon_cap = int(cfg.get("detect.recon_cap", 75))
        self.on_update = on_update
        self._lock = threading.Lock()
        self._open: Dict[str, Incident] = {}

    # ------------------------------------------------------------------
    def ingest(self, alert: Alert, event: Optional[Event] = None) -> Optional[Incident]:
        entity = alert.entity
        if not entity or entity == "unknown":
            return None
        now = alert.ts or time.time()
        with self._lock:
            inc = self._open.get(entity)
            if inc is not None and (now - inc.last_ts) > self.window:
                inc = None
            is_new = inc is None
            if inc is None:
                inc = Incident(
                    entity=entity,
                    entity_type=self._entity_type(entity, alert.source),
                    first_ts=now,
                    last_ts=now,
                )
                self._open[entity] = inc
            inc.alerts.append(alert)
            if event is not None and event.id not in inc.event_ids:
                inc.event_ids.append(event.id)
            inc.last_ts = max(inc.last_ts, now)
            inc.first_ts = min(inc.first_ts, now)
            self._rescore(inc)
        if self.on_update:
            self.on_update(inc, is_new)
        return inc

    @staticmethod
    def _entity_type(entity: str, source: str) -> str:
        if is_ip(entity):
            return "ip"
        if source in ("host", "net"):
            return "process"
        return "user"

    def _rescore(self, inc: Incident) -> None:
        tags: Set[str] = set()
        rule_ids: Set[str] = set()
        for a in inc.alerts:
            tags.update(a.tags)
            rule_ids.add(a.rule_id)
        inc.tags = sorted(tags)
        stages = {TAG_STAGE[t] for t in tags if t in TAG_STAGE}
        inc.kill_chain = [s for s in STAGE_ORDER if s in stages]

        base = max((a.score for a in inc.alerts), default=0)
        bonus = self.per_tag * max(0, len(tags) - 1)
        if len(inc.kill_chain) >= 3:
            bonus += self.multi_stage_bonus
        score = min(100, base + bonus)
        if inc.kill_chain == ["侦察"]:
            # 纯侦察（扫描、探测）不该被抬到严重：没有实质入侵动作时封顶 75 分，
            # 避免因为命中标签多就自动封禁一个扫描器。
            score = min(score, self.recon_cap)
        inc.score = int(score)
        inc.severity = severity_from_score(inc.score)

    # ------------------------------------------------------------------
    def get(self, entity: str) -> Optional[Incident]:
        with self._lock:
            return self._open.get(entity)

    def all_open(self) -> List[Incident]:
        with self._lock:
            return list(self._open.values())

    def close(self, entity: str) -> None:
        with self._lock:
            self._open.pop(entity, None)

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {"open_incidents": len(self._open)}


__all__ = ["Correlator", "TAG_STAGE", "STAGE_ORDER", "is_ip"]
