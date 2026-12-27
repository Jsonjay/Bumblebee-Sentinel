"""统一数据模型：事件 / 告警 / 事件单 / 处置动作。"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_LABEL = {
    "info": "信息",
    "low": "低危",
    "medium": "中危",
    "high": "高危",
    "critical": "严重",
}


def severity_from_score(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def max_severity(*sevs: str) -> str:
    best = "info"
    for s in sevs:
        if SEVERITY_ORDER.get(s, 0) > SEVERITY_ORDER.get(best, 0):
            best = s
    return best


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


@dataclass
class Event:
    """采集器产出的归一化原始事件。fields 内是扁平的小写键名字典。"""

    source: str  # web | host | auth | net
    kind: str  # http_request | process_start | file_write | login_fail | conn | packet
    fields: Dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: new_id("ev_"))

    def get(self, key: str, default: Any = None) -> Any:
        return self.fields.get(key, default)

    def text(self, *keys: str) -> str:
        """把若干字段拼成一个小写文本，供规则做一次性正则匹配。"""
        parts = []
        for k in keys:
            v = self.fields.get(k)
            if v is None:
                continue
            parts.append(str(v))
        return " ".join(parts).lower()

    def entity(self) -> str:
        """事件归属实体：优先显式指定的 entity，其次源 IP，再次进程/用户。"""
        explicit = self.fields.get("entity")
        if explicit:
            return str(explicit)
        for k in ("src_ip", "remote_ip", "user", "process_name", "exe"):
            v = self.fields.get(k)
            if v:
                return str(v)
        return "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "source": self.source,
            "kind": self.kind,
            "fields": self.fields,
        }


@dataclass
class Alert:
    """规则或异常检测命中产生的一条告警。"""

    event_id: str
    rule_id: str
    rule_name: str
    source: str
    entity: str
    severity: str
    score: int
    ts: float
    tags: List[str] = field(default_factory=list)
    mitre: str = ""
    desc: str = ""
    evidence: str = ""
    id: str = field(default_factory=lambda: new_id("al_"))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "event_id": self.event_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "source": self.source,
            "entity": self.entity,
            "severity": self.severity,
            "score": self.score,
            "ts": self.ts,
            "tags": self.tags,
            "mitre": self.mitre,
            "desc": self.desc,
            "evidence": self.evidence,
        }


@dataclass
class Incident:
    """按实体聚合后的事件单：一次攻击活动。"""

    entity: str
    entity_type: str  # ip | process | user
    alerts: List[Alert] = field(default_factory=list)
    event_ids: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    kill_chain: List[str] = field(default_factory=list)
    score: int = 0
    severity: str = "low"
    first_ts: float = field(default_factory=time.time)
    last_ts: float = field(default_factory=time.time)
    status: str = "open"  # open | contained | closed | false_positive
    verdict: Dict[str, Any] = field(default_factory=dict)
    analyst: str = "none"  # llm | heuristic | none | human
    id: str = field(default_factory=lambda: new_id("inc_"))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "entity": self.entity,
            "entity_type": self.entity_type,
            "score": self.score,
            "severity": self.severity,
            "status": self.status,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "tags": self.tags,
            "kill_chain": self.kill_chain,
            "analyst": self.analyst,
            "verdict": self.verdict,
            "alert_count": len(self.alerts),
            "event_count": len(self.event_ids),
            "rule_ids": sorted({a.rule_id for a in self.alerts}),
        }


@dataclass
class Action:
    """一次响应动作的审计记录。"""

    incident_id: str
    action: str  # block_ip | kill_process | quarantine | notify
    target: str
    detail: str = ""
    dry_run: bool = True
    ok: bool = True
    result: str = ""
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: new_id("act_"))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "action": self.action,
            "target": self.target,
            "detail": self.detail,
            "dry_run": self.dry_run,
            "ok": self.ok,
            "result": self.result,
            "ts": self.ts,
        }
