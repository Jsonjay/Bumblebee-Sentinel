"""声明式签名规则引擎。

规则形如：
    Rule(id="WEB-001", name="SQL 注入", source="web", score=78,
         fields={"any": [r"union\\s+select", r"'\\s*or\\s+1=1"]},
         tags=["SQL注入", "漏洞利用"], mitre="T1190")

匹配语义：fields 里每个字段都必须命中（AND），同一字段内任一正则命中即可（OR）。
字段名写 "any" 表示把事件所有字符串字段拼起来一起匹配。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ..models import Alert, Event


@dataclass
class Rule:
    id: str
    name: str
    source: str
    score: int
    fields: Dict[str, List[str]] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    mitre: str = ""
    desc: str = ""
    kinds: List[str] = field(default_factory=list)
    severity: str = ""
    cond: Optional[Callable[[Event], bool]] = None
    _compiled: Dict[str, List[re.Pattern]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._compiled = {
            k: [re.compile(p, re.IGNORECASE) for p in patterns]
            for k, patterns in self.fields.items()
        }
        if not self.severity:
            self.severity = (
                "critical" if self.score >= 80 else
                "high" if self.score >= 60 else
                "medium" if self.score >= 40 else "low"
            )

    def matches(self, ev: Event) -> bool:
        if self.source != "*" and ev.source != self.source:
            return False
        if self.kinds and ev.kind not in self.kinds:
            return False
        for key, patterns in self._compiled.items():
            text = self._text(ev, key)
            if text is None:
                return False
            if not any(p.search(text) for p in patterns):
                return False
        if self.cond is not None and not self.cond(ev):
            return False
        return True

    @staticmethod
    def _text(ev: Event, key: str) -> Optional[str]:
        if key == "any":
            parts = [str(v) for v in ev.fields.values() if isinstance(v, (str, int, float))]
            return " ".join(parts).lower()
        v = ev.fields.get(key)
        if v is None:
            return ""
        return str(v).lower()

    def evidence(self, ev: Event) -> str:
        """截取命中的片段作为证据，尽量短。"""
        for key, patterns in self._compiled.items():
            text = self._text(ev, key) or ""
            for p in patterns:
                m = p.search(text)
                if m:
                    start = max(0, m.start() - 30)
                    return text[start:m.end() + 30].strip()
        return ""


class RuleEngine:
    def __init__(self, rules: Optional[List[Rule]] = None):
        self.rules: List[Rule] = list(rules or [])
        self._by_source: Dict[str, List[Rule]] = {}
        for r in self.rules:
            self._by_source.setdefault(r.source, []).append(r)

    def add(self, rule: Rule) -> None:
        self.rules.append(rule)
        self._by_source.setdefault(rule.source, []).append(rule)

    def evaluate(self, ev: Event) -> List[Alert]:
        candidates = self._by_source.get(ev.source, []) + self._by_source.get("*", [])
        out: List[Alert] = []
        for rule in candidates:
            try:
                hit = rule.matches(ev)
            except re.error:
                hit = False
            if not hit:
                continue
            out.append(Alert(
                event_id=ev.id,
                rule_id=rule.id,
                rule_name=rule.name,
                source=ev.source,
                entity=ev.entity(),
                severity=rule.severity,
                score=rule.score,
                ts=ev.ts,
                tags=list(rule.tags),
                mitre=rule.mitre,
                desc=rule.desc,
                evidence=rule.evidence(ev),
            ))
        return out

    def describe(self) -> List[Dict[str, Any]]:
        return [
            {"id": r.id, "name": r.name, "source": r.source, "score": r.score,
             "severity": r.severity, "tags": r.tags, "mitre": r.mitre, "desc": r.desc}
            for r in self.rules
        ]
