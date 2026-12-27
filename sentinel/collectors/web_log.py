"""Web 访问日志采集：nginx / Apache combined、IIS W3C、JSON 行。"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import unquote

from ..bus import Bus
from ..config import Config
from ..models import Event
from .base import Collector, Tailer, safe_int, split_target

COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Za-z]+)\s+(?P<target>[^"\s]*)(?:\s+HTTP/(?P<proto>[\d.]+))?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def parse_clf_time(s: str) -> Optional[float]:
    """解析 10/Oct/2026:13:55:36 +0800 形式的时间戳。"""
    import calendar
    import time as _t

    m = re.match(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?", s)
    if not m:
        return None
    day, mon, year, hh, mm, ss, tz = m.groups()
    month = MONTHS.get(mon, 0)
    if not month:
        return None
    try:
        base = calendar.timegm((int(year), month, int(day), int(hh), int(mm), int(ss), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    if tz:
        sign = 1 if tz[0] == "+" else -1
        offset = sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
        base -= offset
    return float(base) if base > 0 else _t.time()


class WebLogCollector(Collector):
    name = "web_log"

    def __init__(self, cfg: Config, bus: Bus):
        super().__init__(cfg, bus)
        self.paths = [cfg.path(p) for p in cfg.as_list("collectors.web_log.paths")]
        self.from_end = bool(cfg.get("collectors.web_log.from_end", True))
        self._tailers: Dict[str, Tailer] = {}
        self._iis_fields: Dict[str, List[str]] = {}

    def setup(self) -> None:
        for p in self.paths:
            self._tailers[p] = Tailer(p, from_end=self.from_end)

    def poll(self) -> None:
        for path, tailer in self._tailers.items():
            for line in tailer.readlines():
                ev = self.parse(line, path)
                if ev is not None:
                    self.emit(ev)

    # ------------------------------------------------------------------
    def parse(self, line: str, path: str = "") -> Optional[Event]:
        line = line.strip()
        if not line:
            return None
        if line.startswith("{"):
            return self._parse_json(line)
        if line.startswith("#Fields:"):
            self._iis_fields[path] = line[len("#Fields:"):].split()
            return None
        if line.startswith("#"):
            return None
        m = COMBINED_RE.match(line)
        if m:
            return self._from_combined(m.groupdict())
        return self._parse_iis(line, path)

    def _from_combined(self, d: Dict[str, Any]) -> Event:
        target = d.get("target") or ""
        parts = split_target(target)
        ts = parse_clf_time(d.get("ts") or "") or 0.0
        fields = {
            "src_ip": d.get("ip", ""),
            "user": "" if d.get("user") in ("-", None) else d.get("user"),
            "method": (d.get("method") or "").upper(),
            "path": parts["path"],
            "query": parts["query"],
            "target": target,
            "decoded": unquote(target),
            "status": safe_int(d.get("status")),
            "bytes": 0 if d.get("bytes") == "-" else safe_int(d.get("bytes")),
            "referer": d.get("ref") or "",
            "ua": d.get("ua") or "",
            "proto": d.get("proto") or "",
            "raw": " ".join(
                str(x) for x in (d.get("method"), target, d.get("status"), d.get("ua")) if x
            ),
        }
        ev = Event(source="web", kind="http_request", fields=fields)
        if ts:
            ev.ts = ts
        return ev

    def _parse_json(self, line: str) -> Optional[Event]:
        try:
            d = json.loads(line)
        except ValueError:
            return None
        target = str(d.get("target") or d.get("uri") or d.get("path") or "")
        parts = split_target(target)
        fields = {
            "src_ip": str(d.get("ip") or d.get("remote_addr") or d.get("src_ip") or ""),
            "method": str(d.get("method") or "GET").upper(),
            "path": parts["path"],
            "query": parts["query"],
            "target": target,
            "decoded": unquote(target),
            "status": safe_int(d.get("status")),
            "bytes": safe_int(d.get("bytes") or d.get("size")),
            "referer": str(d.get("referer") or ""),
            "ua": str(d.get("ua") or d.get("user_agent") or ""),
            "proto": str(d.get("proto") or ""),
        }
        ev = Event(source="web", kind="http_request", fields=fields)
        if d.get("ts"):
            try:
                ev.ts = float(d["ts"])
            except (TypeError, ValueError):
                pass
        return ev

    def _parse_iis(self, line: str, path: str) -> Optional[Event]:
        cols = self._iis_fields.get(path)
        if not cols:
            return None
        parts = line.split()
        if len(parts) < len(cols):
            return None
        d = dict(zip(cols, parts))

        def pick(*names: str) -> str:
            for n in names:
                if n in d and d[n] not in ("-", ""):
                    return d[n]
            return ""

        target = pick("cs-uri-stem") + ("?" + d["cs-uri-query"] if d.get("cs-uri-query") not in (None, "-") else "")
        sp = split_target(target)
        ip = pick("c-ip", "s-ip")
        # s-ip 是服务器自身 IP，优先用客户端 c-ip
        fields = {
            "src_ip": pick("c-ip") or ip,
            "method": pick("cs-method").upper(),
            "path": sp["path"],
            "query": sp["query"],
            "target": target,
            "decoded": unquote(target),
            "status": safe_int(pick("sc-status", "sc-win32-status")),
            "bytes": safe_int(pick("sc-bytes")),
            "referer": pick("cs(Referer)", "cs-referer"),
            "ua": pick("cs(User-Agent)", "cs-user-agent"),
            "proto": "",
        }
        if not fields["path"]:
            return None
        return Event(source="web", kind="http_request", fields=fields)

    def status(self) -> Dict[str, Any]:
        d = super().status()
        d["paths"] = self.paths
        return d


__all__ = ["WebLogCollector", "parse_clf_time"]
