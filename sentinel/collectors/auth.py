"""认证审计采集：Windows 安全日志(4624/4625/4740) 或 JSONL / auth.log 文件。"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from ..bus import Bus
from ..config import Config
from ..models import Event
from .base import Collector, Tailer

EVTX_QUERY = (
    "*[System[(EventID=4625 or EventID=4624 or EventID=4740)]]"
)
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# sshd / PAM 风格
SSH_FAIL_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
SSH_OK_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)")
SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")


class AuthCollector(Collector):
    name = "auth"

    def __init__(self, cfg: Config, bus: Bus):
        super().__init__(cfg, bus)
        self.mode = str(cfg.get("collectors.auth.mode", "auto")).lower()
        self.paths = [cfg.path(p) for p in cfg.as_list("collectors.auth.paths")]
        self.evtx_max = int(cfg.get("collectors.auth.evtx_max", 50))
        self._tailers: Dict[str, Tailer] = {}
        self._evtx_ok: Optional[bool] = None
        self._seen_records: set = set()

    def setup(self) -> None:
        for p in self.paths:
            self._tailers[p] = Tailer(p, from_end=True)

    # ---------------- 主循环 ----------------
    def poll(self) -> None:
        use_evtx = self._should_use_evtx()
        if use_evtx:
            for rec in self._read_evtx():
                ev = self._from_evtx(rec)
                if ev is not None:
                    self.emit(ev)
        for path, tailer in self._tailers.items():
            for line in tailer.readlines():
                ev = self.parse_line(line)
                if ev is not None:
                    self.emit(ev)

    def _should_use_evtx(self) -> bool:
        if self.mode == "file":
            return False
        if self.mode == "evtx":
            return True
        if self._evtx_ok is None:
            self._evtx_ok = self._probe_evtx()
        return bool(self._evtx_ok)

    def _probe_evtx(self) -> bool:
        if sys.platform != "win32":
            return False
        try:
            out = subprocess.run(
                ["wevtutil", "qe", "Security", f"/q:{EVTX_QUERY}", "/f:xml", "/c:1"],
                capture_output=True, text=True, timeout=15,
            )
            ok = out.returncode == 0
            if not ok:
                self.last_error = (out.stderr or "读取安全日志失败").strip()[:200]
            return ok
        except (OSError, subprocess.SubprocessError) as exc:
            self.last_error = f"wevtutil 不可用: {exc}"
            return False

    def _read_evtx(self) -> List[ET.Element]:
        try:
            out = subprocess.run(
                ["wevtutil", "qe", "Security", f"/q:{EVTX_QUERY}", "/f:xml",
                 f"/c:{self.evtx_max}", "/rd:true"],
                capture_output=True, text=True, timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self.last_error = f"wevtutil 失败: {exc}"
            return []
        if out.returncode != 0 or not out.stdout.strip():
            return []
        text = out.stdout.strip()
        # wevtutil 输出多个 <Event>，需要包一层根节点
        try:
            root = ET.fromstring(f"<Events>{text}</Events>")
        except ET.ParseError:
            return []
        records = []
        for ev in root.findall(f"{NS}Event"):
            key = self._record_key(ev)
            if key in self._seen_records:
                continue
            self._seen_records.add(key)
            records.append(ev)
        if len(self._seen_records) > 5000:
            self._seen_records = set(list(self._seen_records)[-2000:])
        return records

    @staticmethod
    def _record_key(ev: ET.Element) -> str:
        sys_el = ev.find(f"{NS}System")
        rec_id = ""
        ts = ""
        if sys_el is not None:
            r = sys_el.find(f"{NS}EventRecordID")
            t = sys_el.find(f"{NS}TimeCreated")
            rec_id = r.text if r is not None and r.text else ""
            ts = (t.get("SystemTime") or "") if t is not None else ""
        return f"{rec_id}|{ts}"

    # ---------------- 解析 ----------------
    def _from_evtx(self, ev: ET.Element) -> Optional[Event]:
        sys_el = ev.find(f"{NS}System")
        if sys_el is None:
            return None
        eid_el = sys_el.find(f"{NS}EventID")
        event_id = int(eid_el.text) if eid_el is not None and eid_el.text else 0
        data: Dict[str, str] = {}
        for d in ev.iter(f"{NS}Data"):
            name = d.get("Name")
            if name:
                data[name] = (d.text or "").strip()

        user = data.get("TargetUserName", "")
        ip = data.get("IpAddress", "") or data.get("WorkstationName", "")
        if ip in ("-", "::1", "127.0.0.1") and data.get("IpAddress") in (None, "-"):
            ip = ""
        kind_map = {4625: "login_fail", 4624: "login_ok", 4740: "account_lockout"}
        kind = kind_map.get(event_id, "auth_event")
        fields = {
            "event_id": event_id,
            "user": user,
            "src_ip": ip,
            "domain": data.get("TargetDomainName", ""),
            "logon_type": data.get("LogonType", ""),
            "workstation": data.get("WorkstationName", ""),
            "status": data.get("Status", ""),
            "sub_status": data.get("SubStatus", ""),
            "process_name": (data.get("ProcessName") or "").lower(),
            "entity": ip or user or "unknown",
        }
        return Event(source="auth", kind=kind, fields=fields)

    def parse_line(self, line: str) -> Optional[Event]:
        line = line.strip()
        if not line:
            return None
        if line.startswith("{"):
            return self._from_json(line)
        m = SSH_FAIL_RE.search(line)
        if m:
            return self._build("login_fail", m.group("user"), m.group("ip"), line)
        m = SSH_INVALID_RE.search(line)
        if m:
            return self._build("login_fail", m.group("user"), m.group("ip"), line)
        m = SSH_OK_RE.search(line)
        if m:
            return self._build("login_ok", m.group("user"), m.group("ip"), line)
        return None

    @staticmethod
    def _build(kind: str, user: str, ip: str, raw: str) -> Event:
        fields = {
            "user": user,
            "src_ip": ip,
            "raw": raw[:400],
            "entity": ip or user or "unknown",
        }
        return Event(source="auth", kind=kind, fields=fields)

    def _from_json(self, line: str) -> Optional[Event]:
        try:
            d = json.loads(line)
        except ValueError:
            return None
        kind = str(d.get("kind") or d.get("result") or "login_fail")
        if kind in ("fail", "failure", "denied", "error"):
            kind = "login_fail"
        elif kind in ("success", "ok", "accepted"):
            kind = "login_ok"
        fields = {
            "user": str(d.get("user") or ""),
            "src_ip": str(d.get("src_ip") or d.get("ip") or ""),
            "reason": str(d.get("reason") or ""),
            "service": str(d.get("service") or ""),
            "entity": str(d.get("src_ip") or d.get("user") or "unknown"),
        }
        ev = Event(source="auth", kind=kind, fields=fields)
        if d.get("ts"):
            try:
                ev.ts = float(d["ts"])
            except (TypeError, ValueError):
                pass
        return ev

    def status(self) -> Dict[str, Any]:
        d = super().status()
        d["mode"] = self.mode
        d["evtx_ok"] = self._evtx_ok
        d["paths"] = self.paths
        return d


__all__ = ["AuthCollector"]
