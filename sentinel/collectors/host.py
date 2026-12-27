"""主机侧采集：新进程启动 + 监控目录内的可疑文件落地。"""
from __future__ import annotations

import os
from typing import Any, Dict, Set, Tuple

from ..bus import Bus
from ..config import Config
from ..models import Event
from .base import Collector

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore


class HostCollector(Collector):
    name = "host"

    def __init__(self, cfg: Config, bus: Bus):
        super().__init__(cfg, bus)
        self.watch_dirs = [cfg.path(p) for p in cfg.as_list("collectors.host.watch_dirs")]
        self.suspicious_ext = {
            e.lower() for e in cfg.as_list("collectors.host.suspicious_ext")
        }
        self._seen_pids: Set[int] = set()
        self._file_snap: Dict[str, Tuple[int, float]] = {}
        self._first = True

    def setup(self) -> None:
        for d in self.watch_dirs:
            os.makedirs(d, exist_ok=True)

    def poll(self) -> None:
        self._poll_processes()
        self._poll_files()
        self._first = False

    # ---------------- 进程 ----------------
    def _poll_processes(self) -> None:
        if psutil is None:
            return
        try:
            procs = list(psutil.process_iter(
                ["pid", "ppid", "name", "cmdline", "exe", "username", "create_time", "cwd"]
            ))
        except Exception:  # noqa: BLE001
            return
        for p in procs:
            pid = p.info.get("pid")
            if pid is None:
                continue
            if pid in self._seen_pids:
                continue
            self._seen_pids.add(pid)
            if self._first:
                continue  # 首轮建立基线，不告警
            self.emit(self._process_event(p))

    @staticmethod
    def _process_event(p: Any) -> Event:
        info = p.info
        cmdline = info.get("cmdline") or []
        try:
            parent = p.parent()
            parent_name = parent.name() if parent else ""
        except Exception:  # noqa: BLE001
            parent_name = ""
        fields = {
            "pid": info.get("pid"),
            "ppid": info.get("ppid"),
            "process_name": (info.get("name") or "").lower(),
            "exe": info.get("exe") or "",
            "cmdline": " ".join(str(c) for c in cmdline),
            "user": info.get("username") or "",
            "cwd": info.get("cwd") or "",
            "parent_name": parent_name.lower(),
            "create_time": info.get("create_time") or 0,
        }
        fields["entity"] = fields["process_name"] or str(fields["pid"])
        return Event(source="host", kind="process_start", fields=fields)

    # ---------------- 文件 ----------------
    def _poll_files(self) -> None:
        for root_dir in self.watch_dirs:
            for dirpath, _dirs, files in os.walk(root_dir):
                for name in files:
                    path = os.path.join(dirpath, name)
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    sig = (st.st_size, st.st_mtime)
                    prev = self._file_snap.get(path)
                    self._file_snap[path] = sig
                    if self._first:
                        continue
                    if prev is None or sig[0] != prev[0]:
                        self.emit(self._file_event(path, name, st.st_size))

    def _file_event(self, path: str, name: str, size: int) -> Event:
        ext = os.path.splitext(name)[1].lower()
        fields = {
            "path": path,
            "file_name": name,
            "ext": ext,
            "size": size,
            "dir": os.path.dirname(path),
            "suspicious_ext": ext in self.suspicious_ext,
            "entity": path,
        }
        return Event(source="host", kind="file_write", fields=fields)

    def status(self) -> Dict[str, Any]:
        d = super().status()
        d["watch_dirs"] = self.watch_dirs
        d["tracked_pids"] = len(self._seen_pids)
        d["tracked_files"] = len(self._file_snap)
        return d


__all__ = ["HostCollector"]
