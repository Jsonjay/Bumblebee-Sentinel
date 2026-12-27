"""采集器基类 + 通用文件 tailer。"""
from __future__ import annotations

import os
import threading
import time
import traceback
from typing import Any, Callable, Dict, List, Optional

from ..bus import Bus
from ..config import Config
from ..models import Event


class Collector:
    """采集器基类：自带后台线程，异常不炸主进程。"""

    name = "base"
    topic = "event"

    def __init__(self, cfg: Config, bus: Bus):
        self.cfg = cfg
        self.bus = bus
        self.enabled = bool(cfg.get(f"collectors.{self.name}.enabled", False))
        self.interval = float(cfg.get(f"collectors.{self.name}.poll_interval", 1.0))
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.stats: Dict[str, Any] = {"emitted": 0, "errors": 0, "runs": 0}
        self.last_error = ""

    # ---- 子类实现 ----
    def setup(self) -> None:
        pass

    def poll(self) -> None:
        raise NotImplementedError

    # ---- 框架 ----
    def emit(self, event: Event) -> None:
        self.stats["emitted"] += 1
        self.bus.publish(self.topic, event)

    def start(self) -> None:
        if not self.enabled:
            return
        self.setup()
        self._thread = threading.Thread(target=self._loop, name=f"col-{self.name}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll()
                self.stats["runs"] += 1
                self.last_error = ""
            except Exception as exc:  # noqa: BLE001
                self.stats["errors"] += 1
                self.last_error = f"{type(exc).__name__}: {exc}"
                if self.stats["errors"] <= 2:
                    traceback.print_exc()
            self._stop.wait(self.interval)

    def status(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "running": bool(self._thread and self._thread.is_alive()),
            "last_error": self.last_error,
            **self.stats,
        }


class Tailer:
    """跟踪文件追加内容，能识别日志轮转（截断或替换）。"""

    def __init__(self, path: str, from_end: bool = True):
        self.path = path
        self.pos = 0
        self._sig: Optional[tuple] = None
        self._init(from_end)

    def _signature(self) -> Optional[tuple]:
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return (st.st_ino if hasattr(st, "st_ino") else 0, st.st_size, int(st.st_mtime))

    def _init(self, from_end: bool) -> None:
        sig = self._signature()
        if sig is None:
            return
        self._sig = sig
        self.pos = sig[1] if from_end else 0

    def readlines(self, max_lines: int = 5000) -> List[str]:
        sig = self._signature()
        if sig is None:
            return []
        size = sig[1]
        if self._sig is None:
            self._sig = sig
            self.pos = 0
        elif sig != self._sig and size < self.pos:
            # 文件被截断 / 轮转
            self.pos = 0
        self._sig = sig
        if size <= self.pos:
            return []
        out: List[str] = []
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(self.pos)
                for line in f:
                    out.append(line.rstrip("\r\n"))
                    if len(out) >= max_lines:
                        break
                self.pos = f.tell()
        except OSError:
            return []
        return [ln for ln in out if ln.strip()]


def now() -> float:
    return time.time()


def safe_int(v: Any, default: int = 0) -> int:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def split_target(target: str) -> Dict[str, str]:
    """把 /path?query=1 拆成 path 与 query。"""
    if "?" in target:
        path, _, query = target.partition("?")
    else:
        path, query = target, ""
    return {"path": path, "query": query}


__all__ = ["Collector", "Tailer", "now", "safe_int", "split_target"]
