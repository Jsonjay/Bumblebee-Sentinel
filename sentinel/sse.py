"""SSE 广播：把实时事件推给所有打开的看板。"""
from __future__ import annotations

import json
import queue
import threading
from typing import Any, Dict, List


class SSEHub:
    def __init__(self, maxsize: int = 500):
        self._clients: List["queue.Queue[str]"] = []
        self._lock = threading.Lock()
        self.maxsize = maxsize

    def register(self) -> "queue.Queue[str]":
        q: "queue.Queue[str]" = queue.Queue(maxsize=self.maxsize)
        with self._lock:
            self._clients.append(q)
        return q

    def unregister(self, q: "queue.Queue[str]") -> None:
        with self._lock:
            if q in self._clients:
                self._clients.remove(q)

    def publish(self, event: str, data: Dict[str, Any]) -> None:
        payload = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass

    @property
    def clients(self) -> int:
        with self._lock:
            return len(self._clients)
