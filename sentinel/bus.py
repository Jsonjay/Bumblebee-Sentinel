"""极简事件总线：采集器推事件，检测/响应/推送各自订阅。"""
from __future__ import annotations

import queue
import threading
import time
from typing import Any, Callable, Dict, List


class Bus:
    def __init__(self, maxsize: int = 20000):
        self._subs: Dict[str, List[Callable[[Any], None]]] = {}
        self._lock = threading.Lock()
        self._queue: "queue.Queue[Any]" = queue.Queue(maxsize=maxsize)
        self._running = False
        self._worker: threading.Thread | None = None
        self.stats = {"published": 0, "delivered": 0, "dropped": 0, "errors": 0}

    def subscribe(self, topic: str, fn: Callable[[Any], None]) -> None:
        with self._lock:
            self._subs.setdefault(topic, []).append(fn)

    def publish(self, topic: str, payload: Any) -> None:
        try:
            self._queue.put_nowait((topic, payload))
            self.stats["published"] += 1
        except queue.Full:
            self.stats["dropped"] += 1

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._worker = threading.Thread(target=self._loop, name="bus", daemon=True)
        self._worker.start()

    def stop(self) -> None:
        self._running = False

    def drain(self, timeout: float = 5.0) -> bool:
        """等待队列清空，用于测试与 demo 收尾。"""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._queue.empty():
                time.sleep(0.15)
                if self._queue.empty():
                    return True
            time.sleep(0.05)
        return False

    def _loop(self) -> None:
        while self._running:
            try:
                topic, payload = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            with self._lock:
                handlers = list(self._subs.get(topic, ())) + list(self._subs.get("*", ()))
            for fn in handlers:
                try:
                    fn(payload)
                    self.stats["delivered"] += 1
                except Exception:  # 单个订阅者出错不影响其它订阅者
                    self.stats["errors"] += 1
