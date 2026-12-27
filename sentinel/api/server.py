"""HTTP API + SSE，基于标准库，零第三方依赖。"""
from __future__ import annotations

import json
import os
import queue
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional

from ..agent import Agent

WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")


class Handler(BaseHTTPRequestHandler):
    agent: Agent = None  # type: ignore[assignment]
    server_version = "Sentinel/1.0"

    # ---------------------------------------------------------------- 工具
    def log_message(self, fmt: str, *args: Any) -> None:  # 静音访问日志
        pass

    def _json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _file(self, path: str, ctype: str) -> None:
        try:
            with open(path, "rb") as f:
                body = f.read()
        except OSError:
            self._json({"error": "not found"}, 404)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _query(self) -> Dict[str, str]:
        parsed = urllib.parse.urlparse(self.path)
        return {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

    def _path(self) -> str:
        return urllib.parse.urlparse(self.path).path.rstrip("/") or "/"

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8", "replace"))
        except ValueError:
            return {}

    # ---------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802
        path = self._path()
        q = self._query()
        a = self.agent
        try:
            if path == "/":
                return self._file(os.path.join(WEB_DIR, "index.html"), "text/html; charset=utf-8")
            if path == "/api/status":
                return self._json(a.status())
            if path == "/api/overview":
                return self._json(self._overview(q))
            if path == "/api/incidents":
                return self._json(a.store.recent_incidents(int(q.get("limit", 50))))
            if path.startswith("/api/incidents/"):
                return self._json(self._incident_detail(path.split("/")[-1]))
            if path == "/api/events":
                return self._json(a.store.recent_events(
                    int(q.get("limit", 120)), q.get("source", "")))
            if path == "/api/alerts":
                return self._json(a.store.recent_alerts(int(q.get("limit", 200))))
            if path == "/api/actions":
                return self._json(a.store.recent_actions(int(q.get("limit", 100))))
            if path == "/api/blocks":
                return self._json(a.store.active_blocks())
            if path == "/api/rules":
                return self._json(a.engine.describe())
            if path == "/api/quarantine":
                return self._json(a.quarantine.list_samples())
            if path == "/api/stream":
                return self._stream()
            self._json({"error": "not found", "path": path}, 404)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    def _overview(self, q: Dict[str, str]) -> Dict[str, Any]:
        a = self.agent
        counts = a.store.counts()
        incidents = a.store.recent_incidents(200)
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for inc in incidents:
            sev[inc.get("severity", "low")] = sev.get(inc.get("severity", "low"), 0) + 1
        blocks = a.store.active_blocks()
        return {
            "kpi": {
                "events": counts.get("events", 0),
                "alerts": counts.get("alerts", 0),
                "incidents": counts.get("incidents", 0),
                "actions": counts.get("actions", 0),
                "blocks": len(blocks),
                "critical": sev.get("critical", 0),
                "rules": len(a.engine.rules),
                "uptime": round(time.time() - a.started_at, 1),
                "llm": a.analyst.usable,
                "dry_run": a.firewall.dry_run,
            },
            "series": a.store.series(int(q.get("minutes", 30)), 30),
            "severity": sev,
            "tags": a.store.tag_distribution(10),
            "top": a.store.top_entities(8),
            "rules": a.engine.describe(),
        }

    def _incident_detail(self, inc_id: str) -> Dict[str, Any]:
        a = self.agent
        inc = a.store.get_incident(inc_id)
        if not inc:
            return {"error": "not found"}
        alerts = a.store.alerts_for_incident(inc["entity"], inc["first_ts"] - 1)
        events = a.store.get_events(
            [e for e in (inc.get("event_ids") or [])] if inc.get("event_ids") else []
        )
        if not events:
            events = a.store.recent_events(200)
            ids = {al.get("event_id") for al in alerts}
            events = [e for e in events if e["id"] in ids]
        return {
            "incident": inc,
            "alerts": alerts,
            "events": events[:60],
            "actions": a.store.actions_for_incident(inc_id),
        }

    # ---------------------------------------------------------------- SSE
    def _stream(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        q = self.agent.sse.register()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    payload = q.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                self.wfile.write(payload.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.agent.sse.unregister(q)

    # ---------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        path = self._path()
        body = self._body()
        a = self.agent
        try:
            if path == "/api/block":
                ip = str(body.get("ip", "")).strip()
                minutes = int(body.get("minutes", 60))
                if not ip:
                    return self._json({"ok": False, "error": "缺少 ip"}, 400)
                return self._json(a.manual_block(ip, minutes, str(body.get("reason", ""))))
            if path == "/api/unblock":
                ip = str(body.get("ip", "")).strip()
                if not ip:
                    return self._json({"ok": False, "error": "缺少 ip"}, 400)
                return self._json(a.manual_unblock(ip))
            if path.startswith("/api/incidents/") and path.endswith("/verdict"):
                inc_id = path.split("/")[3]
                verdict = str(body.get("verdict", "疑似攻击"))
                return self._json(a.mark_verdict(inc_id, verdict, str(body.get("note", ""))))
            self._json({"error": "not found", "path": path}, 404)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)


def serve(agent: Agent, host: str, port: int) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"agent": agent})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    return httpd


__all__ = ["serve", "Handler"]
