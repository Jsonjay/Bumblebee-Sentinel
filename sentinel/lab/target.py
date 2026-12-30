"""靶场：一个故意"有漏洞"的模拟 Web 服务，用来给智能体喂真实流量。

安全声明：
- 只监听 127.0.0.1，不接受外部连接。
- 它**不会真的执行任何东西**——SQL、命令、文件读取全是模拟返回。
- 存在的唯一目的是产生真实的访问日志、认证日志和文件落地事件，供检测引擎验证。
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>靶场商城</title></head>
<body style="font-family:sans-serif;background:#10151f;color:#dbe4f0;padding:40px">
<h1>靶场商城（模拟）</h1><p>这是一个用于验证安全智能体的本地靶场，不提供真实业务。</p>
<ul><li>/product?id=1 商品详情</li><li>/search?q=关键词 搜索</li><li>/login 登录</li>
<li>/upload 上传</li><li>/ping?host= 连通性测试</li><li>/download?file= 下载</li>
<li>/api/fetch?url= 抓取</li></ul></body></html>"""


class LabTarget:
    def __init__(self, root: str = "lab", host: str = "127.0.0.1", port: int = 8099,
                 scan_ports: Optional[List[int]] = None):
        self.root = os.path.abspath(root)
        self.host = host
        self.port = port
        self.log_dir = os.path.join(self.root, "logs")
        self.webroot = os.path.join(self.root, "webroot")
        self.uploads = os.path.join(self.webroot, "uploads")
        self.access_log = os.path.join(self.log_dir, "access.log")
        self.auth_log = os.path.join(self.log_dir, "auth.jsonl")
        self.scan_ports = scan_ports or [8101, 8102, 8103, 8104, 8105, 8106, 8107, 8108]
        self._lock = threading.Lock()
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._listeners: List[socket.socket] = []
        self.requests = 0

        for d in (self.log_dir, self.webroot, self.uploads):
            os.makedirs(d, exist_ok=True)

    # ------------------------------------------------------------------ 生命周期
    def start(self) -> None:
        handler = type("LabHandler", (LabRequestHandler,), {"target": self})
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self._httpd.daemon_threads = True
        threading.Thread(target=self._httpd.serve_forever, name="lab-http", daemon=True).start()
        for p in self.scan_ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((self.host, p))
                s.listen(16)
                self._listeners.append(s)
                threading.Thread(target=self._accept_loop, args=(s,), daemon=True).start()
            except OSError:
                pass

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
        for s in self._listeners:
            try:
                s.close()
            except OSError:
                pass
        self._listeners = []

    @staticmethod
    def _accept_loop(sock: socket.socket) -> None:
        while True:
            try:
                conn, _ = sock.accept()
                threading.Thread(target=LabTarget._hold, args=(conn,), daemon=True).start()
            except OSError:
                break

    @staticmethod
    def _hold(conn: socket.socket) -> None:
        try:
            conn.settimeout(10)
            conn.recv(1024)
            time.sleep(1.5)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # ------------------------------------------------------------------ 日志
    def log_access(self, ip: str, method: str, target: str, status: int, size: int,
                   referer: str, ua: str) -> None:
        ts = time.strftime("%d/%b/%Y:%H:%M:%S +0800", time.localtime())
        line = (f'{ip} - - [{ts}] "{method} {target} HTTP/1.1" {status} {size} '
                f'"{referer or "-"}" "{ua or "-"}"\n')
        with self._lock:
            self.requests += 1
            with open(self.access_log, "a", encoding="utf-8") as f:
                f.write(line)

    def log_auth(self, user: str, ip: str, ok: bool, reason: str = "") -> None:
        rec = {
            "ts": time.time(), "user": user, "src_ip": ip,
            "kind": "login_ok" if ok else "login_fail",
            "reason": reason or ("认证成功" if ok else "口令错误"),
            "service": "lab-web",
        }
        with self._lock:
            with open(self.auth_log, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def reset(self) -> None:
        for p in (self.access_log, self.auth_log):
            try:
                os.remove(p)
            except OSError:
                pass
        for name in os.listdir(self.uploads):
            try:
                os.remove(os.path.join(self.uploads, name))
            except OSError:
                pass


class LabRequestHandler(BaseHTTPRequestHandler):
    target: LabTarget = None  # type: ignore[assignment]
    server_version = "LabTarget/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    # ------------------------------------------------------------------
    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8") -> int:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass
        return len(data)

    def _finish(self, status: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        size = self._send(status, body, ctype)
        self.target.log_access(
            self._client_ip(), self.command, self.path, status, size,
            self.headers.get("Referer", "-"), self.headers.get("User-Agent", "-"),
        )

    # ------------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)

        if path == "/":
            return self._finish(200, PAGE)
        if path == "/health":
            return self._finish(200, "ok", "text/plain")
        if path == "/product":
            pid = (qs.get("id") or ["1"])[0]
            if "'" in pid or "union" in pid.lower() or "select" in pid.lower():
                # 模拟数据库报错，暴露注入点
                return self._finish(500, "数据库错误: You have an error in your SQL syntax")
            return self._finish(200, f"<h2>商品 {pid}</h2>")
        if path == "/search":
            q = (qs.get("q") or [""])[0]
            return self._finish(200, f"<h2>搜索结果：{q}</h2>")  # 故意不转义
        if path == "/ping":
            host = (qs.get("host") or [""])[0]
            return self._finish(200, f"<pre>PING {host}: 模拟结果</pre>")
        if path == "/download":
            f = (qs.get("file") or [""])[0]
            return self._finish(200, f"<pre>模拟读取 {f}</pre>")
        if path == "/api/fetch":
            url = (qs.get("url") or [""])[0]
            return self._finish(200, json.dumps({"fetched": url, "note": "模拟抓取"}))
        if path.startswith("/uploads/"):
            name = os.path.basename(path[len("/uploads/"):])
            fp = os.path.join(self.target.uploads, name)
            if os.path.isfile(fp):
                # 故意不回读文件内容：靶场只需要"访问了某个脚本"这个事实，
                # 没必要真的把疑似 Webshell 的内容吐出去。
                size = os.path.getsize(fp)
                return self._finish(
                    200,
                    f"<pre>[靶场] 已访问上传文件 {name}（{size} 字节），内容不回显</pre>",
                )
            return self._finish(404, "not found")
        return self._finish(404, "<h1>404</h1>")

    def do_POST(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        ip = self._client_ip()

        if path == "/login":
            params = parse_qs(body) if "=" in body else {}
            user = (params.get("user") or qs.get("user") or [""])[0]
            pwd = (params.get("password") or qs.get("password") or [""])[0]
            ok = user == "demo" and pwd == "correct-horse"
            self.target.log_auth(user or "anonymous", ip, ok)
            if ok:
                return self._finish(200, "<h2>登录成功</h2>")
            return self._finish(401, "<h2>用户名或密码错误</h2>")
        if path == "/upload":
            name = os.path.basename((qs.get("filename") or ["upload.bin"])[0])
            dest = os.path.join(self.target.uploads, name)
            try:
                with open(dest, "w", encoding="utf-8") as f:
                    f.write(body or "<!-- simulated webshell -->")
            except OSError:
                return self._finish(500, "write failed")
            return self._finish(200, json.dumps({"saved": name}))
        return self._finish(404, "<h1>404</h1>")


__all__ = ["LabTarget"]
