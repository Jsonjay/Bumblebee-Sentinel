"""IP 封禁：Windows 防火墙 / Linux iptables，带白名单、自动解封与 dry-run。"""
from __future__ import annotations

import ipaddress
import os
import platform
import subprocess
import time
from typing import Any, Dict, List, Optional

from ..config import Config
from ..store import Store

RULE_PREFIX = "Sentinel-block"


def is_admin() -> bool:
    """是否有权限改防火墙规则。"""
    if platform.system() == "Windows":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


class Firewall:
    def __init__(self, cfg: Config, store: Store):
        self.cfg = cfg
        self.store = store
        self.dry_run = bool(cfg.get("response.dry_run", True))
        self.whitelist = set(cfg.as_list("response.whitelist"))
        self.default_minutes = cfg.get("response.block_minutes", {}) or {}
        self.stats = {"blocked": 0, "unblocked": 0, "skipped": 0, "failed": 0}

    # ------------------------------------------------------------------
    def _rule_name(self, ip: str) -> str:
        return f"{RULE_PREFIX} {ip}"

    def _whitelisted(self, ip: str) -> bool:
        if ip in self.whitelist:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True  # 不是合法 IP，不处理
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            return True
        return False

    def _commands(self, ip: str, block: bool) -> List[List[str]]:
        sysname = platform.system()
        if sysname == "Windows":
            if block:
                return [[
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={self._rule_name(ip)}", "dir=in", "action=block",
                    f"remoteip={ip}", "enable=yes",
                ]]
            return [[
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={self._rule_name(ip)}",
            ]]
        if sysname == "Linux":
            if block:
                return [["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]]
            return [["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]]
        return []

    def _run(self, cmds: List[List[str]]) -> Dict[str, Any]:
        if not cmds:
            return {"ok": False, "output": f"当前平台 {platform.system()} 未实现封禁命令"}
        outs = []
        for cmd in cmds:
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                outs.append((p.stdout or p.stderr or "").strip())
                if p.returncode != 0:
                    return {"ok": False, "output": " | ".join(outs)[:400]}
            except FileNotFoundError:
                return {"ok": False, "output": f"命令不存在: {cmd[0]}"}
            except subprocess.SubprocessError as exc:
                return {"ok": False, "output": f"执行失败: {exc}"}
        return {"ok": True, "output": " | ".join(outs)[:400]}

    # ------------------------------------------------------------------
    def block(self, ip: str, minutes: int, reason: str, incident_id: str = "") -> Dict[str, Any]:
        if self._whitelisted(ip):
            self.stats["skipped"] += 1
            return {"ok": False, "skipped": True, "output": f"{ip} 在白名单或为本地地址，不封禁"}
        if self.store.is_blocked(ip):
            return {"ok": True, "skipped": True, "output": f"{ip} 已处于封禁状态"}

        cmds = self._commands(ip, block=True)
        if self.dry_run:
            self.store.add_block(ip, reason, incident_id, minutes)
            self.stats["blocked"] += 1
            return {"ok": True, "dry_run": True,
                    "output": f"[演练] 将执行: {' '.join(cmds[0]) if cmds else 'N/A'}"}
        if not is_admin():
            self.stats["failed"] += 1
            return {"ok": False, "output": "需要管理员/root 权限才能修改防火墙规则，本次未执行"}
        res = self._run(cmds)
        if res["ok"]:
            self.store.add_block(ip, reason, incident_id, minutes)
            self.stats["blocked"] += 1
        else:
            self.stats["failed"] += 1
        return res

    def unblock(self, ip: str) -> Dict[str, Any]:
        cmds = self._commands(ip, block=False)
        self.store.deactivate_block(ip)
        if self.dry_run:
            self.stats["unblocked"] += 1
            return {"ok": True, "dry_run": True,
                    "output": f"[演练] 将执行: {' '.join(cmds[0]) if cmds else 'N/A'}"}
        if not is_admin():
            return {"ok": False, "output": "需要管理员/root 权限才能解除封禁"}
        res = self._run(cmds)
        if res["ok"]:
            self.stats["unblocked"] += 1
        return res

    def expire_due(self) -> List[str]:
        """到期自动解封，返回解封的 IP 列表。"""
        now = time.time()
        released: List[str] = []
        for b in self.store.active_blocks():
            if b.get("expires") and b["expires"] <= now:
                self.unblock(b["ip"])
                released.append(b["ip"])
        return released

    def minutes_for(self, severity: str) -> int:
        try:
            return int(self.default_minutes.get(severity, 60))
        except (TypeError, ValueError):
            return 60

    def status(self) -> Dict[str, Any]:
        return {"dry_run": self.dry_run, "admin": is_admin(), "platform": platform.system(),
                "whitelist": sorted(self.whitelist), **self.stats}
