"""进程处置：终止高危进程。带保护名单，绝不误杀系统关键进程和智能体自身。"""
from __future__ import annotations

import os
import platform
import signal
from typing import Any, Dict, Set

from ..config import Config

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore

# 绝对不能杀的系统进程
PROTECTED: Set[str] = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe",
    "dwm.exe", "explorer.exe", "sihost.exe", "taskhostw.exe", "winlogon.exe",
    "spoolsv.exe", "memory compression", "conhost.exe",
    # Linux / macOS
    "systemd", "init", "kthreadd", "sshd", "dbus-daemon", "launchd", "kernel_task",
    "udevd", "journald", "systemd-journald", "bash", "sh",
}

PROTECTED_PATHS = (
    "c:\\windows\\system32", "c:\\windows\\syswow64",
    "/usr/sbin", "/usr/lib/systemd", "/sbin", "/bin",
)


class ProcessGuard:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.dry_run = bool(cfg.get("response.dry_run", True))
        self.enabled = bool(cfg.get("response.kill_process", True))
        self.self_pid = os.getpid()
        self.stats = {"killed": 0, "skipped": 0, "failed": 0}

    def _protected(self, pid: int, name: str, exe: str) -> str:
        """返回非空字符串表示受保护，值为原因。"""
        if pid in (0, 1, 4) or pid == self.self_pid:
            return "系统核心 PID 或智能体自身"
        if name.lower() in PROTECTED:
            return f"{name} 属于系统关键进程"
        low = (exe or "").lower()
        for p in PROTECTED_PATHS:
            if low.startswith(p):
                return f"可执行文件位于受保护路径 {p}"
        return ""

    def kill(self, pid: int, name: str = "", exe: str = "", reason: str = "") -> Dict[str, Any]:
        if not self.enabled:
            self.stats["skipped"] += 1
            return {"ok": False, "skipped": True, "output": "配置已关闭进程处置"}
        if psutil is None:
            self.stats["failed"] += 1
            return {"ok": False, "output": "未安装 psutil，无法操作进程"}
        try:
            proc = psutil.Process(int(pid))
            name = name or proc.name()
            exe = exe or (proc.exe() if hasattr(proc, "exe") else "")
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError) as exc:
            self.stats["skipped"] += 1
            return {"ok": False, "skipped": True, "output": f"进程不存在或无权限: {exc}"}

        why = self._protected(int(pid), name, exe)
        if why:
            self.stats["skipped"] += 1
            return {"ok": False, "skipped": True, "output": f"拒绝终止 {name}({pid})：{why}"}

        if self.dry_run:
            self.stats["killed"] += 1
            return {"ok": True, "dry_run": True,
                    "output": f"[演练] 将终止进程 {name}({pid})，原因：{reason or '高危行为'}"}
        try:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except psutil.TimeoutExpired:
                proc.kill()
            self.stats["killed"] += 1
            return {"ok": True, "output": f"已终止进程 {name}({pid})"}
        except psutil.AccessDenied:
            self.stats["failed"] += 1
            return {"ok": False, "output": f"权限不足，无法终止 {name}({pid})"}
        except psutil.Error as exc:
            self.stats["failed"] += 1
            return {"ok": False, "output": f"终止失败: {exc}"}

    def status(self) -> Dict[str, Any]:
        return {"enabled": self.enabled, "dry_run": self.dry_run, "platform": platform.system(),
                **self.stats}


__all__ = ["ProcessGuard", "PROTECTED"]
