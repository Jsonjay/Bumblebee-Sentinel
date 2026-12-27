"""告警通知：控制台 / 邮件 / 企业微信机器人。"""
from __future__ import annotations

import json
import smtplib
import sys
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any, Dict, List, Optional

from ..config import Config
from ..models import Action, Incident, SEVERITY_LABEL, SEVERITY_ORDER

COLORS = {
    "critical": "\033[1;31m", "high": "\033[0;31m", "medium": "\033[0;33m",
    "low": "\033[0;36m", "info": "\033[0;37m", "reset": "\033[0m",
}


class Notifier:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.console = bool(cfg.get("notify.console", True))
        self.min_severity = str(cfg.get("notify.min_severity", "medium"))
        self.email_cfg = cfg.get("notify.email", {}) or {}
        self.wecom_cfg = cfg.get("notify.wecom", {}) or {}
        self.stats = {"console": 0, "email": 0, "wecom": 0, "errors": 0}
        self.last_error = ""

    # ------------------------------------------------------------------
    def _should(self, severity: str) -> bool:
        return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(self.min_severity, 1)

    def wants(self, severity: str) -> bool:
        """该严重度是否会真的推送（供剧本决定是否记录通知动作）。"""
        return self._should(severity)

    def render(self, inc: Incident, actions: List[Action]) -> str:
        v = inc.verdict or {}
        lines = [
            f"【{SEVERITY_LABEL.get(inc.severity, inc.severity)}】安全事件单 {inc.id}",
            f"攻击实体：{inc.entity}（{inc.entity_type}）",
            f"综合评分：{inc.score}/100    告警数：{len(inc.alerts)}",
            f"攻击阶段：{' → '.join(inc.kill_chain) or '-'}",
            f"命中标签：{'、'.join(inc.tags) or '-'}",
        ]
        if v:
            lines += [
                f"研判结论：{v.get('verdict', '-')}（置信度 {v.get('confidence', '-')}%）"
                f"  研判方：{inc.analyst}",
                f"攻击类型：{v.get('attack_type', '-')}",
                f"摘要：{v.get('summary', '-')}",
            ]
        if actions:
            lines.append("已执行处置：")
            for a in actions:
                mark = "演练" if a.dry_run else "已执行"
                lines.append(f"  - [{mark}] {a.action} → {a.target}：{a.result}")
        return "\n".join(lines)

    def notify(self, inc: Incident, actions: List[Action]) -> None:
        if not self._should(inc.severity):
            return
        text = self.render(inc, actions)
        if self.console:
            self._console(inc.severity, text)
        if self.email_cfg.get("enabled"):
            self._email(inc, text)
        if self.wecom_cfg.get("enabled") and self.wecom_cfg.get("webhook"):
            self._wecom(inc, text)

    # ------------------------------------------------------------------
    def _console(self, severity: str, text: str) -> None:
        self.stats["console"] += 1
        color = COLORS.get(severity, "") if sys.stdout.isatty() else ""
        reset = COLORS["reset"] if color else ""
        print(f"\n{color}{'=' * 68}\n{text}\n{'=' * 68}{reset}", flush=True)

    def _email(self, inc: Incident, text: str) -> None:
        c = self.email_cfg
        to = c.get("to") or []
        if not c.get("smtp_host") or not to:
            self.last_error = "邮件未配置 smtp_host 或收件人"
            return
        msg = EmailMessage()
        msg["Subject"] = f"[{SEVERITY_LABEL.get(inc.severity, '')}] 安全告警 {inc.entity} - {inc.id}"
        msg["From"] = c.get("from") or c.get("username") or "sentinel@localhost"
        msg["To"] = ", ".join(to)
        msg.set_content(text)
        try:
            port = int(c.get("smtp_port", 465))
            if c.get("use_ssl", True):
                server: Any = smtplib.SMTP_SSL(c["smtp_host"], port, timeout=15)
            else:
                server = smtplib.SMTP(c["smtp_host"], port, timeout=15)
                server.starttls()
            with server:
                if c.get("username"):
                    server.login(c["username"], c.get("password", ""))
                server.send_message(msg)
            self.stats["email"] += 1
        except (smtplib.SMTPException, OSError) as exc:
            self.stats["errors"] += 1
            self.last_error = f"邮件发送失败: {exc}"

    def _wecom(self, inc: Incident, text: str) -> None:
        body = json.dumps({
            "msgtype": "markdown",
            "markdown": {"content": text.replace("\n", "\n> ")},
        }).encode("utf-8")
        req = urllib.request.Request(
            self.wecom_cfg["webhook"], data=body,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
            self.stats["wecom"] += 1
        except (urllib.error.URLError, OSError) as exc:
            self.stats["errors"] += 1
            self.last_error = f"企业微信推送失败: {exc}"

    def status(self) -> Dict[str, Any]:
        return {
            "console": self.console,
            "email": bool(self.email_cfg.get("enabled")),
            "wecom": bool(self.wecom_cfg.get("enabled")),
            "min_severity": self.min_severity,
            "last_error": self.last_error,
            **self.stats,
        }


__all__ = ["Notifier"]
