"""配置：JSON 文件 + 点号路径访问，全部带默认值，缺字段不会崩。"""
from __future__ import annotations

import copy
import json
import os
from typing import Any, Dict, List

DEFAULT: Dict[str, Any] = {
    "agent": {
        "name": "大黄蜂哨兵 Sentinel",
        "listen_host": "127.0.0.1",
        "listen_port": 8090,
        "db": "data/sentinel.db",
        "log_level": "info",
    },
    "collectors": {
        "web_log": {
            "enabled": True,
            "paths": ["lab/logs/access.log"],
            "poll_interval": 0.4,
            "from_end": True,
        },
        "host": {
            "enabled": True,
            "poll_interval": 2.0,
            "watch_dirs": ["lab/webroot"],
            "suspicious_ext": [
                ".jsp", ".jspx", ".php", ".phtml", ".aspx", ".ashx",
                ".exe", ".dll", ".sh", ".bat", ".ps1", ".vbs", ".jar", ".war",
            ],
        },
        "auth": {
            "enabled": True,
            # file: tail JSONL 认证日志；evtx: Windows 安全日志；auto: 优先 evtx 失败降级 file
            "mode": "auto",
            "paths": ["lab/logs/auth.jsonl"],
            "poll_interval": 1.0,
            "evtx_max": 50,
        },
        "net": {
            "enabled": True,
            "poll_interval": 2.0,
            "ignore_loopback": True,
            "pcap_paths": [],
        },
    },
    "detect": {
        "min_alert_score": 20,
        "incident_window": 600,      # 关联时间窗（秒）
        "escalate_per_tag": 8,       # 每多一类攻击标签加多少分
        "multi_stage_bonus": 15,     # 命中多阶段攻击链的额外加分
        "rate_threshold": 60,        # 单 IP 每分钟请求数超过即异常
        "fail_threshold": 6,         # 单 IP 登录失败次数阈值
        "portscan_threshold": 6,     # 单 IP 触达不同端口数阈值
        "notfound_ratio": 0.6,       # 404 占比阈值
        "notfound_min": 8,           # 触发 404 占比的最小样本数
    },
    "brain": {
        "enabled": False,
        "base_url": "",          # 例: https://api.openai.com/v1 或 http://127.0.0.1:11434/v1
        "api_key": "",
        "model": "",
        "timeout": 25,
        "max_per_minute": 6,
        "min_score": 55,          # 低于此分数的事件单不做 LLM 研判
        "max_evidence": 12,
    },
    "response": {
        "dry_run": True,          # 默认只演练不落地，确认效果后再开
        "auto_block_min_score": 70,
        "block_minutes": {"critical": 1440, "high": 360, "medium": 60, "low": 15},
        "whitelist": ["127.0.0.1", "::1", "0.0.0.0", "localhost"],
        "kill_process": True,
        "quarantine": True,
        "quarantine_dir": "data/quarantine",
        "block_confirmed_only": True,   # 只对研判为真实攻击的事件单封禁
    },
    "notify": {
        "console": True,
        "min_severity": "medium",
        "email": {
            "enabled": False,
            "smtp_host": "",
            "smtp_port": 465,
            "use_ssl": True,
            "username": "",
            "password": "",
            "from": "",
            "to": [],
        },
        "wecom": {"enabled": False, "webhook": ""},
    },
}


class Config:
    def __init__(self, data: Dict[str, Any] | None = None):
        self.data = copy.deepcopy(DEFAULT)
        if data:
            _deep_merge(self.data, data)

    # ---- 读取 ----
    def get(self, path: str, default: Any = None) -> Any:
        cur: Any = self.data
        for part in path.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur

    def set(self, path: str, value: Any) -> None:
        parts = path.split(".")
        cur = self.data
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        cur[parts[-1]] = value

    def section(self, name: str) -> Dict[str, Any]:
        return self.data.get(name, {})

    # ---- 加载 / 保存 ----
    @classmethod
    def load(cls, path: str | None) -> "Config":
        if not path or not os.path.exists(path):
            return cls()
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))

    def save(self, path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=2)

    def path(self, rel: str) -> str:
        """把配置里的相对路径解析为绝对路径（相对工作目录）。"""
        return rel if os.path.isabs(rel) else os.path.abspath(rel)

    def as_list(self, path: str) -> List[Any]:
        v = self.get(path, [])
        return v if isinstance(v, list) else [v]


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> None:
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v
