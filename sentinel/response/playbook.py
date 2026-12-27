"""处置剧本：把研判结论翻译成动作。

决策矩阵：
  真实攻击 + 评分达标        → 封禁 IP / 终止进程 / 隔离文件 / 通知
  疑似攻击 + 评分达标        → 通知 + 处置建议（是否封禁看 block_confirmed_only）
  误报                        → 只记录，不动任何东西
所有动作都写审计日志，dry-run 模式下记录"将要执行什么"。
"""
from __future__ import annotations

import threading
from typing import Any, Dict, List, Set, Tuple

from ..config import Config
from ..models import Action, Incident
from ..store import Store
from .firewall import Firewall
from .notifier import Notifier
from .process import ProcessGuard
from .quarantine import Quarantine


class Playbook:
    def __init__(self, cfg: Config, store: Store, firewall: Firewall,
                 guard: ProcessGuard, quarantine: Quarantine, notifier: Notifier):
        self.cfg = cfg
        self.store = store
        self.firewall = firewall
        self.guard = guard
        self.quarantine = quarantine
        self.notifier = notifier
        self.auto_block_min = int(cfg.get("response.auto_block_min_score", 70))
        self.confirmed_only = bool(cfg.get("response.block_confirmed_only", True))
        self._lock = threading.Lock()
        self._acted: Dict[str, Set[str]] = {}

    # ------------------------------------------------------------------
    def _once(self, inc_id: str, key: str) -> bool:
        with self._lock:
            done = self._acted.setdefault(inc_id, set())
            if key in done:
                return False
            done.add(key)
            return True

    def execute(self, inc: Incident, targets: Dict[str, List[Any]]) -> List[Action]:
        """targets: {"pids": [(pid, name, exe, reason)], "files": [(path, reason)]}"""
        actions: List[Action] = []
        verdict = (inc.verdict or {}).get("verdict", "")
        confirmed = verdict == "真实攻击"
        false_positive = verdict == "误报"

        if false_positive:
            return actions

        # ---- 封禁 IP ----
        if inc.entity_type == "ip" and inc.score >= self.auto_block_min:
            allow = confirmed or (not self.confirmed_only)
            if allow and self._once(inc.id, f"block:{inc.entity}"):
                minutes = self.firewall.minutes_for(inc.severity)
                reason = f"{inc.verdict.get('attack_type') or '高危攻击'}（事件单 {inc.id}）"
                res = self.firewall.block(inc.entity, minutes, reason, inc.id)
                actions.append(self._record(inc, "block_ip", inc.entity,
                                            f"封禁 {minutes} 分钟：{reason}", res))

        # ---- 终止进程 ----
        for pid, name, exe, why in targets.get("pids", []):
            if inc.score < 60 and not confirmed:
                continue
            if not self._once(inc.id, f"kill:{pid}"):
                continue
            res = self.guard.kill(pid, name, exe, why)
            actions.append(self._record(inc, "kill_process", f"{name}({pid})", why, res))

        # ---- 隔离文件 ----
        for path, why in targets.get("files", []):
            if inc.score < 60 and not confirmed:
                continue
            if not self._once(inc.id, f"quarantine:{path}"):
                continue
            res = self.quarantine.isolate(path, why, inc.id)
            actions.append(self._record(inc, "quarantine", path, why, res))

        # ---- 通知 ----
        # 首次立即通知；之后只有升级到严重才再推一次，避免同一事件单刷屏
        with self._lock:
            done = self._acted.setdefault(inc.id, set())
            notify_key = ""
            if "notify" not in done:
                notify_key = "notify"
            elif inc.severity == "critical" and "notify:critical" not in done:
                notify_key = "notify:critical"
            if notify_key:
                done.add(notify_key)
        if notify_key and self.notifier.wants(inc.severity):
            act = Action(
                incident_id=inc.id, action="notify", target=inc.entity,
                detail=f"推送 {inc.severity} 级事件单", dry_run=False, ok=True,
                result="已推送" if self.notifier.console else "仅记录",
            )
            self.store.save_action(act)
            actions.append(act)
            self.notifier.notify(inc, actions)
        return actions

    def _record(self, inc: Incident, action: str, target: str, detail: str,
                res: Dict[str, Any]) -> Action:
        act = Action(
            incident_id=inc.id, action=action, target=target, detail=detail,
            dry_run=bool(res.get("dry_run", False)),
            ok=bool(res.get("ok", False)),
            result=str(res.get("output", ""))[:400],
        )
        self.store.save_action(act)
        return act

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {"tracked_incidents": len(self._acted),
                    "auto_block_min_score": self.auto_block_min,
                    "confirmed_only": self.confirmed_only}


__all__ = ["Playbook"]
