"""文件隔离：保留证据（副本 + SHA256 + 元数据），再把原文件移出原位置。

不删除任何东西——隔离区里的样本和元数据就是事后取证的依据。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from typing import Any, Dict

from ..config import Config


class Quarantine:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.enabled = bool(cfg.get("response.quarantine", True))
        self.dry_run = bool(cfg.get("response.dry_run", True))
        self.dir = cfg.path(str(cfg.get("response.quarantine_dir", "data/quarantine")))
        os.makedirs(self.dir, exist_ok=True)
        self.stats = {"isolated": 0, "skipped": 0, "failed": 0}

    @staticmethod
    def _sha256(path: str) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
        except OSError:
            return ""
        return h.hexdigest()

    def isolate(self, path: str, reason: str = "", incident_id: str = "") -> Dict[str, Any]:
        if not self.enabled:
            self.stats["skipped"] += 1
            return {"ok": False, "skipped": True, "output": "配置已关闭文件隔离"}
        if not os.path.isfile(path):
            self.stats["skipped"] += 1
            return {"ok": False, "skipped": True, "output": f"文件不存在: {path}"}

        name = os.path.basename(path)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        digest = self._sha256(path)
        dest = os.path.join(self.dir, f"{stamp}_{digest[:12]}_{name}")
        meta = {
            "original_path": os.path.abspath(path),
            "quarantined_path": dest,
            "sha256": digest,
            "size": os.path.getsize(path),
            "reason": reason,
            "incident_id": incident_id,
            "isolated_at": time.time(),
        }

        if self.dry_run:
            self.stats["isolated"] += 1
            return {"ok": True, "dry_run": True,
                    "output": f"[演练] 将隔离 {name} → {dest}（sha256 {digest[:16]}…）",
                    "meta": meta}
        try:
            shutil.copy2(path, dest)
            meta_path = dest + ".json"
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(meta, f, ensure_ascii=False, indent=2)
            os.replace(path, dest + ".removed")
            self.stats["isolated"] += 1
            return {"ok": True, "output": f"已隔离 {name} → {dest}", "meta": meta}
        except OSError as exc:
            self.stats["failed"] += 1
            return {"ok": False, "output": f"隔离失败: {exc}"}

    def list_samples(self) -> Dict[str, Any]:
        try:
            files = sorted(os.listdir(self.dir))
        except OSError:
            files = []
        return {"dir": self.dir, "count": len(files), "files": files[:200]}

    def status(self) -> Dict[str, Any]:
        return {"enabled": self.enabled, "dry_run": self.dry_run, "dir": self.dir, **self.stats}


__all__ = ["Quarantine"]
