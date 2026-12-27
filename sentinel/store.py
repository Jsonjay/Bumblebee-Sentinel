"""SQLite 持久化：events / alerts / incidents / actions / blocks 五张表。"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

from .models import Action, Alert, Event, Incident

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ts REAL, source TEXT, kind TEXT, fields TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(source);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, event_id TEXT, rule_id TEXT, rule_name TEXT,
    source TEXT, entity TEXT, severity TEXT, score INTEGER, ts REAL,
    tags TEXT, mitre TEXT, descr TEXT, evidence TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_entity ON alerts(entity);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY, entity TEXT, entity_type TEXT, score INTEGER,
    severity TEXT, status TEXT, first_ts REAL, last_ts REAL, tags TEXT,
    kill_chain TEXT, analyst TEXT, verdict TEXT, alert_count INTEGER,
    event_count INTEGER, rule_ids TEXT, event_ids TEXT
);
CREATE INDEX IF NOT EXISTS idx_inc_last ON incidents(last_ts);

CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY, incident_id TEXT, action TEXT, target TEXT,
    detail TEXT, dry_run INTEGER, ok INTEGER, result TEXT, ts REAL
);
CREATE INDEX IF NOT EXISTS idx_actions_ts ON actions(ts);

CREATE TABLE IF NOT EXISTS blocks (
    ip TEXT PRIMARY KEY, reason TEXT, incident_id TEXT, minutes INTEGER,
    expires REAL, created REAL, active INTEGER
);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.commit()

    # ---------- 写入 ----------
    def save_event(self, ev: Event) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO events(id,ts,source,kind,fields) VALUES(?,?,?,?,?)",
                (ev.id, ev.ts, ev.source, ev.kind, json.dumps(ev.fields, ensure_ascii=False)),
            )
            self._conn.commit()

    def save_alert(self, al: Alert) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO alerts"
                "(id,event_id,rule_id,rule_name,source,entity,severity,score,ts,tags,mitre,descr,evidence)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (al.id, al.event_id, al.rule_id, al.rule_name, al.source, al.entity,
                 al.severity, al.score, al.ts, json.dumps(al.tags, ensure_ascii=False),
                 al.mitre, al.desc, al.evidence),
            )
            self._conn.commit()

    def save_incident(self, inc: Incident) -> None:
        d = inc.to_dict()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO incidents"
                "(id,entity,entity_type,score,severity,status,first_ts,last_ts,tags,kill_chain,"
                "analyst,verdict,alert_count,event_count,rule_ids,event_ids)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (d["id"], d["entity"], d["entity_type"], d["score"], d["severity"], d["status"],
                 d["first_ts"], d["last_ts"], json.dumps(d["tags"], ensure_ascii=False),
                 json.dumps(d["kill_chain"], ensure_ascii=False), d["analyst"],
                 json.dumps(d["verdict"], ensure_ascii=False), d["alert_count"],
                 d["event_count"], json.dumps(d["rule_ids"], ensure_ascii=False),
                 json.dumps(inc.event_ids[-200:], ensure_ascii=False)),
            )
            self._conn.commit()

    def update_incident_verdict(self, inc_id: str, verdict: Dict[str, Any],
                                analyst: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE incidents SET verdict=?, analyst=?, status=? WHERE id=?",
                (json.dumps(verdict, ensure_ascii=False), analyst, status, inc_id),
            )
            self._conn.commit()

    def save_action(self, act: Action) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO actions"
                "(id,incident_id,action,target,detail,dry_run,ok,result,ts) VALUES(?,?,?,?,?,?,?,?,?)",
                (act.id, act.incident_id, act.action, act.target, act.detail,
                 int(act.dry_run), int(act.ok), act.result, act.ts),
            )
            self._conn.commit()

    def add_block(self, ip: str, reason: str, incident_id: str, minutes: int) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO blocks(ip,reason,incident_id,minutes,expires,created,active)"
                " VALUES(?,?,?,?,?,?,1)",
                (ip, reason, incident_id, minutes, now + minutes * 60, now),
            )
            self._conn.commit()

    def deactivate_block(self, ip: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE blocks SET active=0 WHERE ip=?", (ip,))
            self._conn.commit()

    def active_blocks(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM blocks WHERE active=1 ORDER BY created DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM blocks WHERE ip=? AND active=1", (ip,)
            ).fetchone()
        return row is not None

    # ---------- 查询 ----------
    def _rows(self, sql: str, args: tuple = ()) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [self._decode(dict(r)) for r in rows]

    @staticmethod
    def _decode(d: Dict[str, Any]) -> Dict[str, Any]:
        for k in ("fields", "tags", "kill_chain", "verdict", "rule_ids", "event_ids"):
            if k in d and isinstance(d[k], str):
                try:
                    d[k] = json.loads(d[k])
                except (ValueError, TypeError):
                    pass
        for k in ("dry_run", "ok", "active"):
            if k in d and d[k] is not None:
                d[k] = bool(d[k])
        if "descr" in d:
            d["desc"] = d.pop("descr")
        return d

    def recent_events(self, limit: int = 100, source: str = "") -> List[Dict[str, Any]]:
        if source:
            return self._rows(
                "SELECT * FROM events WHERE source=? ORDER BY ts DESC LIMIT ?", (source, limit)
            )
        return self._rows("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,))

    def get_events(self, ids: List[str]) -> List[Dict[str, Any]]:
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        return self._rows(f"SELECT * FROM events WHERE id IN ({marks})", tuple(ids))

    def recent_alerts(self, limit: int = 200) -> List[Dict[str, Any]]:
        return self._rows("SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,))

    def alerts_for_incident(self, entity: str, since: float) -> List[Dict[str, Any]]:
        return self._rows(
            "SELECT * FROM alerts WHERE entity=? AND ts>=? ORDER BY ts ASC", (entity, since)
        )

    def recent_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self._rows("SELECT * FROM incidents ORDER BY last_ts DESC LIMIT ?", (limit,))

    def get_incident(self, inc_id: str) -> Optional[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM incidents WHERE id=?", (inc_id,))
        return rows[0] if rows else None

    def recent_actions(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self._rows("SELECT * FROM actions ORDER BY ts DESC LIMIT ?", (limit,))

    def actions_for_incident(self, inc_id: str) -> List[Dict[str, Any]]:
        return self._rows(
            "SELECT * FROM actions WHERE incident_id=? ORDER BY ts ASC", (inc_id,)
        )

    def counts(self) -> Dict[str, int]:
        out = {}
        with self._lock:
            for t in ("events", "alerts", "incidents", "actions"):
                out[t] = self._conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            out["blocks"] = self._conn.execute(
                "SELECT COUNT(*) FROM blocks WHERE active=1"
            ).fetchone()[0]
        return out

    def series(self, minutes: int = 30, buckets: int = 30) -> List[Dict[str, Any]]:
        """按时间分桶的事件/告警计数，用于看板时间线。"""
        now = time.time()
        start = now - minutes * 60
        step = (minutes * 60) / buckets
        ev = self._rows("SELECT ts FROM events WHERE ts>=?", (start,))
        al = self._rows("SELECT ts FROM alerts WHERE ts>=?", (start,))
        out = []
        for i in range(buckets):
            lo = start + i * step
            hi = lo + step
            out.append({
                "t": round(lo, 1),
                "events": sum(1 for r in ev if lo <= r["ts"] < hi),
                "alerts": sum(1 for r in al if lo <= r["ts"] < hi),
            })
        return out

    def tag_distribution(self, limit: int = 12) -> List[Dict[str, Any]]:
        counts: Dict[str, int] = {}
        for row in self.recent_alerts(2000):
            for t in row.get("tags") or []:
                counts[t] = counts.get(t, 0) + 1
        items = sorted(counts.items(), key=lambda kv: -kv[1])[:limit]
        return [{"tag": k, "count": v} for k, v in items]

    def top_entities(self, limit: int = 8) -> List[Dict[str, Any]]:
        rows = self._rows(
            "SELECT entity, COUNT(*) c, MAX(score) s FROM alerts GROUP BY entity"
            " ORDER BY c DESC LIMIT ?", (limit,)
        )
        return [{"entity": r["entity"], "count": r["c"], "max_score": r["s"]} for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
