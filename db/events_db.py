
"""
Simple SQLite-backed event store for alerts and mitigation actions.
Usage:
  from db.events_db import AlertsDB
  db = AlertsDB("events.db")
  db.insert_alert({...})
  db.list_alerts(limit=100)
"""
import sqlite3, json, time, os
from typing import Optional, List, Dict

class AlertsDB:
    def __init__(self, path="events.db"):
        self.path = path
        self._ensure_db()

    def _conn(self):
        return sqlite3.connect(self.path, check_same_thread=False)

    def _ensure_db(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        c = self._conn()
        cur = c.cursor()
        cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL,
            severity TEXT,
            kind TEXT,
            summary TEXT,
            details TEXT,
            detection_json TEXT
        )
        """)
        cur.execute("""
        CREATE TABLE IF NOT EXISTS actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER,
            timestamp REAL,
            action TEXT,
            result TEXT,
            FOREIGN KEY(alert_id) REFERENCES alerts(id)
        )
        """)
        c.commit()
        c.close()

    def insert_alert(self, severity: str, kind: str, summary: str, details: Dict, detection: Dict) -> int:
        c = self._conn()
        cur = c.cursor()
        ts = time.time()
        cur.execute("INSERT INTO alerts (timestamp,severity,kind,summary,details,detection_json) VALUES (?,?,?,?,?,?)",
                    (ts, severity, kind, summary, json.dumps(details), json.dumps(detection)))
        aid = cur.lastrowid
        c.commit()
        c.close()
        return aid

    def list_alerts(self, limit: int = 100) -> List[Dict]:
        c = self._conn()
        cur = c.cursor()
        cur.execute("SELECT id,timestamp,severity,kind,summary,details,detection_json FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        c.close()
        out = []
        for r in rows:
            out.append({
                "id": r[0],
                "timestamp": r[1],
                "severity": r[2],
                "kind": r[3],
                "summary": r[4],
                "details": json.loads(r[5]) if r[5] else {},
                "detection": json.loads(r[6]) if r[6] else {}
            })
        return out

    def insert_action(self, alert_id: int, action: str, result: Dict):
        c = self._conn()
        cur = c.cursor()
        ts = time.time()
        cur.execute("INSERT INTO actions (alert_id,timestamp,action,result) VALUES (?,?,?,?)",
                    (alert_id, ts, action, json.dumps(result)))
        aid = cur.lastrowid
        c.commit()
        c.close()
        return aid

    def list_actions_for_alert(self, alert_id: int):
        c = self._conn()
        cur = c.cursor()
        cur.execute("SELECT id,timestamp,action,result FROM actions WHERE alert_id=? ORDER BY id DESC", (alert_id,))
        rows = cur.fetchall()
        c.close()
        out = []
        for r in rows:
            out.append({"id": r[0], "timestamp": r[1], "action": r[2], "result": json.loads(r[3]) if r[3] else {}})
        return out
