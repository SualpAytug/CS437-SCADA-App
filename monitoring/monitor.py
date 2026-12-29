"""
Monitoring / security-event logging module.
---------------------------------------------
Shared by both the vulnerable and patched versions of the app (you'll
point both at this same approach, each with its own events.db).

Right now, in the CLEAN core app, this just records ordinary request
and PLC-access activity so the dashboard has real data to show.
Once the vulnerabilities are layered in, each vulnerable route calls
log_event(..., category="attack", attack_type="SQL Injection", ...)
(or similar) so the monitoring page can classify and display them,
per the assignment requirement that every vulnerability/abuse/attack
and access point be observable here.
"""
import sqlite3
import os
import threading
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "events.db")
_lock = threading.Lock()


def _get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT,
            page TEXT NOT NULL,
            category TEXT NOT NULL,      -- 'access', 'plc_read', 'plc_write', 'attack', 'error'
            attack_type TEXT,            -- e.g. 'SQL Injection', 'CSRF', 'Path Traversal', NULL if not an attack
            severity TEXT,               -- 'info', 'low', 'medium', 'high', 'critical'
            details TEXT
        )
    """)
    return conn


def log_event(page, category, source_ip=None, attack_type=None, severity="info", details=None):
    with _lock:
        conn = _get_conn()
        conn.execute(
            "INSERT INTO events (timestamp, source_ip, page, category, attack_type, severity, details) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"), source_ip, page, category, attack_type, severity, details),
        )
        conn.commit()
        conn.close()


def recent_events(limit=200, category=None):
    conn = _get_conn()
    conn.row_factory = sqlite3.Row
    if category:
        rows = conn.execute(
            "SELECT * FROM events WHERE category = ? ORDER BY id DESC LIMIT ?", (category, limit)
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def attack_summary():
    """Count of events per attack_type, for the classification view."""
    conn = _get_conn()
    rows = conn.execute(
        "SELECT attack_type, severity, COUNT(*) as cnt FROM events "
        "WHERE category = 'attack' GROUP BY attack_type, severity ORDER BY cnt DESC"
    ).fetchall()
    conn.close()
    return [{"attack_type": r[0], "severity": r[1], "count": r[2]} for r in rows]
