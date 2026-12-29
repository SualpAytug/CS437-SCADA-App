"""
Population script - Water Distribution Pump Station Control
Fills the SQLite database with a realistic baseline of records:
 - 1 admin + a handful of operator/supervisor/maintenance accounts
 - 100+ pressure fluctuation logs
 - 100+ pump fault logs (mix of acknowledged / unacknowledged)
 - 100+ power spike alerts
 - pump configuration row

Run this once to create/reset database/pump_station.db
"""
import sqlite3
import random
import hashlib
import os
from datetime import datetime, timedelta

DB_PATH = os.path.join(os.path.dirname(__file__), "pump_station.db")
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")

FAULT_CODES = [
    ("F-101", "Pump bearing over-temperature", "high"),
    ("F-102", "Loss of prime detected", "critical"),
    ("F-103", "Vibration threshold exceeded", "medium"),
    ("F-104", "Motor overload trip", "critical"),
    ("F-105", "Discharge pressure low", "medium"),
    ("F-106", "Suction strainer differential high", "low"),
    ("F-107", "VFD communication timeout", "high"),
    ("F-108", "Seal leak sensor triggered", "high"),
]

NOTES = [
    "Transient spike during startup sequence",
    "Normal diurnal demand variation",
    "Observed during scheduled maintenance window",
    "Correlates with downstream valve operation",
    "No corrective action required",
    "Flagged for engineer review",
]


def random_timestamp(days_back=90):
    now = datetime.utcnow()
    delta = timedelta(
        days=random.randint(0, days_back),
        hours=random.randint(0, 23),
        minutes=random.randint(0, 59),
        seconds=random.randint(0, 59),
    )
    return (now - delta).strftime("%Y-%m-%d %H:%M:%S")


def hash_password(password: str) -> str:
    # NOTE: salted hash for the *patched* baseline accounts.
    # The vulnerable version of the app may intentionally weaken this -
    # that change belongs in the vulnerable branch, not here.
    salt = "pump-station-static-salt"
    return hashlib.sha256((salt + password).encode()).hexdigest()


def build_database():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    with open(SCHEMA_PATH, "r") as f:
        cur.executescript(f.read())

    # --- Users ---
    users = [
        ("operator1", "Operator!2026", "operator"),
        ("operator2", "Operator!2026", "operator"),
        ("supervisor1", "Supervisor!2026", "supervisor"),
        ("maintenance1", "Maintenance!2026", "maintenance"),
        ("admin", "Admin!2026", "supervisor"),
    ]
    for username, pw, role in users:
        cur.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, hash_password(pw), role, random_timestamp(365)),
        )

    # --- Pressure fluctuation logs (100+) ---
    for _ in range(140):
        pressure = round(random.uniform(3.2, 7.8), 2)
        baseline = 5.5
        deviation = round(((pressure - baseline) / baseline) * 100, 2)
        note = random.choice(NOTES) if abs(deviation) > 15 else None
        cur.execute(
            "INSERT INTO pressure_fluctuation_logs (timestamp, pressure_bar, deviation_pct, note) VALUES (?, ?, ?, ?)",
            (random_timestamp(), pressure, deviation, note),
        )

    # --- Pump fault logs (100+) ---
    for _ in range(110):
        code, desc, severity = random.choice(FAULT_CODES)
        ack = random.random() < 0.6
        ack_by = random.choice(["operator1", "operator2", "supervisor1"]) if ack else None
        ts = random_timestamp()
        ack_at = None
        if ack:
            ack_at = (
                datetime.strptime(ts, "%Y-%m-%d %H:%M:%S") + timedelta(minutes=random.randint(2, 180))
            ).strftime("%Y-%m-%d %H:%M:%S")
        cur.execute(
            """INSERT INTO pump_fault_logs
               (timestamp, fault_code, description, severity, acknowledged, acknowledged_by, acknowledged_at, attachment_path)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (ts, code, desc, severity, int(ack), ack_by, ack_at, None),
        )

    # --- Power spike alerts (100+) ---
    for _ in range(105):
        power = round(random.uniform(45.0, 120.0), 1)
        threshold = 90.0
        duration = random.randint(5, 600)
        cur.execute(
            "INSERT INTO power_spike_alerts (timestamp, power_kw, threshold_kw, duration_sec) VALUES (?, ?, ?, ?)",
            (random_timestamp(), power, threshold, duration),
        )

    # --- Pump configuration ---
    cur.execute(
        "INSERT INTO pump_config (pump_name, mode, target_rpm, updated_at) VALUES (?, ?, ?, ?)",
        ("Pump Station - District Line A", "automatic", 1450, random_timestamp(10)),
    )

    conn.commit()
    conn.close()
    print(f"Database built at {DB_PATH}")
    print("Seed accounts (username / password):")
    for username, pw, role in users:
        print(f"  {username:14s} / {pw:18s} ({role})")


if __name__ == "__main__":
    build_database()
