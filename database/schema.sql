-- Water Distribution Pump Station Control - Database Schema
-- Project 3 core app

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',  -- operator, supervisor, maintenance
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pressure_fluctuation_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    pressure_bar REAL NOT NULL,
    deviation_pct REAL NOT NULL,
    note TEXT
);

CREATE TABLE IF NOT EXISTS pump_fault_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    fault_code TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,       -- low, medium, high, critical
    acknowledged INTEGER NOT NULL DEFAULT 0,
    acknowledged_by TEXT,
    acknowledged_at TEXT,
    attachment_path TEXT
);

CREATE TABLE IF NOT EXISTS power_spike_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    power_kw REAL NOT NULL,
    threshold_kw REAL NOT NULL,
    duration_sec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pump_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pump_name TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'automatic',  -- automatic, manual
    target_rpm INTEGER NOT NULL DEFAULT 1450,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    filepath TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    description TEXT
);
