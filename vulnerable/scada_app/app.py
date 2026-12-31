"""
Water Distribution Pump Station Control - SCADA Web Application
CORE / CLEAN BASELINE (no intentional vulnerabilities yet)
------------------------------------------------------------
This is the functional starting point described in the project plan's
"Day 1-2" step. Vulnerabilities (SQLi, CSRF, path traversal, file
upload, XXE, direct PLC value tampering) get layered on top of this
in a separate "vulnerable/" copy, with a mirrored "patched/" copy -
this file stays as the shared reference for what "working correctly"
looks like.

Run:
    pip install -r requirements.txt
    python3 app.py
Then visit http://127.0.0.1:5000
(Make sure plc_modbus_server.py and plc_dnp3_server.py are running first.)
"""
import os
import sqlite3
import sys
from datetime import datetime
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "monitoring"))

import config
import plc_clients
from monitor import log_event, recent_events, attack_summary

app = Flask(__name__)
app.secret_key = config.SECRET_KEY


def get_db():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    import hashlib
    salt = "pump-station-static-salt"
    return hashlib.sha256((salt + password).encode()).hexdigest()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return wrapper


def client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr)


@app.before_request
def log_access():
    # Baseline access logging - every request shows up on the monitoring page.
    if request.endpoint not in ("static",):
        log_event(page=request.path, category="access", source_ip=client_ip())


# --------------------------------------------------------------------
# Auth
# --------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    if "username" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        db = get_db()
        # Parameterized query - this is the CLEAN baseline.
        row = db.execute(
            "SELECT * FROM users WHERE username = ? AND password_hash = ?",
            (username, hash_password(password)),
        ).fetchone()
        db.close()

        if row:
            session["username"] = row["username"]
            session["role"] = row["role"]
            log_event(page="/login", category="access", source_ip=client_ip(),
                      severity="info", details=f"successful login: {username}")
            next_url = request.args.get("next") or url_for("dashboard")
            return redirect(next_url)
        else:
            log_event(page="/login", category="access", source_ip=client_ip(),
                      severity="low", details=f"failed login attempt: {username}")
            flash("Invalid username or password.")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():
    modbus_data = plc_clients.read_modbus_plc()
    dnp3_data = plc_clients.read_dnp3_plc()

    db = get_db()
    cfg = db.execute("SELECT * FROM pump_config ORDER BY id DESC LIMIT 1").fetchone()
    recent_faults = db.execute(
        "SELECT * FROM pump_fault_logs ORDER BY id DESC LIMIT 5"
    ).fetchall()
    db.close()

    return render_template(
        "dashboard.html",
        modbus=modbus_data,
        dnp3=dnp3_data,
        cfg=cfg,
        recent_faults=recent_faults,
        now=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
    )


@app.route("/api/live-readings")
@login_required
def api_live_readings():
    """Polled by the dashboard page via JS to refresh numbers without a full reload."""
    modbus_data = plc_clients.read_modbus_plc()
    dnp3_data = plc_clients.read_dnp3_plc()
    return jsonify({"modbus": modbus_data, "dnp3": dnp3_data})


# --------------------------------------------------------------------
# Logs
# --------------------------------------------------------------------

@app.route("/logs/pressure")
@login_required
def pressure_logs():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM pressure_fluctuation_logs ORDER BY id DESC LIMIT 100"
    ).fetchall()
    db.close()
    return render_template("pressure_logs.html", rows=rows)


@app.route("/logs/power")
@login_required
def power_logs():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM power_spike_alerts ORDER BY id DESC LIMIT 100"
    ).fetchall()
    db.close()
    return render_template("power_logs.html", rows=rows)


# --------------------------------------------------------------------
# Pump faults (acknowledgement)
# --------------------------------------------------------------------

@app.route("/faults")
@login_required
def faults():
    """
    VULNERABILITY 1.2 - SQL Injection due to manual escaping instead of
    parameterization.

    Legitimate purpose: maintenance staff need to search the fault log by
    keyword or fault code (e.g. "bearing", "F-104") instead of scrolling
    through 150+ rows.

    The bug: instead of using a parameterized query (the safe way), the
    developer tried to "sanitize" the input themselves by replacing every
    single-quote with a backslash-quote, assuming that neutralizes it -
    a classic real-world anti-pattern. The problem: SQLite does NOT treat
    backslash as a string-escape character (only a doubled '' does), so
    this "escaping" does nothing at all. The attacker's quote still
    closes the string literal exactly as if no escaping had happened,
    and the rest of their input is executed as SQL.
    """
    db = get_db()
    search_q = request.args.get("q", "").strip()

    if search_q:
        # --- THE BUG: manual escaping instead of a parameterized query ---
        escaped_q = search_q.replace("'", "\\'")   # <-- looks like a fix, isn't one on SQLite
        sql = (
            "SELECT * FROM pump_fault_logs "
            f"WHERE description LIKE '%{escaped_q}%' OR fault_code LIKE '%{escaped_q}%' "
            "ORDER BY acknowledged ASC, id DESC LIMIT 150"
        )
        # ------------------------------------------------------------------

        suspicious_markers = ["UNION", "SELECT", "--", "' OR ", "'='", "DROP ", "INSERT ", "PRAGMA"]
        looks_suspicious = any(marker in search_q.upper() for marker in suspicious_markers)

        try:
            rows = db.execute(sql).fetchall()
            if looks_suspicious:
                log_event(
                    page="/faults", category="attack", source_ip=client_ip(),
                    attack_type="SQL Injection (manual-escaping bypass)", severity="critical",
                    details=f"search query={search_q!r}",
                )
        except sqlite3.Error as e:
            log_event(
                page="/faults", category="error", source_ip=client_ip(),
                severity="medium", details=f"DB error while searching: {e}",
            )
            flash("Search failed - please try a different term.")
            rows = []
    else:
        rows = db.execute(
            "SELECT * FROM pump_fault_logs ORDER BY acknowledged ASC, id DESC LIMIT 150"
        ).fetchall()

    db.close()
    return render_template("faults.html", rows=rows, search_q=search_q)


@app.route("/faults/<int:fault_id>/acknowledge", methods=["POST"])
@login_required
def acknowledge_fault(fault_id):
    db = get_db()
    db.execute(
        "UPDATE pump_fault_logs SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ? WHERE id = ?",
        (session["username"], datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"), fault_id),
    )
    db.commit()
    db.close()
    flash(f"Fault #{fault_id} acknowledged.")
    return redirect(url_for("faults"))


# --------------------------------------------------------------------
# Pump control (manual/automatic mode, target RPM, valve)
# --------------------------------------------------------------------

@app.route("/control", methods=["GET", "POST"])
@login_required
def control():
    if request.method == "POST":
        mode = request.form.get("mode", "automatic")
        plc_clients.write_modbus_mode(mode)

        if mode == "manual":
            try:
                rpm = int(request.form.get("target_rpm", 1450))
                plc_clients.write_modbus_rpm(rpm)
            except ValueError:
                flash("Invalid RPM value.")

        db = get_db()
        db.execute(
            "UPDATE pump_config SET mode = ?, target_rpm = ?, updated_at = ? WHERE id = (SELECT id FROM pump_config ORDER BY id DESC LIMIT 1)",
            (mode, request.form.get("target_rpm", 1450), datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")),
        )
        db.commit()
        db.close()
        log_event(page="/control", category="plc_write", source_ip=client_ip(),
                  severity="info", details=f"mode set to {mode} by {session['username']}")
        flash("Pump configuration updated.")
        return redirect(url_for("control"))

    db = get_db()
    cfg = db.execute("SELECT * FROM pump_config ORDER BY id DESC LIMIT 1").fetchone()
    db.close()
    dnp3_data = plc_clients.read_dnp3_plc()
    return render_template("control.html", cfg=cfg, dnp3=dnp3_data)


# --------------------------------------------------------------------
# Monitoring / security dashboard
# --------------------------------------------------------------------

@app.route("/monitoring")
@login_required
def monitoring():
    events = recent_events(limit=200)
    summary = attack_summary()
    return render_template("monitoring.html", events=events, summary=summary)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
