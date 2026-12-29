# Project 3 - Water Distribution Pump Station Control (Core App)

This is the **clean baseline** system: a working SCADA web app, two
separate simulated PLCs (one Modbus TCP, one DNP3), a seeded database,
and the start of a monitoring/logging system. No intentional
vulnerabilities yet — that's the next phase, built as separate
`vulnerable/` and `patched/` copies of `scada_app/`.

## What's here

```
project3/
├── database/
│   ├── schema.sql        # table definitions
│   ├── populate.py       # builds + fills pump_station.db with 100+ fake records
│   └── pump_station.db   # generated (run populate.py to (re)create it)
├── plc_modbus/
│   ├── plc_modbus_server.py   # simulated Modbus TCP PLC (pump RPM/pressure/power)
│   └── requirements.txt
├── plc_dnp3/
│   ├── plc_dnp3_server.py     # simulated DNP3 PLC (valve/flow/secondary pressure)
│   └── dnp3_test_client.py    # manual test script (not part of the app)
├── scada_app/
│   ├── app.py            # Flask web app (login, dashboard, faults, logs, control)
│   ├── config.py
│   ├── plc_clients.py    # talks to both PLCs from the web app
│   ├── templates/
│   └── requirements.txt
├── monitoring/
│   └── monitor.py        # shared event-logging module (used by scada_app now,
│                          # will be used by every vulnerable page later)
└── README.md
```

## How to run it (3 terminals)

```bash
# 1. Build the database (only needed once, or whenever you want fresh data)
cd database && python3 populate.py

# 2. Start the Modbus PLC
cd plc_modbus && pip install -r requirements.txt && python3 plc_modbus_server.py

# 3. Start the DNP3 PLC (separate terminal)
cd plc_dnp3 && python3 plc_dnp3_server.py

# 4. Start the web app (separate terminal)
cd scada_app && pip install -r requirements.txt && python3 app.py
```

Then open **http://127.0.0.1:5000** and log in with one of the seed accounts
printed by `populate.py` (e.g. `operator1` / `Operator!2026`).

## Why it's split like this

The assignment requires the PLCs to be **separate codebases on their own
IP/port**, which is why they're standalone scripts, not part of the Flask
app. It also requires **two different OT protocols** (Modbus TCP and
DNP3), which is why there are two separate simulators instead of one.

A real DNP3 stack (`opendnp3`/`pydnp3`) needs a C++ build toolchain that
isn't available in most quick dev setups, so `plc_dnp3_server.py` is a
small, clearly-documented simplified DNP3-style implementation (real
framing/CRC concept, function codes for read/write) — call this out
honestly in the report as "simplified DNP3 for teaching purposes," which
is a normal and accepted approach for this kind of course project.

## What's next (not built yet)

Per the assignment and our plan:
1. Make a `vulnerable/` copy of `scada_app/` and add, one page at a time:
   path traversal, SQL injection (manual-escaping anti-pattern), missing
   CSRF protection, unrestricted file upload, XXE → RCE, and the two
   "silent PLC value change" scenarios (Modbus + DNP3).
2. Make a `patched/` copy with each flaw fixed and documented.
3. Expand `monitoring/monitor.py` usage so every vulnerable route logs a
   classified attack event (it already supports this - vulnerable routes
   just need to call `log_event(..., category="attack", attack_type=...)`).
4. Dockerize both versions.
5. Pentest both versions with Burp Suite / SQLmap / etc., record results.
6. Write the report and record the video.

## Seed accounts

Run `populate.py` to see the generated username/password list in the
terminal output (it's intentionally not hardcoded here since the script
can be re-run to reset data).
