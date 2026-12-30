# CS437 - Water Distribution Pump Station Control (SCADA)

A simulated SCADA (Supervisory Control and Data Acquisition) system for a
district water pump station, built for the CS437 OT Security course
assignment. The project models a realistic operational technology (OT)
environment: a web-based control panel talking to two independent,
simulated field PLCs over two different industrial protocols.

Developed and maintained for CS437 Assignment - OT Security.

## Current status

This repository currently holds the **clean baseline** version of the
system: a fully working SCADA web app, two separate simulated PLCs, a
seeded database, and a monitoring/logging system — with **no intentional
vulnerabilities yet**. Vulnerabilities and their corresponding patches are
being added next, as a separate `vulnerable/` and `patched/` copy of the
web app, per vulnerability.

## System overview

- **SCADA web app** - Flask-based control panel: operator login, a live
  dashboard, pump fault alarm acknowledgement, pressure/power history
  logs, manual/automatic pump control, and a security monitoring page.
- **Modbus TCP PLC (simulated)** - its own process and port, represents
  the primary pump controller (RPM, line pressure, power consumption).
- **DNP3 PLC (simulated)** - its own process, port and codebase,
  represents an auxiliary field device (valve position, flow rate,
  secondary pressure). Implemented as a simplified, clearly-documented
  DNP3-style protocol, since a full spec-compliant DNP3 stack needs a C++
  toolchain that isn't available in a typical dev environment.
- **Database** - SQLite, seeded with 100+ realistic pressure, fault and
  power-alert records plus a handful of operator/supervisor/maintenance
  accounts.
- **Monitoring system** - a shared event log used by the web app today,
  and by every vulnerability page going forward, so attacks/abuse can be
  observed and classified from one place.

## Repository layout

```
.
├── database/
│   ├── schema.sql        # table definitions
│   ├── populate.py       # builds + fills pump_station.db with 100+ fake records
│   └── pump_station.db   # generated locally (run populate.py to (re)create it)
├── plc_modbus/
│   ├── plc_modbus_server.py   # simulated Modbus TCP PLC (pump RPM/pressure/power)
│   └── requirements.txt
├── plc_dnp3/
│   ├── plc_dnp3_server.py     # simulated DNP3 PLC (valve/flow/secondary pressure)
│   └── dnp3_test_client.py    # manual test script (not part of the app)
├── scada_app/
│   ├── app.py             # Flask web app (login, dashboard, faults, logs, control)
│   ├── config.py
│   ├── plc_clients.py     # talks to both PLCs from the web app
│   ├── templates/
│   └── requirements.txt
├── monitoring/
│   └── monitor.py         # shared event-logging module
└── README.md
```

## Running it locally

You'll need Python 3.9+ and three terminals open in the project root.

```bash
# 1. Build the database (once, or whenever you want fresh seed data)
cd database
python3 populate.py

# 2. Start the Modbus PLC (separate terminal)
cd plc_modbus
pip install -r requirements.txt
python3 plc_modbus_server.py

# 3. Start the DNP3 PLC (separate terminal)
cd plc_dnp3
python3 plc_dnp3_server.py

# 4. Start the web app (separate terminal)
cd scada_app
pip install -r requirements.txt
python3 app.py
```

Then open **http://127.0.0.1:5000** and log in with one of the seed
accounts printed by `populate.py` (e.g. `operator1` / `Operator!2026`).

All three processes (web app + both PLCs) need to stay running at the
same time; if one is stopped, the dashboard will show that PLC as
unreachable.

## Why the PLCs are separate processes

The assignment requires field devices (PLCs) to be **separate codebases
on their own IP/port**, and to use **two different OT protocols** - which
is why there are two independent PLC simulators here instead of one
combined backend.

## Roadmap

1. Add each assigned vulnerability to a `vulnerable/` copy of `scada_app/`:
   path traversal, SQL injection (manual-escaping anti-pattern), missing
   CSRF protection, unrestricted file upload, XXE -> RCE, and direct PLC
   value tampering over Modbus TCP and DNP3.
2. Mirror each fix in a `patched/` copy, documented in the report.
3. Wire every vulnerable route into `monitoring/monitor.py` so attacks
   are logged and classified on the monitoring page.
4. Dockerize both the vulnerable and patched versions.
5. Pentest both versions (Burp Suite, SQLmap, OWASP ZAP, etc.) and
   document the results.
6. Write the final report and record the demo video.

## Team

CS437 Assignment group - task: Project 3 (Water Distribution Pump Station
Control).
