# CS437 - Water Distribution Pump Station Control (SCADA)

Simulated SCADA system for a water pump station. CS437 OT Security course project.

<<<<<<< HEAD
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
=======
## Structure
>>>>>>> c8aa5805c6693fa792fde21ea433f5c3a642d186

```
database/      -> DB schema + script that generates 100+ fake records
plc_modbus/    -> fake PLC speaking Modbus TCP (pump: RPM, pressure, power)
plc_dnp3/      -> fake PLC speaking DNP3 (valve, flow rate)
scada_app/     -> Flask web app (login, dashboard, control panel)
monitoring/    -> module that logs access/attack events
```

<<<<<<< HEAD
## Requirements

- Python 3.9 or newer (any Python 3.9-3.14 works)
- `pip` (comes with Python)

Check your Python command before anything else - the name differs by
system:

```bash
python --version
```

If that fails, try:

```bash
python3 --version
```

Whichever one printed a version number is **your Python command** - use
that one everywhere below instead of `python`. On Windows (and on most
systems with a recent Python, 3.10+), it is usually just `python`.

## Getting the code

If you haven't cloned the repo yet:

```bash
git clone https://github.com/SualpAytug/CS437-SCADA-App.git
cd CS437-SCADA-App
```

Everything below assumes your terminal is inside this `CS437-SCADA-App`
folder (the one with `database/`, `scada_app/`, etc. in it).

## Running it locally (3 terminals, in this order)

You need **three terminal windows open at the same time**, each
navigated into the project folder first. Nothing runs without the other
two - the web app needs both PLCs running, so start them first.

### Terminal 1 - Modbus PLC (the primary pump controller)

```bash
cd plc_modbus
pip install -r requirements.txt
python plc_modbus_server.py
```

Leave this window open. You should see log lines like
`Starting simulated Modbus TCP PLC on 0.0.0.0:5020` - that means it's
working. Don't close this window.

### Terminal 2 - DNP3 PLC (the auxiliary valve controller)

Open a **new** terminal window, then:

```bash
cd plc_dnp3
python plc_dnp3_server.py
```

Again, leave this running. You should see
`Starting simulated DNP3 PLC on 0.0.0.0:20000`.

### Terminal 3 - the database, then the web app

Open a **third** terminal window.

First, build the database (only needs to be done once, or whenever you
want to reset the data back to fresh fake records):

```bash
cd database
python populate.py
```

This prints a list of usernames and passwords to the terminal - copy
one down, you'll need it to log in (e.g. `operator1` / `Operator!2026`).

Then start the web app:

```bash
=======
## Setup and running

Check whether `python` or `python3` works on your machine (`python --version`), then use that one.

You need 3 terminals open at the same time:

**Terminal 1:**
```
cd plc_modbus
pip install -r requirements.txt
python plc_modbus_server.py
```

**Terminal 2:**
```
cd plc_dnp3
python plc_dnp3_server.py
```

**Terminal 3:**
```
cd database
python populate.py
>>>>>>> c8aa5805c6693fa792fde21ea433f5c3a642d186
cd ../scada_app
pip install -r requirements.txt
python app.py
```
<<<<<<< HEAD

You should see `Running on http://127.0.0.1:5000`.

### Open it in your browser

Go to **http://127.0.0.1:5000** and log in with one of the usernames
`populate.py` printed in Terminal 3.

All three terminals must stay open the whole time you're using the app.
If the dashboard shows a PLC as "unreachable," check that its terminal
(1 or 2) is still running without errors.
=======
>>>>>>> c8aa5805c6693fa792fde21ea433f5c3a642d186

`populate.py` prints a list of usernames/passwords (e.g. `operator1` / `Operator!2026`) — use one to log in.

Open **http://127.0.0.1:5000** in your browser.

## Status

No vulnerabilities yet — this is the clean/working baseline. Vulnerabilities will be added one by one in a `vulnerable/` folder, each with its own `patched/` version.

## Implemented so far

- **1.2 - SQL Injection (manual-escaping bypass):** `vulnerable/scada_app`
  has a fault-log search box that "escapes" quotes with a backslash
  instead of using a parameterized query - which does nothing on
  SQLite, so a UNION-based injection still leaks every username and
  password hash. `patched/scada_app` has the identical feature, fixed
  with a parameterized query. Demo: `attacks/sqli_fault_search_attack.py`.
- **1.6 - Direct PLC value tampering (Modbus TCP + DNP3):** both PLCs
  accept writes with zero authentication - an attacker never needs to
  touch the web app at all. `plc_modbus_server_patched.py` and
  `plc_dnp3_server_patched.py` add an IP allowlist so only the real
  SCADA host can write (reads stay open). Demo:
  `attacks/modbus_direct_write_attack.py` and
  `attacks/dnp3_direct_write_attack.py`.

Run the vulnerable app on port 5000 (as before), the patched app on
port 5001 (`cd patched/scada_app && python app.py`), and the patched
PLCs on ports 5021 (Modbus) / 20001 (DNP3) alongside the vulnerable
ones on 5020 / 20000.
