# CS437 - Water Distribution Pump Station Control (SCADA)

Simulated SCADA system for a water pump station. CS437 OT Security course project.

## Structure

```
database/      -> DB schema + script that generates 100+ fake records
plc_modbus/    -> fake PLC speaking Modbus TCP (pump: RPM, pressure, power)
plc_dnp3/      -> fake PLC speaking DNP3 (valve, flow rate)
scada_app/     -> Flask web app (login, dashboard, control panel) - clean baseline
vulnerable/    -> copy of scada_app with intentional vulnerabilities
patched/       -> copy of scada_app with those vulnerabilities fixed
attacks/       -> scripts that demonstrate each attack
monitoring/    -> module that logs access/attack events
```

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
cd ../scada_app
pip install -r requirements.txt
python app.py
```

`populate.py` prints a list of usernames/passwords (e.g. `operator1` / `Operator!2026`) — use one to log in.

Open **http://127.0.0.1:5000** in your browser.

## Status

`scada_app/` itself has no vulnerabilities — it's the clean/working baseline.
Vulnerabilities are added one by one as a separate `vulnerable/` copy, each
with a matching `patched/` copy.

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

See `VULNERABILITIES_1.2_1.6.md` for step-by-step test instructions.
