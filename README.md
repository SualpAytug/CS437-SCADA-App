# CS437 - Water Distribution Pump Station Control (SCADA)

Simulated SCADA system for a water pump station. CS437 OT Security course project.

## Structure

```
database/      -> DB schema + script that generates 100+ fake records
plc_modbus/    -> fake PLC speaking Modbus TCP (pump: RPM, pressure, power)
plc_dnp3/      -> fake PLC speaking DNP3 (valve, flow rate)
scada_app/     -> Flask web app (login, dashboard, control panel)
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

No vulnerabilities yet — this is the clean/working baseline. Vulnerabilities will be added one by one in a `vulnerable/` folder, each with its own `patched/` version.
