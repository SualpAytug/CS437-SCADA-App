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
#