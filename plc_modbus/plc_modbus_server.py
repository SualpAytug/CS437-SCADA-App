"""
Simulated Modbus TCP PLC - Pump Station (District Line A)
-----------------------------------------------------------
This is a STANDALONE process with its own codebase and its own
IP/port, as required: it pretends to be a real field PLC that a
SCADA system talks to over Modbus TCP.

Holding registers (function codes 03 read / 06,16 write):
    0  - Pump RPM            (0-3000)
    1  - Line pressure x10   (bar * 10, e.g. 55 = 5.5 bar)
    2  - Power consumption   (kW)
    3  - Mode (0 = automatic, 1 = manual)
    4  - Fault flag (0 = ok, 1 = fault active)

A background thread nudges the values around a realistic baseline
every second so the SCADA dashboard has something "live" to show,
the same way a real pump would drift slightly under normal load.

Run:
    python3 plc_modbus_server.py            (defaults to 0.0.0.0:5020)
    python3 plc_modbus_server.py --port 5020
"""
import argparse
import random
import threading
import time
import logging

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusSlaveContext,
    ModbusServerContext,
)
from pymodbus.server import StartTcpServer
from pymodbus.device import ModbusDeviceIdentification

logging.basicConfig(level=logging.INFO, format="[PLC-MODBUS] %(asctime)s %(message)s")
log = logging.getLogger(__name__)

# Register indices
REG_RPM = 0
REG_PRESSURE_X10 = 1
REG_POWER_KW = 2
REG_MODE = 3
REG_FAULT = 4

BASELINE_RPM = 1450
BASELINE_PRESSURE = 5.5
BASELINE_POWER = 62.0


def simulate_physics(context, stop_event):
    """Background thread: makes the PLC values drift like a real pump."""
    slave_ctx = context[0]
    while not stop_event.is_set():
        rpm = slave_ctx.getValues(3, REG_RPM, count=1)[0]
        mode = slave_ctx.getValues(3, REG_MODE, count=1)[0]

        if mode == 0:  # automatic -> drift gently back to baseline
            target = BASELINE_RPM
        else:
            target = rpm  # manual mode: operator/attacker controls it directly

        drift = (target - rpm) * 0.1 + random.uniform(-5, 5)
        new_rpm = max(0, min(3000, int(rpm + drift)))

        pressure = BASELINE_PRESSURE + (new_rpm - BASELINE_RPM) / 1000.0 + random.uniform(-0.1, 0.1)
        pressure = max(0.0, min(12.0, pressure))

        power = BASELINE_POWER + (new_rpm - BASELINE_RPM) / 30.0 + random.uniform(-1.0, 1.0)
        power = max(0.0, min(150.0, power))

        fault = 1 if (pressure < 2.0 or pressure > 9.5 or new_rpm > 2800) else 0

        slave_ctx.setValues(3, REG_RPM, [new_rpm])
        slave_ctx.setValues(3, REG_PRESSURE_X10, [int(pressure * 10)])
        slave_ctx.setValues(3, REG_POWER_KW, [int(power)])
        slave_ctx.setValues(3, REG_FAULT, [fault])

        time.sleep(1)


def build_context():
    store = ModbusSlaveContext(
        hr=ModbusSequentialDataBlock(
            0,
            [
                BASELINE_RPM,                 # 0 RPM
                int(BASELINE_PRESSURE * 10),  # 1 pressure x10
                int(BASELINE_POWER),          # 2 power kW
                0,                             # 3 mode (auto)
                0,                             # 4 fault flag
            ],
        ),
        zero_mode=True,  # address 0 maps directly to register index 0 (no off-by-one)
    )
    return ModbusServerContext(slaves=store, single=True)


def main():
    parser = argparse.ArgumentParser(description="Simulated Modbus TCP PLC for pump station")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5020)
    args = parser.parse_args()

    context = build_context()

    identity = ModbusDeviceIdentification()
    identity.VendorName = "Simulated OT Vendor"
    identity.ProductCode = "PUMP-PLC-SIM"
    identity.ProductName = "Pump Station PLC Simulator (Modbus TCP)"
    identity.ModelName = "VirtualPLC-M1"
    identity.MajorMinorRevision = "1.0"

    stop_event = threading.Event()
    sim_thread = threading.Thread(target=simulate_physics, args=(context, stop_event), daemon=True)
    sim_thread.start()

    log.info(f"Starting simulated Modbus TCP PLC on {args.host}:{args.port}")
    log.info("Registers: 0=RPM 1=pressure*10 2=power_kw 3=mode(0auto/1manual) 4=fault_flag")
    try:
        StartTcpServer(context=context, identity=identity, address=(args.host, args.port))
    finally:
        stop_event.set()


if __name__ == "__main__":
    main()
