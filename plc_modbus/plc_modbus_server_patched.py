"""
PATCHED simulated Modbus TCP PLC - Pump Station (District Line A)
---------------------------------------------------------------------
PATCH for Vulnerability 1.6 (direct, unauthenticated PLC value writes).

The vulnerable version (plc_modbus_server.py, built on the pymodbus
library) accepts a write to any holding register from anyone who can
reach its port - plain Modbus TCP has no authentication built in at all.
It's also, as a side note, impossible to even tell WHO sent a write with
the standard pymodbus server API, which is itself worth mentioning as a
monitoring limitation in the report.

This patched PLC is a small, from-scratch Modbus TCP implementation
(just enough of the spec to support what this app needs: function code
0x03 "Read Holding Registers" and 0x06 "Write Single Register"). Writing
it ourselves - instead of using pymodbus - is what lets us add the
actual fix: an IP allowlist, checked on every write request. Reads stay
open to anyone (read-only visibility is normal in real OT networks),
but a write from any IP not on the allowlist is rejected with a Modbus
exception response and logged as a blocked intrusion attempt.

Configure the allowlist with the PLC_ALLOWED_WRITERS environment
variable (comma-separated IPs). Defaults to 127.0.0.1 so the SCADA app
running on the same machine works out of the box in local/dev testing.
In the Dockerized deployment, set it to the SCADA container's real IP
on the OT network - nothing else should ever be in that list.

Run:
    python3 plc_modbus_server_patched.py --port 5021
    PLC_ALLOWED_WRITERS=127.0.0.1,10.0.5.10 python3 plc_modbus_server_patched.py
"""
import argparse
import logging
import os
import random
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "monitoring"))
try:
    from monitor import log_event
except ImportError:
    def log_event(*args, **kwargs):  # monitoring module optional for standalone testing
        pass

logging.basicConfig(level=logging.INFO, format="[PLC-MODBUS-PATCHED] %(asctime)s %(message)s")
log = logging.getLogger(__name__)

REG_RPM = 0
REG_PRESSURE_X10 = 1
REG_POWER_KW = 2
REG_MODE = 3
REG_FAULT = 4
NUM_REGS = 5

BASELINE_RPM = 1450
BASELINE_PRESSURE = 5.5
BASELINE_POWER = 62.0

FC_READ_HOLDING = 0x03
FC_WRITE_SINGLE = 0x06
EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_DATA_ADDRESS = 0x02

ALLOWED_WRITERS = set(
    ip.strip() for ip in os.environ.get("PLC_ALLOWED_WRITERS", "127.0.0.1").split(",") if ip.strip()
)

regs_lock = threading.Lock()
registers = [BASELINE_RPM, int(BASELINE_PRESSURE * 10), int(BASELINE_POWER), 0, 0]


def simulate_physics(stop_event):
    while not stop_event.is_set():
        with regs_lock:
            rpm = registers[REG_RPM]
            mode = registers[REG_MODE]
            target = BASELINE_RPM if mode == 0 else rpm
            drift = (target - rpm) * 0.1 + random.uniform(-5, 5)
            new_rpm = max(0, min(3000, int(rpm + drift)))
            pressure = BASELINE_PRESSURE + (new_rpm - BASELINE_RPM) / 1000.0 + random.uniform(-0.1, 0.1)
            pressure = max(0.0, min(12.0, pressure))
            power = BASELINE_POWER + (new_rpm - BASELINE_RPM) / 30.0 + random.uniform(-1.0, 1.0)
            power = max(0.0, min(150.0, power))
            fault = 1 if (pressure < 2.0 or pressure > 9.5 or new_rpm > 2800) else 0

            registers[REG_RPM] = new_rpm
            registers[REG_PRESSURE_X10] = int(pressure * 10)
            registers[REG_POWER_KW] = int(power)
            registers[REG_FAULT] = fault
        time.sleep(1)


def build_mbap(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    length = len(pdu) + 1  # +1 for unit id
    return struct.pack(">HHHB", transaction_id, 0, length, unit_id) + pdu


def handle_read(start_addr: int, quantity: int):
    with regs_lock:
        if start_addr < 0 or start_addr + quantity > NUM_REGS or quantity < 1:
            return None  # illegal data address
        values = registers[start_addr:start_addr + quantity]
    byte_count = quantity * 2
    pdu = struct.pack(">BB", FC_READ_HOLDING, byte_count)
    for v in values:
        pdu += struct.pack(">H", v)
    return pdu


def handle_write(address: int, value: int, source_ip: str):
    if source_ip not in ALLOWED_WRITERS:
        log.warning(f"WRITE register {address} <- {value} from {source_ip} - REJECTED (untrusted source IP)")
        log_event(page="modbus-plc", category="attack", source_ip=source_ip,
                   attack_type="Unauthorized Direct PLC Write (Modbus TCP)", severity="critical",
                   details=f"blocked attempt to set register {address} to {value} from untrusted IP {source_ip}")
        return None  # caller sends an exception response

    with regs_lock:
        if address < 0 or address >= NUM_REGS:
            return "bad_address"
        registers[address] = value

    log.info(f"WRITE register {address} <- {value} from {source_ip} - ALLOWED (trusted source)")
    log_event(page="modbus-plc", category="plc_write", source_ip=source_ip,
               severity="info", details=f"register {address} set to {value} by trusted host")
    return struct.pack(">BHH", FC_WRITE_SINGLE, address, value)


def handle_client(conn: socket.socket, addr):
    source_ip = addr[0]
    log.info(f"Modbus client connected from {addr}")
    try:
        conn.settimeout(30)
        while True:
            header = conn.recv(7)
            if not header or len(header) < 7:
                break
            transaction_id, protocol_id, length, unit_id = struct.unpack(">HHHB", header)
            pdu_in = conn.recv(length - 1)  # length includes the unit id byte already read
            if len(pdu_in) < 1:
                break

            function_code = pdu_in[0]

            if function_code == FC_READ_HOLDING:
                start_addr, quantity = struct.unpack(">HH", pdu_in[1:5])
                pdu_out = handle_read(start_addr, quantity)
                if pdu_out is None:
                    pdu_out = struct.pack(">BB", FC_READ_HOLDING | 0x80, EXC_ILLEGAL_DATA_ADDRESS)

            elif function_code == FC_WRITE_SINGLE:
                address, value = struct.unpack(">HH", pdu_in[1:5])
                pdu_out = handle_write(address, value, source_ip)
                if pdu_out is None:
                    # Rejected - respond with a generic exception rather than
                    # revealing that an access-control check exists.
                    pdu_out = struct.pack(">BB", FC_WRITE_SINGLE | 0x80, EXC_ILLEGAL_FUNCTION)
                elif pdu_out == "bad_address":
                    pdu_out = struct.pack(">BB", FC_WRITE_SINGLE | 0x80, EXC_ILLEGAL_DATA_ADDRESS)

            else:
                log.warning(f"Unsupported function code 0x{function_code:02x} from {addr}")
                pdu_out = struct.pack(">BB", function_code | 0x80, EXC_ILLEGAL_FUNCTION)

            conn.sendall(build_mbap(transaction_id, unit_id, pdu_out))
    except socket.timeout:
        pass
    except Exception as e:
        log.warning(f"Connection error with {addr}: {e}")
    finally:
        conn.close()
        log.info(f"Modbus client {addr} disconnected")


def main():
    parser = argparse.ArgumentParser(description="PATCHED simulated Modbus TCP PLC with an IP allowlist for writes")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5021)
    args = parser.parse_args()

    stop_event = threading.Event()
    threading.Thread(target=simulate_physics, args=(stop_event,), daemon=True).start()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)
    log.info(f"Starting PATCHED simulated Modbus TCP PLC on {args.host}:{args.port}")
    log.info(f"Writes allowed only from: {sorted(ALLOWED_WRITERS)} (set PLC_ALLOWED_WRITERS to change)")

    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    finally:
        stop_event.set()
        srv.close()


if __name__ == "__main__":
    main()
