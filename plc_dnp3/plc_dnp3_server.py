"""
Simulated DNP3 PLC - Pump Station Auxiliary Controller
--------------------------------------------------------
Second field device, its own codebase, its own IP/port, speaking
DNP3 instead of Modbus TCP (per the assignment: two different OT
protocols must be represented by two separate PLC codebases).

NOTE ON SCOPE: a full, spec-compliant DNP3 stack (the real
"opendnp3"/pydnp3 library) needs a C++ toolchain that this
environment can't build. This file implements a small but
structurally faithful subset of DNP3 framing over TCP, enough to:
  - be clearly a different protocol/codebase from the Modbus PLC
  - support a READ request  (function code 0x01) for analog points
  - support a WRITE request (function code 0x02) to an analog output
  - be driven by a real TCP client / simple pentest script
This should be described in the report as a simplified / educational
DNP3 implementation (a very common and accepted approach for student
OT-security projects, since no public pentest tool ships a full
DNP3 master either).

Points exposed (analog, 16-bit, index 0-based):
    AI0 - Valve position (%)        0-100
    AI1 - Flow rate (L/s)
    AI2 - Secondary pressure (bar x10)

DNP3-style frame (simplified):
    [0x05][0x64][LEN][CTRL][DEST_LO][DEST_HI][SRC_LO][SRC_HI][CRC_LO][CRC_HI]
    [APP: FUNC_CODE][POINT_INDEX][VALUE_HI][VALUE_LO]

Run:
    python3 plc_dnp3_server.py --port 20000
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

logging.basicConfig(level=logging.INFO, format="[PLC-DNP3] %(asctime)s %(message)s")
log = logging.getLogger(__name__)

# The IP we'd expect the real SCADA app to write from. This is ONLY used
# here to flag suspicious writes for the monitoring page - the vulnerable
# PLC does NOT actually block anything, it accepts every write regardless.
EXPECTED_SCADA_IP = os.environ.get("EXPECTED_SCADA_IP", "127.0.0.1")

START_BYTES = b"\x05\x64"

FUNC_READ = 0x01
FUNC_WRITE = 0x02
FUNC_RESPONSE = 0x81

POINT_VALVE_POSITION = 0
POINT_FLOW_RATE = 1
POINT_SECONDARY_PRESSURE = 2

BASELINE_VALVE = 62      # %
BASELINE_FLOW = 180      # L/s
BASELINE_PRESSURE_X10 = 54  # 5.4 bar

# Shared, lock-protected "register" table - analogous role to the
# Modbus holding registers, but this is the DNP3 outstation's own
# point database.
points_lock = threading.Lock()
points = {
    POINT_VALVE_POSITION: BASELINE_VALVE,
    POINT_FLOW_RATE: BASELINE_FLOW,
    POINT_SECONDARY_PRESSURE: BASELINE_PRESSURE_X10,
}


def crc16(data: bytes) -> int:
    """Simplified CRC for frame integrity (not the real DNP3 CRC table,
    good enough to catch corrupted frames in this simulation)."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def build_frame(func_code: int, point_index: int, value: int, dest: int = 1, src: int = 100) -> bytes:
    app = struct.pack(">BBH", func_code, point_index, value & 0xFFFF)
    ctrl = 0xC0
    header_wo_crc = struct.pack(">BHH", ctrl, dest, src)
    length = len(header_wo_crc) + len(app) + 2  # +2 for this CRC field itself
    body = struct.pack(">B", length) + header_wo_crc + app
    crc = crc16(body)
    return START_BYTES + body + struct.pack(">H", crc)


def parse_frame(raw: bytes):
    if raw[:2] != START_BYTES:
        raise ValueError("bad start bytes - not a DNP3-style frame")
    length = raw[2]
    ctrl, dest, src = struct.unpack(">BHH", raw[3:8])
    app = raw[8:8 + 4]
    func_code, point_index, value = struct.unpack(">BBH", app)
    return {
        "ctrl": ctrl, "dest": dest, "src": src,
        "func_code": func_code, "point_index": point_index, "value": value,
    }


def simulate_physics(stop_event):
    while not stop_event.is_set():
        with points_lock:
            valve = points[POINT_VALVE_POSITION]
            flow = BASELINE_FLOW + (valve - BASELINE_VALVE) * 2 + random.uniform(-4, 4)
            pressure = BASELINE_PRESSURE_X10 - (valve - BASELINE_VALVE) * 0.2 + random.uniform(-1, 1)
            points[POINT_FLOW_RATE] = max(0, int(flow))
            points[POINT_SECONDARY_PRESSURE] = max(0, int(pressure))
        time.sleep(1)


def handle_client(conn: socket.socket, addr):
    log.info(f"DNP3 master connected from {addr}")
    try:
        conn.settimeout(30)
        buf = b""
        while True:
            chunk = conn.recv(256)
            if not chunk:
                break
            buf += chunk
            if len(buf) < 12:
                continue
            try:
                req = parse_frame(buf)
            except Exception as e:
                log.warning(f"Malformed frame from {addr}: {e}")
                buf = b""
                continue
            buf = b""

            if req["func_code"] == FUNC_READ:
                idx = req["point_index"]
                with points_lock:
                    value = points.get(idx, 0)
                log.info(f"READ point {idx} -> {value} (requested by {addr})")
                conn.sendall(build_frame(FUNC_RESPONSE, idx, value))

            elif req["func_code"] == FUNC_WRITE:
                idx = req["point_index"]
                value = req["value"]
                with points_lock:
                    points[idx] = value
                log.info(f"WRITE point {idx} <- {value} (from {addr})  ** no auth check at protocol layer **")

                source_ip = addr[0]
                if source_ip != EXPECTED_SCADA_IP:
                    log_event(page="dnp3-plc", category="attack", source_ip=source_ip,
                               attack_type="Unauthorized Direct PLC Write (DNP3)", severity="critical",
                               details=f"point {idx} silently changed to {value} - no authentication at all")
                else:
                    log_event(page="dnp3-plc", category="plc_write", source_ip=source_ip,
                               severity="info", details=f"point {idx} set to {value}")

                conn.sendall(build_frame(FUNC_RESPONSE, idx, value))

            else:
                log.warning(f"Unsupported function code 0x{req['func_code']:02x} from {addr}")
    except socket.timeout:
        pass
    except Exception as e:
        log.warning(f"Connection error with {addr}: {e}")
    finally:
        conn.close()
        log.info(f"DNP3 master {addr} disconnected")


def main():
    parser = argparse.ArgumentParser(description="Simulated DNP3 PLC for pump station auxiliary systems")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=20000)
    args = parser.parse_args()

    stop_event = threading.Event()
    threading.Thread(target=simulate_physics, args=(stop_event,), daemon=True).start()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)
    log.info(f"Starting simulated DNP3 PLC on {args.host}:{args.port}")
    log.info("Points: 0=valve_position%% 1=flow_rate_Lps 2=secondary_pressure_x10")

    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    finally:
        stop_event.set()
        srv.close()


if __name__ == "__main__":
    main()
