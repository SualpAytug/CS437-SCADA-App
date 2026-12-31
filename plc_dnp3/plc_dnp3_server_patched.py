"""
PATCHED simulated DNP3 PLC - Pump Station Auxiliary Controller
-----------------------------------------------------------------
PATCH for Vulnerability 1.6 (direct, unauthenticated PLC value writes).

The vulnerable version (plc_dnp3_server.py) accepts a WRITE request
(function code 0x02) from absolutely anyone who can reach its port -
there's no concept of "who is allowed to send control commands" at all.
That's realistic: plain DNP3 (without the optional "Secure
Authentication" extension) has no built-in authentication, so a PLC
on an unsegmented network will happily accept a write from anyone.

The fix here is the standard real-world mitigation when you can't (or
haven't yet) deployed full DNP3 Secure Authentication: restrict which
source IP addresses are allowed to send WRITE commands at all, since
only the SCADA host should ever legitimately do that. Reads are still
open (a real plant often has read-only historians/monitoring tools on
the network), but any write from an unrecognized IP is rejected and
logged as a blocked intrusion attempt.

Configure the allowlist with the PLC_ALLOWED_WRITERS environment
variable (comma-separated IPs). Defaults to 127.0.0.1 so the SCADA app
running on the same machine works out of the box in local/dev testing.
In the Dockerized deployment, set it to the SCADA container's real IP
on the OT network, and nothing else should ever be in that list.

Run:
    python3 plc_dnp3_server_patched.py --port 20001
    PLC_ALLOWED_WRITERS=127.0.0.1,10.0.5.10 python3 plc_dnp3_server_patched.py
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

logging.basicConfig(level=logging.INFO, format="[PLC-DNP3-PATCHED] %(asctime)s %(message)s")
log = logging.getLogger(__name__)

START_BYTES = b"\x05\x64"

FUNC_READ = 0x01
FUNC_WRITE = 0x02
FUNC_RESPONSE = 0x81
FUNC_DENIED = 0x82  # not standard DNP3 - our own "write rejected" marker for this simulation

POINT_VALVE_POSITION = 0
POINT_FLOW_RATE = 1
POINT_SECONDARY_PRESSURE = 2

BASELINE_VALVE = 62
BASELINE_FLOW = 180
BASELINE_PRESSURE_X10 = 54

ALLOWED_WRITERS = set(
    ip.strip() for ip in os.environ.get("PLC_ALLOWED_WRITERS", "127.0.0.1").split(",") if ip.strip()
)

points_lock = threading.Lock()
points = {
    POINT_VALVE_POSITION: BASELINE_VALVE,
    POINT_FLOW_RATE: BASELINE_FLOW,
    POINT_SECONDARY_PRESSURE: BASELINE_PRESSURE_X10,
}


def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF


def build_frame(func_code: int, point_index: int, value: int, dest: int = 1, src: int = 100) -> bytes:
    app = struct.pack(">BBH", func_code, point_index, value & 0xFFFF)
    ctrl = 0xC0
    header_wo_crc = struct.pack(">BHH", ctrl, dest, src)
    length = len(header_wo_crc) + len(app) + 2
    body = struct.pack(">B", length) + header_wo_crc + app
    crc = crc16(body)
    return START_BYTES + body + struct.pack(">H", crc)


def parse_frame(raw: bytes):
    if raw[:2] != START_BYTES:
        raise ValueError("bad start bytes - not a DNP3-style frame")
    ctrl, dest, src = struct.unpack(">BHH", raw[3:8])
    app = raw[8:8 + 4]
    func_code, point_index, value = struct.unpack(">BBH", app)
    return {"ctrl": ctrl, "dest": dest, "src": src,
            "func_code": func_code, "point_index": point_index, "value": value}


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
    source_ip = addr[0]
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
                log.info(f"READ point {idx} -> {value} (from {addr})")
                conn.sendall(build_frame(FUNC_RESPONSE, idx, value))

            elif req["func_code"] == FUNC_WRITE:
                idx = req["point_index"]
                value = req["value"]

                if source_ip in ALLOWED_WRITERS:
                    with points_lock:
                        points[idx] = value
                    log.info(f"WRITE point {idx} <- {value} (from {addr}) - ALLOWED (trusted source)")
                    log_event(page="dnp3-plc", category="plc_write", source_ip=source_ip,
                               severity="info", details=f"point {idx} set to {value} by trusted host")
                    conn.sendall(build_frame(FUNC_RESPONSE, idx, value))
                else:
                    log.warning(f"WRITE point {idx} <- {value} (from {addr}) - REJECTED (untrusted source IP)")
                    log_event(page="dnp3-plc", category="attack", source_ip=source_ip,
                               attack_type="Unauthorized Direct PLC Write (DNP3)", severity="critical",
                               details=f"blocked attempt to set point {idx} to {value} from untrusted IP {source_ip}")
                    conn.sendall(build_frame(FUNC_DENIED, idx, 0))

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
    parser = argparse.ArgumentParser(description="PATCHED simulated DNP3 PLC with an IP allowlist for writes")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=20001)
    args = parser.parse_args()

    stop_event = threading.Event()
    threading.Thread(target=simulate_physics, args=(stop_event,), daemon=True).start()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)
    log.info(f"Starting PATCHED simulated DNP3 PLC on {args.host}:{args.port}")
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
