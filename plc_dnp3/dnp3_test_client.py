"""Quick manual test client for the simulated DNP3 PLC (not part of the SCADA app)."""
import socket
import sys
sys.path.insert(0, ".")
from plc_dnp3_server import build_frame, parse_frame, FUNC_READ, FUNC_WRITE


def read_point(host, port, index):
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(build_frame(FUNC_READ, index, 0))
        data = s.recv(256)
        return parse_frame(data)


def write_point(host, port, index, value):
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(build_frame(FUNC_WRITE, index, value))
        data = s.recv(256)
        return parse_frame(data)


if __name__ == "__main__":
    host, port = "127.0.0.1", 20000
    print("READ valve (0):", read_point(host, port, 0))
    print("READ flow (1):", read_point(host, port, 1))
    print("WRITE valve (0) <- 90:", write_point(host, port, 0, 90))
    print("READ valve again:", read_point(host, port, 0))
