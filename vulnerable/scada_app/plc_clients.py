"""
SCADA-side client helpers that talk to the two simulated PLCs.
Kept deliberately simple/plaintext for now - this is the CLEAN
baseline app. The "Unencrypted communication" and other OT-layer
vulnerabilities get layered on top of this in the vulnerable branch;
this module is where that would happen, which is worth noting in
the report.
"""
import socket
import struct
import logging

from pymodbus.client import ModbusTcpClient

import config

log = logging.getLogger("plc_clients")

# --- Modbus (primary pump PLC) -------------------------------------------

REG_RPM = 0
REG_PRESSURE_X10 = 1
REG_POWER_KW = 2
REG_MODE = 3
REG_FAULT = 4


def read_modbus_plc():
    """Returns dict with rpm, pressure_bar, power_kw, mode, fault, or None on failure."""
    try:
        client = ModbusTcpClient(config.MODBUS_PLC_HOST, port=config.MODBUS_PLC_PORT, timeout=2)
        if not client.connect():
            return None
        rr = client.read_holding_registers(address=0, count=5)
        client.close()
        if rr.isError():
            return None
        rpm, pressure_x10, power_kw, mode, fault = rr.registers
        return {
            "rpm": rpm,
            "pressure_bar": pressure_x10 / 10.0,
            "power_kw": power_kw,
            "mode": "manual" if mode == 1 else "automatic",
            "fault": bool(fault),
        }
    except Exception as e:
        log.warning(f"Modbus PLC read failed: {e}")
        return None


def write_modbus_mode(mode: str):
    """mode: 'automatic' or 'manual'."""
    try:
        client = ModbusTcpClient(config.MODBUS_PLC_HOST, port=config.MODBUS_PLC_PORT, timeout=2)
        if not client.connect():
            return False
        client.write_register(address=REG_MODE, value=(1 if mode == "manual" else 0))
        client.close()
        return True
    except Exception as e:
        log.warning(f"Modbus PLC mode write failed: {e}")
        return False


def write_modbus_rpm(rpm: int):
    """Only meaningful while PLC is in manual mode."""
    try:
        client = ModbusTcpClient(config.MODBUS_PLC_HOST, port=config.MODBUS_PLC_PORT, timeout=2)
        if not client.connect():
            return False
        client.write_register(address=REG_RPM, value=int(rpm))
        client.close()
        return True
    except Exception as e:
        log.warning(f"Modbus PLC RPM write failed: {e}")
        return False


# --- DNP3 (auxiliary PLC: valve / flow / secondary pressure) -------------

START_BYTES = b"\x05\x64"
FUNC_READ = 0x01
FUNC_WRITE = 0x02

POINT_VALVE_POSITION = 0
POINT_FLOW_RATE = 1
POINT_SECONDARY_PRESSURE = 2


def _crc16(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF


def _build_frame(func_code: int, point_index: int, value: int, dest: int = 1, src: int = 100) -> bytes:
    app = struct.pack(">BBH", func_code, point_index, value & 0xFFFF)
    ctrl = 0xC0
    header_wo_crc = struct.pack(">BHH", ctrl, dest, src)
    length = len(header_wo_crc) + len(app) + 2
    body = struct.pack(">B", length) + header_wo_crc + app
    crc = _crc16(body)
    return START_BYTES + body + struct.pack(">H", crc)


def _parse_frame(raw: bytes):
    ctrl, dest, src = struct.unpack(">BHH", raw[3:8])
    app = raw[8:8 + 4]
    func_code, point_index, value = struct.unpack(">BBH", app)
    return {"func_code": func_code, "point_index": point_index, "value": value}


def _dnp3_request(func_code, point_index, value=0):
    try:
        with socket.create_connection((config.DNP3_PLC_HOST, config.DNP3_PLC_PORT), timeout=2) as s:
            s.sendall(_build_frame(func_code, point_index, value))
            data = s.recv(256)
            return _parse_frame(data)
    except Exception as e:
        log.warning(f"DNP3 PLC request failed: {e}")
        return None


def read_dnp3_plc():
    valve = _dnp3_request(FUNC_READ, POINT_VALVE_POSITION)
    flow = _dnp3_request(FUNC_READ, POINT_FLOW_RATE)
    pressure = _dnp3_request(FUNC_READ, POINT_SECONDARY_PRESSURE)
    if not (valve and flow and pressure):
        return None
    return {
        "valve_position_pct": valve["value"],
        "flow_rate_lps": flow["value"],
        "secondary_pressure_bar": pressure["value"] / 10.0,
    }


def write_dnp3_valve(position_pct: int):
    resp = _dnp3_request(FUNC_WRITE, POINT_VALVE_POSITION, int(position_pct))
    return resp is not None
