"""Central configuration for the SCADA web app."""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "..", "..", "database", "pump_station.db")

MODBUS_PLC_HOST = os.environ.get("MODBUS_PLC_HOST", "127.0.0.1")
MODBUS_PLC_PORT = int(os.environ.get("MODBUS_PLC_PORT", 5020))

DNP3_PLC_HOST = os.environ.get("DNP3_PLC_HOST", "127.0.0.1")
DNP3_PLC_PORT = int(os.environ.get("DNP3_PLC_PORT", 20000))

SECRET_KEY = os.environ.get("SCADA_SECRET_KEY", "dev-only-change-me")

UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
