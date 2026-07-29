from pathlib import Path
from src.database.sqlite_manager import insert_event
from datetime import datetime
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import insert

LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
logger = get_logger("WindowsParser")

def normalize_windows_event(log_line: str):
    """
    Normalize a raw Windows event dict into SIEM schema.
    """
    try:
        normalized = {
            "timestamp": datetime.now(),
            "source": "Windows",
            "event_type": "powershell_execution",
            "user": "N/A",
            "host": "localhost",
            "severity": "Low",
            "details": log_line.strip(),
            "raw": log_line.strip()
        }
        return normalized
    except Exception as e:
        logger.error(f"Normalization failed: {e}")
        return None

def map_severity(event_type):
    """
    Map Windows event types to SIEM severity levels.
    """
    mapping = {
        "Failure Audit": "High",
        "Error": "High",
        "Warning": "Medium",
        "Information": "Low",
        "Success Audit": "Low",
    }
    return mapping.get(event_type, "Unknown")

def store_windows_event(normalized_event):
    """
    Insert normalized event into SQLite database.
    """
    try:
        with engine.connect() as conn:
            stmt = insert(events).values(**normalized_event)
            conn.execute(stmt)
            conn.commit()
        logger.info(f"Stored event {normalized_event['event_type']} in DB")
    except Exception as e:
        logger.error(f"DB insert failed: {e}")


LOG_DIR = Path(__file__).resolve().parents[2] / "logs"

def parse_windows_logs():
    log_file = LOG_DIR / "windows_test.log"
    with log_file.open() as f:
        for line in f:
            if not line.strip():
                continue
            event = normalize_windows_event(line)
            if event:
                insert_event(event)

if __name__ == "__main__":
    parse_windows_logs()