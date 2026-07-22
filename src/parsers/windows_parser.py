from datetime import datetime
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import insert

logger = get_logger("WindowsParser")

def normalize_windows_event(raw_event):
    """
    Normalize a raw Windows event dict into SIEM schema.
    """
    try:
        normalized = {
            "timestamp": datetime.strptime(raw_event["timestamp"], "%Y-%m-%d %H:%M:%S"),
            "source": raw_event.get("source", "Windows"),
            "event_type": str(raw_event.get("event_id", "")),
            "user": raw_event.get("user", "N/A"),
            "host": raw_event.get("host", "localhost"),
            "severity": map_severity(raw_event.get("event_type")),
            "details": str(raw_event.get("details", "")),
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

if __name__ == "__main__":
    # Example test run
    sample_raw = {
        "timestamp": "2026-07-21 11:55:00",
        "source": "Security",
        "event_id": 4625,
        "event_type": "Failure Audit",
        "user": "DOMAIN\\jdoe",
        "host": "localhost",
        "details": "An account failed to log on"
    }

    normalized = normalize_windows_event(sample_raw)
    if normalized:
        store_windows_event(normalized)
        print("Event stored:", normalized)