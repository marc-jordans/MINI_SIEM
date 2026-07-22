from datetime import datetime
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import insert

logger = get_logger("LinuxParser")

def normalize_linux_event(raw_event):
    """
    Normalize a raw Linux log dict into SIEM schema.
    """
    try:
        normalized = {
            "timestamp": parse_timestamp(raw_event.get("timestamp")),
            "source": "Linux",
            "event_type": raw_event.get("process", "Unknown"),
            "user": "N/A",  # Linux syslog lines rarely include user directly
            "host": raw_event.get("host", "Unknown"),
            "severity": map_severity(raw_event.get("details")),
            "details": raw_event.get("details", "")
        }
        return normalized
    except Exception as e:
        logger.error(f"Normalization failed: {e}")
        return None

def parse_timestamp(ts):
    """
    Convert Linux syslog timestamp string into datetime.
    Example: 'Jul 21 13:05:01'
    """
    try:
        return datetime.strptime(ts, "%b %d %H:%M:%S")
    except Exception:
        return datetime.now()  # fallback if parsing fails

def map_severity(details):
    """
    Map Linux log message content to severity levels.
    """
    msg = details.lower()
    if "error" in msg or "fail" in msg:
        return "High"
    elif "warn" in msg:
        return "Medium"
    else:
        return "Low"

def store_linux_event(normalized_event):
    """
    Insert normalized Linux event into SQLite database.
    """
    try:
        with engine.connect() as conn:
            stmt = insert(events).values(**normalized_event)
            conn.execute(stmt)
            conn.commit()
        logger.info("Stored Linux event in DB")
    except Exception as e:
        logger.error(f"DB insert failed: {e}")

if __name__ == "__main__":
    # Example test run
    sample_raw = {
        "timestamp": "Jul 21 13:05:01",
        "host": "testhost",
        "process": "sshd",
        "details": "Failed password for invalid user root"
    }

    normalized = normalize_linux_event(sample_raw)
    if normalized:
        store_linux_event(normalized)
        print("Event stored:", normalized)