from datetime import datetime
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import insert

logger = get_logger("SyslogParser")

def normalize_syslog_event(raw_event):
    """
    Normalize a raw syslog event dict into SIEM schema.
    """
    try:
        normalized = {
            "timestamp": parse_timestamp(raw_event.get("details")),
            "source": "Syslog",
            "event_type": "syslog",
            "user": "N/A",  # syslog usually doesn’t carry user info
            "host": raw_event.get("host", "Unknown"),
            "severity": map_severity(raw_event.get("details")),
            "details": raw_event.get("details", "")
        }
        return normalized
    except Exception as e:
        logger.error(f"Normalization failed: {e}")
        return None

def parse_timestamp(message):
    """
    Extract timestamp from syslog message if present.
    Example syslog: "<13>Jul 21 13:00:00 hostname process: message"
    """
    try:
        parts = message.split()
        # Typical syslog timestamp is first 3 tokens: "Jul 21 13:00:00"
        ts = " ".join(parts[0:3])
        return datetime.strptime(ts, "%b %d %H:%M:%S")
    except Exception:
        return datetime.now()  # fallback if parsing fails

def map_severity(message):
    """
    Map syslog message content to severity levels.
    """
    if "error" in message.lower() or "fail" in message.lower():
        return "High"
    elif "warn" in message.lower():
        return "Medium"
    else:
        return "Low"

def store_syslog_event(normalized_event):
    """
    Insert normalized syslog event into SQLite database.
    """
    try:
        with engine.connect() as conn:
            stmt = insert(events).values(**normalized_event)
            conn.execute(stmt)
            conn.commit()
        logger.info("Stored syslog event in DB")
    except Exception as e:
        logger.error(f"DB insert failed: {e}")


if __name__ == "__main__":
    # Example test run
    sample_raw = {
        "host": "127.0.0.1",
        "details": "<13>Jul 21 13:00:00 testhost testapp: Test syslog message"
    }

    normalized = normalize_syslog_event(sample_raw)
    if normalized:
        store_syslog_event(normalized)
        print("Event stored:", normalized)