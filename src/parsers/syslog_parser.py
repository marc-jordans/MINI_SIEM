from pathlib import Path
from datetime import datetime
from sqlalchemy import insert
from src.database.sqlite_manager import engine, events
from src.utils.logger import get_logger

LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
logger = get_logger("SyslogParser")

def parse_timestamp(ts: str):
    """
    Extract timestamp from syslog message if present.
    Example syslog: "<13>Jul 21 13:00:00 hostname process: message"
    """
    try:
        ts_with_year = f"{datetime.now().year} {ts}"
        return datetime.strptime(ts_with_year, "%Y %b %d %H:%M:%S")
    except Exception:
        return datetime.now()

def map_severity(details: str):
    """
    Map syslog message content to severity levels.
    """
    try:
        msg = details.lower()
        if "error" in msg or "fail" in msg:
            return "High"
        elif "warn" in msg:
            return "Medium"
        else:
            return "Low"
    except Exception as e:
        logger.error(f"Severity mapping failed: {e}")
        return "Low"
def normalize_syslog_event(raw_event: dict):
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
            "details": raw_event.get("details", ""),
            "raw": str(raw_event)
        }
        return normalized
    except Exception as e:
        logger.error(f"Normalization failed: {e}")
        return None

def parse_syslog_logs():
    """
    Read syslog_test.log and insert normalized events into DB.
    """
    log_file = LOG_DIR / "syslog_test.log"
    with log_file.open() as f, engine.connect() as conn:
        for line in f:
            if not line.strip():
                continue
            raw_event = {
                "timestamp": line[:15],  # syslog timestamp format
                "host": "localhost",
                "process": "syslog",
                "details": line.strip()
            }
            event = normalize_syslog_event(raw_event)
            if event:
                stmt = insert(events).values(**event)
                conn.execute(stmt)
        conn.commit()
    logger.info("[+] Syslog logs parsed and stored")


if __name__ == "__main__":
    parse_syslog_logs()