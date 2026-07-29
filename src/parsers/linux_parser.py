from pathlib import Path
from datetime import datetime
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import insert


LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
logger = get_logger("LinuxParser")

def parse_timestamp(ts: str):
    """
    Convert Linux syslog timestamp string into datetime.
    Example: 'Jul 21 13:05:01'
    """
    try:
        ts_with_year = f"{datetime.now().year} {ts}"
        return datetime.strptime(ts, "%b %d %H:%M:%S")
    except Exception:
        return datetime.now()  # fallback if parsing fails

def map_severity(details: str):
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


def normalize_linux_event(raw_event: dict):
    """
    Normalize a raw Linux log dict into SIEM schema.
    """
    try:
        return {
            "timestamp": parse_timestamp(raw_event.get("timestamp", "")),
            "source": "Linux",
            "event_type": raw_event.get("process", "Unknown"),
            "user": "N/A",  # Linux syslog lines rarely include user directly
            "host": raw_event.get("host", "Unknown"),
            "severity": map_severity(raw_event.get("details")),
            "details": raw_event.get("details", ""),
            "raw": str(raw_event)
        }
    except Exception as e:
        logger.error(f"Normalization failed: {e}")
        return None

def parse_linux_logs():
    """
    Example parser that reads a test file and inserts events.
    """
    log_file = LOG_DIR / "linux_test.log"
    with log_file.open() as f, engine.connect() as conn:
        for line in f:
            if not line.strip():
                continue
            # crude parsing: split into dict
            raw_event = {
                "timestamp": line[:15],  # syslog timestamp format
                "host": "localhost",
                "process": "syslog",
                "details": line.strip()
            }
            event = normalize_linux_event(raw_event)
            if event:
                stmt = insert(events).values(**event)
                conn.execute(stmt)
        conn.commit()
    logger.info("[+] Linux logs parsed and stored")

if __name__ == "__main__":
    parse_linux_logs()