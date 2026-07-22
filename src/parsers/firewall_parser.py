from datetime import datetime
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import insert

logger = get_logger("FirewallParser")

def normalize_firewall_event(raw_event):
    """
    Normalize a raw firewall event dict into SIEM schema.
    """
    try:
        normalized = {
            "timestamp": parse_timestamp(raw_event.get("timestamp")),
            "source": "Firewall",
            "event_type": raw_event.get("action", "Unknown"),
            "user": "N/A",  # firewall logs usually don’t have user info
            "host": raw_event.get("src_ip", "Unknown"),
            "severity": map_severity(raw_event.get("action")),
            "details": f"src={raw_event.get('src_ip')} dst={raw_event.get('dst_ip')} action={raw_event.get('action')} {raw_event.get('details','')}"
        }
        return normalized
    except Exception as e:
        logger.error(f"Normalization failed: {e}")
        return None

def parse_timestamp(ts):
    """
    Convert firewall timestamp string into datetime.
    """
    try:
        return datetime.fromisoformat(ts)
    except Exception:
        return datetime.now()  # fallback if format is inconsistent

def map_severity(action):
    """
    Map firewall actions to severity levels.
    """
    mapping = {
        "DENY": "High",
        "BLOCK": "High",
        "ALLOW": "Low",
        "PERMIT": "Low"
    }
    return mapping.get(action.upper(), "Unknown")

def store_firewall_event(normalized_event):
    """
    Insert normalized firewall event into SQLite database.
    """
    try:
        with engine.connect() as conn:
            stmt = insert(events).values(**normalized_event)
            conn.execute(stmt)
            conn.commit()
        logger.info(f"Stored firewall event {normalized_event['event_type']} in DB")
    except Exception as e:
        logger.error(f"DB insert failed: {e}")


if __name__ == "__main__":
    # Example test run
    sample_raw = {
        "timestamp": "2026-07-21T12:45:00",
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "action": "DENY",
        "details": "Blocked outbound DNS request"
    }

    normalized = normalize_firewall_event(sample_raw)
    if normalized:
        store_firewall_event(normalized)
        print("Event stored:", normalized)