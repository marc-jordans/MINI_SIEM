from datetime import datetime, timedelta
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import select, and_

logger = get_logger("USBDetection")

def detect_usb_insertions(threshold=3, window_minutes=30):
    """
    Detect suspicious USB device insertions.
    Flags multiple USB events in a short time window.
    """
    with engine.connect() as conn:
        stmt = select(events).where(
            and_(
                events.c.source == "Windows",
                events.c.details.like("%USB%")
            )
        )
        rows = conn.execute(stmt).fetchall()

        suspicious = {}
        now = datetime.now()
        window_start = now - timedelta(minutes=window_minutes)

        for r in rows:
            if r.timestamp >= window_start:
                key = r.host
                suspicious[key] = suspicious.get(key, 0) + 1

        alerts = []
        for host, count in suspicious.items():
            if count >= threshold:
                alerts.append({
                    "rule": "Suspicious USB Activity",
                    "host": host,
                    "count": count,
                    "severity": "Medium",
                    "timestamp": now
                })
        return alerts

if __name__ == "__main__":
    alerts = detect_usb_insertions()
    for a in alerts:
        print("ALERT:", a)