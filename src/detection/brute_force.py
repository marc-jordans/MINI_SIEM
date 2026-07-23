from datetime import datetime, timedelta
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import select, and_

logger = get_logger("BruteForceDetection")

def detect_brute_force(threshold=5, window_minutes=10):
    """
    Detect brute force login attempts (multiple failed logins in short time).
    """

    with engine.connect() as conn:
        stmt = select(events).where(
            and_(
                events.c.source == "Windows",
                events.c.event_type == "Failure Audit"
            )
        )
        rows = conn.execute(stmt).fetchall()

        suspicious = {}
        now = datetime.now()
        window_start = now - timedelta(minutes=window_minutes)

        for r in rows:
            if r.timestamp >= window_start:
                key = (r.user, r.host)
                suspicious[key] = suspicious.get(key, 0) + 1

        alerts = []
        for (user, host), count in suspicious.items():
            if count >= threshold:
                alerts.append({
                    "rule": "Brute Force Login",
                    "user": user,
                    "host": host,
                    "count": count,
                    "severity": "High",
                    "timestamp": now
                })
        return alerts