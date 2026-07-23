from datetime import datetime, timedelta
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import select, and_

logger = get_logger("PowerShellDetection")

def detect_suspicious_powershell(threshold=3, window_minutes=15):
    """
    Detect suspicious PowerShell execution events.
    Flags multiple PowerShell invocations in a short time window.
    """
    with engine.connect() as conn:
        stmt = select(events).where(
            and_(
                events.c.source == "Windows",
                events.c.details.like("%powershell%")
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
                    "rule": "Suspicious PowerShell Activity",
                    "host": host,
                    "count": count,
                    "severity": "High",
                    "timestamp": now
                })
        return alerts

if __name__ == "__main__":
    alerts = detect_suspicious_powershell()
    for a in alerts:
        print("ALERT:", a)
