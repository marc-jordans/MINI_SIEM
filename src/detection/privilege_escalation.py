from datetime import datetime, timedelta
from src.utils.logger import get_logger
from src.database.sqlite_manager import engine, events
from sqlalchemy import select, or_

logger = get_logger("PrivilegeEscalationDetection")

def detect_privilege_escalation(window_minutes=30):
    """
    Detect suspicious privilege escalation attempts.
    Flags sudo failures (Linux) or privilege escalation events (Windows).
    """
    with engine.connect() as conn:
        stmt = select(events).where(
            or_(
                events.c.details.like("%sudo%"),
                events.c.details.like("%privilege%"),
                events.c.details.like("%SeDebugPrivilege%"),
                events.c.details.like("%SeTcbPrivilege%")
            )
        )
        rows = conn.execute(stmt).fetchall()

        alerts = []
        now = datetime.now()
        window_start = now - timedelta(minutes=window_minutes)

        for r in rows:
            if r.timestamp >= window_start:
                alerts.append({
                    "rule": "Privilege Escalation Attempt",
                    "user": r.user,
                    "host": r.host,
                    "severity": "High",
                    "details": r.details,
                    "timestamp": now
                })
        return alerts

if __name__ == "__main__":
    alerts = detect_privilege_escalation()
    for a in alerts:
        print("ALERT:", a)