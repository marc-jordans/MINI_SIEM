from sqlalchemy import create_engine, Column, Integer, String, DateTime, MetaData, Table, insert
from datetime import datetime

engine = create_engine("sqlite:///minisiem.db")
metadata = MetaData()

events = Table("events", metadata,
    Column("id", Integer, primary_key=True),
    Column("timestamp", DateTime),
    Column("source", String),
    Column("event_type", String),
    Column("user", String),
    Column("host", String),
    Column("severity", String),
    Column("details", String),
)

alerts = Table("alerts", metadata,
    Column("id", Integer, primary_key=True),
    Column("timestamp", DateTime),
    Column("rule_name", String),
    Column("severity", String),
    Column("description", String),
)

rules = Table("rules", metadata,
    Column("id", Integer, primary_key=True),
    Column("rule_name", String),
    Column("condition", String),
    Column("severity", String),
)

# Create tables if they don't exist
metadata.create_all(engine)


# --- Insert functions ---
def insert_event(event_data: dict):
    """Insert a normalized event into the events table."""
    with engine.connect() as conn:
        stmt = insert(events).values(**event_data)
        conn.execute(stmt)
        conn.commit()

def insert_alert(alert_data: dict):
    """Insert an alert into the alerts table."""
    with engine.connect() as conn:
        stmt = insert(alerts).values(**alert_data)
        conn.execute(stmt)
        conn.commit()

def insert_rule(rule_data: dict):
    """Insert a rule into the rules table."""
    with engine.connect() as conn:
        stmt = insert(rules).values(**rule_data)
        conn.execute(stmt)
        conn.commit()

# --- Example usage ---
if __name__ == "__main__":
    # Example normalized event
    sample_event = {
        "timestamp": datetime.utcnow(),
        "source": "syslog",
        "event_type": "login_failure",
        "user": "jdoe",
        "host": "server01",
        "severity": "high",
        "details": "Failed login attempt from 192.168.1.10"
    }
    insert_event(sample_event)

    print("Sample event inserted successfully.")