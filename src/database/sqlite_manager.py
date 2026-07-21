from sqlalchemy import create_engine, Column, Integer, String, DateTime, MetaData, Table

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

metadata.create_all(engine)
