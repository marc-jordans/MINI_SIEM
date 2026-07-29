import sqlite3
import os
from src.utils.logger import get_logger
from src.utils import config
db_path = os.path.join(os.path.dirname(__file__), "..", "database", "minisiem.db")

logger = get_logger("LinuxCollector")

def collect_linux_logs(log_file="/var/log/auth.log", max_events=100):
    """
    Collect Linux logs from a specified file.
    Returns a list of dicts for parsing.
    """
    collected = []
    try:
        with open(log_file, "r") as f:
            for i, line in enumerate(f):
                if i >= max_events:
                    break
                # Example log format: "Jul 21 13:05:01 hostname process[pid]: message"
                parts = line.strip().split()
                if len(parts) < 5:
                    continue

                record = {
                    "timestamp": " ".join(parts[0:3]),   # e.g. Jul 21 13:05:01
                    "source": "Linux",
                    "host": parts[3],                   # hostname
                    #"process": parts[4].split(":")[0],  # process name
                    "details": " ".join(parts[5:])      # rest of the message
                }
                collected.append(record)

        logger.info(f"Collected {len(collected)} Linux events from {log_file}")
        return collected

    except FileNotFoundError:
        logger.error(f"Linux log file not found: {log_file}")
        return []
    except Exception as e:
        logger.error(f"Error collecting Linux logs: {e}")
        return []


def save_events(events):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    for e in events:
        cursor.execute("""
            INSERT INTO events (timestamp, source, host, details)
            VALUES (?, ?, ?, ?, ?)
        """, (e["timestamp"], e["source"], e["host"], e["details"]))

    conn.commit()
    conn.close()


if __name__ == "__main__":
    events = collect_linux_logs(max_events=10)
    for e in events:
        print(e)
    save_events(events)
