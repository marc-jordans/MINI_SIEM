import win32evtlog
from src.utils.logger import get_logger
from src.utils import config
db_path = os.path.join(os.path.dirname(__file__), "..", "database", "minisiem.db")
conn = sqlite3.connect(db_path)

logger = get_logger("WindowsCollector")

def collect_windows_logs(server="localhost", log_type="Security", max_events=100):
    try:
        handle = win32evtlog.OpenEventLog(server, log_type)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        events = win32evtlog.ReadEventLog(handle, flags, 0)

        collected = []
        for evt in events[:max_events]:
            record = {
                "timestamp": evt.TimeGenerated.Format(),
                "source": log_type,
                "event_id": evt.EventID,
                "event_type": evt.EventType,
                "user": evt.Sid if evt.Sid else "N/A",
                "host": server,
                "details": evt.StringInserts,
            }
            collected.append(record)

            logger.info(f"Collected {len(collected)} events from {log_type}")
            return collected

    except Exception as e:
        logger.error(f"Error collecting Windows logs: {e}")
        return []

if __name__ == "__main__":
    events = collect_windows_logs(log_type="Application", max_events=10)
    for e in events:
        print(e)
