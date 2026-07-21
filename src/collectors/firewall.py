import os
from src.utils.logger import get_logger
from src.utils import config

logger = get_logger("FirewallCollecter")

def collect_firewall_logs(log_file=None, max_events=100):
    """
    Collect firewall logs from a file (default path in config).
    Returns a list of dicts for parsing
    """
    if log_file is None:
        log_file = os.path.join(config.LOG_PATH, "firewall.log")

    collected = []
    try:
        with open(log_file, "r") as f:
            for i, line in enumerate(f):
                if i >= max_events:
                    break
                #Example firewall log format: timestamp, src_ip dst_ip action
                parts = line.strip().split()
                if len(parts) < 4:
                    continue

                record = {
                    "timestamp": parts[0],
                    "source": "Firewall",
                    "src_ip": parts[1],
                    "dst_ip": parts[2],
                    "action": parts[3],
                    "details": " ".join(parts[4:]) if len(parts) > 4 else ""
                }
                collected.append(record)

        logger.info(f"Collected {len(collected)} firewall events")
        return collected
    except FileNotFoundError:
        logger.error(f"Firewall log file not found: {log_file}")
        return []
    except Exception as e:
        logger.error(f"Error collecting firewall logs: {e}")
        return []

if __name__ == "__main__":
    events = collect_firewall_logs(max_events=10)
    for e in events:
        print(e)