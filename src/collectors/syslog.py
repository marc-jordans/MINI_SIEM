import socket
from src.utils.logger import get_logger

logger = get_logger("SysLogCollector")

def collect_syslog(host="0.0.0.0", port=514, max_events=10):
    """
    Listen for syslog messages on UDP port 514.
    Returns a list of dicts for parsing.
    """
    collected = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((host, port))
        logger.info(f"Listening for syslog on {host}:{port}")

        while len(collected) < max_events:
            data, addr = sock.recvfrom(4096)
            message = data.decode(errors="ignore").strip()
            record = {
                "timestamp": None,  # parser will normalize later
                "source": "Syslog",
                "host": addr[0],
                "event_type": "syslog",
                "details": message
            }
            collected.append(record)

        sock.close()
        logger.info(f"Collected {len(collected)} syslog events")
        return collected
    except Exception as e:
        logger.error(f"Error collecting syslog: {e}")
        return []

if __name__ == "__main__":
    events = collect_syslog(max_events=5)
    for e in events:
        print(e)