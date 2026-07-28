# tests/simulate_logs.py
import time
from pathlib import Path

while True:
    with open("logs/test.log", "a") as f:
        f.write("Failed login attempt from 192.168.1.10\n")
    time.sleep(10)
