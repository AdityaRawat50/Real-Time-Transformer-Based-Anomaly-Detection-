import time
import random

log_file = r"D:\\Windows 10 shared\\windows10log.log"

normal_logs = [
    "Accepted password for user root",
    "session opened for user aditya",
    "Connection closed by 127.0.0.1 port 22",
    "User logged in from 220.156.184.9"
]

anomaly_logs = [
    "Failed password for root",
    "Invalid user guest from 10.0.2.15",
    "Multiple authentication failures",
    "Segfault in sshd"
]

while True:
    # Randomly pick normal or anomaly log
    if random.random() < 0.8:
        line = random.choice(normal_logs)
    else:
        line = random.choice(anomaly_logs)

    with open(log_file, "a", encoding="utf-8") as f:
        f.write(line + "\n")
        print(f"[Simulated] {line}")

    time.sleep(3)  # every 3 seconds
