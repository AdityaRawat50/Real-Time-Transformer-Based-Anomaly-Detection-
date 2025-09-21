from flask import Flask, request, jsonify
import torch
from torch.autograd import Variable
from collections import deque, defaultdict
import json
import os
import string
import re
import ipaddress
import ctypes

# === CONFIG ===
WINDOW_SIZE     = 10
MODEL_PATH      = "Model/centralized_models.pt"
START_TOKEN     = 1
THRESHOLD_KEY   = -1
DEVICE          = torch.device("cuda" if torch.cuda.is_available() else "cpu")

# === IP Tracking ===
ALERT_THRESHOLD = 3
failed_streaks  = defaultdict(int)  # {ip: current 4625 streak}

# === CONSTANTS ===
ip_regex = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
log_key_window = deque(maxlen=WINDOW_SIZE)

# === Load Model ===
try:
    from Transformer import EncoderDecoder, Encoder, greedy_decode
    torch.serialization.add_safe_globals([EncoderDecoder, Encoder])
    model = torch.load(MODEL_PATH, map_location=DEVICE, weights_only=False)
    model.eval()
    print("[✅] Model loaded.")
except Exception as e:
    print(f"[❌] Error loading model: {e}")
    exit(1)

# === Load Log Key Mapping ===
try:
    with open("log_key_mapping.json", "r", encoding="utf-8") as f:
        log_key_dict = json.load(f)
    print(f"[✅] Loaded {len(log_key_dict)} log-key mappings")
except Exception as e:
    print(f"[❌] Error loading log key mapping: {e}")
    exit(1)

# === Helpers ===
def map_log_to_key(line):
    for pat, k in log_key_dict.items():
        if pat.lower() in line.lower():
            return int(k)
    return 0

def predict_anomaly(seq):
    if len(seq) < WINDOW_SIZE:
        return False
    inp = torch.tensor([[START_TOKEN]+list(seq)], dtype=torch.long).to(DEVICE)
    msk = Variable(torch.ones(1, 1, WINDOW_SIZE+1)).to(DEVICE)
    tgt = torch.tensor([list(seq)], dtype=torch.long).to(DEVICE)
    pred = greedy_decode(
        model, inp, msk, tgt,
        max_len=WINDOW_SIZE+1,
        start_symbol=START_TOKEN,
        pred=False, g=9
    )
    return THRESHOLD_KEY in pred

def log_anomaly(line, window):
    with open("anomalies_detected.log", "a", encoding="utf-8") as f:
        f.write("ANOMALY DETECTED:\n")
        f.write(f"Log Line: {line}\n")
        f.write(f"Window: {window}\n---\n")

# === Flask API ===
app = Flask(__name__)

@app.route("/",["GET"])
def greet():
    return "hello, world"

@app.route("/receive_log", methods=["POST"])
def receive_log():
    data = request.get_json()
    log_line = data.get("log")

    if not log_line:
        return jsonify({"status": "error", "message": "Missing log line."}), 400

    print(f"[✏️ Received] {log_line}")

    # Log to sliding window
    log_key = map_log_to_key(log_line)
    log_key_window.append(log_key)

    # IP extraction
    m = ip_regex.search(log_line)
    ip_found = m.group(0) if m else None

    # Failed login detection
    if "| ID 4625 |" in log_line and ip_found:
        failed_streaks[ip_found] += 1
        if failed_streaks[ip_found] >= ALERT_THRESHOLD:
            msg = (f"⚠ ALERT: {failed_streaks[ip_found]} consecutive failed logons from {ip_found}")
            print(f"[⚠ ALERT] {msg}")
            ctypes.windll.user32.MessageBoxW(0, msg, "Security Log Alert", 0x40)
            failed_streaks[ip_found] = 0
    elif "| ID 4624 |" in log_line and ip_found:
        failed_streaks[ip_found] = 0

    # Anomaly detection
    if len(log_key_window) == WINDOW_SIZE:
        if predict_anomaly(list(log_key_window)):
            print(f"[🚨 ANOMALY] {log_line}")
            log_anomaly(log_line, list(log_key_window))
        else:
            print(f"[✅ Normal] {log_line}")

    return jsonify({"status": "ok", "message": "Log processed"})

# === Start Flask Server ===
if __name__ == "__main__":
    print("[🚀] Flask server running on http://0.0.0.0:5000")
    app.run(host="0.0.0.0", port=5000)
