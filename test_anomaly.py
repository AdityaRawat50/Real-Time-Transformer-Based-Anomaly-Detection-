import os, re, time, json, sys, ctypes, threading, glob, requests, ipaddress, torch
from torch.autograd import Variable
from collections import deque, defaultdict

# ── CONFIG ─────────────────────────────
LOG_DIR = r"D:\Sharelog"
LOG_GLOB = os.path.join(LOG_DIR, "windowsvmlog_*.log")
WINDOW_SIZE = 10
MODEL_PATH = "Model/centralized_models.pt"
START_TOKEN = 1
THRESHOLD_KEY = -1
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
ALERT_THRESHOLD = 5

WHITELIST_IPS = {"192.168.1.1", "10.0.0.2"}
BLACKLIST_IPS = {"45.83.151.34", "123.45.67.89"}

ip_regex = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

# ── MODEL + MAPPING ────────────────────
try:
    import torch.serialization
    from Transformer import EncoderDecoder, Encoder, greedy_decode
    torch.serialization.add_safe_globals([EncoderDecoder, Encoder])
    model = torch.load(MODEL_PATH, map_location=DEVICE, weights_only=False)
    model.eval()
except Exception as e:
    print(f"[❌] Model error: {e}")
    sys.exit(1)

try:
    with open("log_key_mapping.json", encoding="utf-8") as f:
        log_key_dict = json.load(f)
except Exception as e:
    print(f"[❌] log_key_mapping.json error: {e}")
    sys.exit(1)

# ── UTILS ──────────────────────────────
def map_log_to_key(line: str) -> int:
    for pat, k in log_key_dict.items():
        if pat.lower() in line.lower():
            return int(k)
    return 0

def ip_type(ip: str) -> str:
    try:
        return "Private IP" if ipaddress.ip_address(ip).is_private else "Public IP"
    except Exception:
        return "No IP found"

def ip_policy(ip: str) -> str:
    if ip in WHITELIST_IPS:  return "✅ Whitelisted"
    if ip in BLACKLIST_IPS:  return "🚫 Blacklisted"
    return "⚠️ Unknown"

def geoip(ip: str) -> str:
    try:
        if ipaddress.ip_address(ip).is_private:
            return "🔒 Private IP — No Geo Info"
        r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=3)
        if r.status_code == 200:
            d = r.json()
            loc = f"{d.get('city','')}, {d.get('country','')}".strip(", ")
            org = d.get("org", "Unknown")
            return f"🌍 {loc} | 🏢 {org}"
        return f"❌ GeoIP fail ({r.status_code})"
    except Exception as ex:
        return f"🌐 GeoIP error: {ex}"

def log_anomaly(client_name, line, window):
    with open(f"anomalies_detected_{client_name}.log", "a", encoding="utf-8") as f:
        f.write("ANOMALY DETECTED:\n")
        f.write(f"Log Line: {line}\n")
        f.write(f"Window: {window}\n---\n")

def predict_anomaly(seq):
    if len(seq) < WINDOW_SIZE:
        return False
    inp = torch.tensor([[START_TOKEN]+list(seq)], dtype=torch.long).to(DEVICE)
    msk = Variable(torch.ones(1,1,WINDOW_SIZE+1)).to(DEVICE)
    tgt = torch.tensor([list(seq)], dtype=torch.long).to(DEVICE)
    pred = greedy_decode(model, inp, msk, tgt, max_len=WINDOW_SIZE+1,
                         start_symbol=START_TOKEN, pred=False, g=9)
    return THRESHOLD_KEY in pred

def resilient_tail(path):
    pos = 0
    while True:
        try:
            with open(path, "r", encoding="utf-8") as f:
                f.seek(pos)
                while True:
                    line = f.readline()
                    if not line:
                        break
                    pos = f.tell()
                    yield line.rstrip("\n")
        except Exception as e:
            print(f"[WARN] Error reading {path}: {e}")
        time.sleep(0.5)

# ── PER-CLIENT THREAD ─────────────────
def analyze_log_file(logfile):
    client_name = os.path.splitext(os.path.basename(logfile))[0]
    log_key_window = deque(maxlen=WINDOW_SIZE)
    failed_streaks = defaultdict(int)
    print(f"[▶️] Started monitoring: {logfile}")
    for line in resilient_tail(logfile):
        if not line.strip():
            continue
        print(f"[✏️] [{client_name}] {line}")
        log_key_window.append(map_log_to_key(line))
        m = ip_regex.search(line)
        ip_found = m.group(0) if m else None

        if "| ID 4625 |" in line and ip_found:
            failed_streaks[ip_found] += 1
            if failed_streaks[ip_found] >= ALERT_THRESHOLD:
                msg = (f"⚠ ALERT [{client_name}]: "
                       f"{failed_streaks[ip_found]} consecutive failed logons from {ip_found}")
                print(f"[⚠ GUI] {msg}")
                try:
                    ctypes.windll.user32.MessageBoxW(
                        0, msg, f"{client_name} Security Log Alert", 0x40)
                except Exception:
                    pass
                failed_streaks[ip_found] = 0
        elif "| ID 4624 |" in line and ip_found:
            failed_streaks[ip_found] = 0

        print(f"[🌐 IP Type] {ip_type(ip_found) if ip_found else 'No IP found'}")
        if ip_found:
            print(f"[🔎 IP] {ip_found} | {ip_policy(ip_found)}")
            print(f"[📍 GeoIP] {geoip(ip_found)}")
        else:
            print("[🧭 IP] No valid IP found.")

        if len(log_key_window) == WINDOW_SIZE:
            if predict_anomaly(list(log_key_window)):
                print(f"[🚨 ANOMALY] [{client_name}] {line}")
                print(f"[🔍 Window] {list(log_key_window)}")
                log_anomaly(client_name, line, list(log_key_window))
            else:
                print(f"[✅ Normal] [{client_name}] {line}")

# ── MAIN: DYNAMICALLY SPAWN THREADS ────
def main():
    os.makedirs(LOG_DIR, exist_ok=True)
    observed = set()
    threads = []
    print("[👁️‍🗨️] Multi-client log monitoring started (locks prevented)." )
    while True:
        files = set(glob.glob(LOG_GLOB))
        new_files = files - observed
        for logfile in new_files:
            t = threading.Thread(target=analyze_log_file, args=(logfile,), daemon=True)
            t.start()
            threads.append(t)
            print(f"[🆕] Monitoring thread started for {logfile}")
        observed.update(new_files)
        time.sleep(2)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[👋] Goodbye!")
    except Exception as e:
        print(f"[❌] Unexpected error: {e}")
        sys.exit(1)
