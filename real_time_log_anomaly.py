import os, re, time, json, sys, ctypes, string, requests, ipaddress, torch
from torch.autograd import Variable
from collections import deque, defaultdict

# ── CONFIG ────────────────────────────────────────────────────────────────────
LOG_FILE        = r"D:\\Sharelog\\windowsvmlog.log"
WINDOW_SIZE     = 10
MODEL_PATH      = "Model/centralized_models.pt"
START_TOKEN     = 1
THRESHOLD_KEY   = -1
DEVICE          = torch.device("cuda" if torch.cuda.is_available() else "cpu")

# ── ALERT: pop a GUI box after N consecutive 4625s from the same IP ───────────
ALERT_THRESHOLD = 5
failed_streaks  = defaultdict(int)            # {ip: consecutive‑fail count}

# ── IP policy lists ──────────────────────────────────────────────────────────
WHITELIST_IPS = {"192.168.1.1", "10.0.0.2"}
BLACKLIST_IPS = {"45.83.151.34", "123.45.67.89"}

# ── CONSTANTS ────────────────────────────────────────────────────────────────
ip_regex = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')   # basic IPv4

# ── LOAD TRANSFORMER MODEL ───────────────────────────────────────────────────
try:
    import torch.serialization
    from Transformer import EncoderDecoder, Encoder, greedy_decode
except ImportError as e:
    print(f"[❌] Import error: {e}"); sys.exit(1)

print("[🔄] Loading model…")
try:
    torch.serialization.add_safe_globals([EncoderDecoder, Encoder])
    model = torch.load(MODEL_PATH, map_location=DEVICE, weights_only=False)
    model.eval(); print("[✅] Model loaded.")
except Exception as e:
    print(f"[❌] Model load error: {e}"); sys.exit(1)

# ── LOAD LOG‑KEY MAPPING ─────────────────────────────────────────────────────
try:
    with open("log_key_mapping.json", encoding="utf-8") as f:
        log_key_dict = json.load(f)
    print(f"[✅] Loaded {len(log_key_dict)} log-key mappings")
except Exception as e:
    print(f"[❌] log_key_mapping.json error: {e}"); sys.exit(1)

log_key_window = deque(maxlen=WINDOW_SIZE)    # sliding window for Transformer

# ── UTILS ─────────────────────────────────────────────────────────────────────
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

def log_anomaly(line, window):
    with open("anomalies_detected.log", "a", encoding="utf-8") as f:
        f.write("ANOMALY DETECTED:\n")
        f.write(f"Log Line: {line}\n")
        f.write(f"Window: {window}\n---\n")

def predict_anomaly(seq):
    if len(seq) < WINDOW_SIZE:
        return False
    inp = torch.tensor([[START_TOKEN]+list(seq)], dtype=torch.long).to(DEVICE)
    msk = Variable(torch.ones(1,1,WINDOW_SIZE+1)).to(DEVICE)
    tgt = torch.tensor([list(seq)], dtype=torch.long).to(DEVICE)
    pred = greedy_decode(model, inp, msk, tgt,
                         max_len=WINDOW_SIZE+1,
                         start_symbol=START_TOKEN,
                         pred=False, g=9)
    return THRESHOLD_KEY in pred

def follow(fp):
    fp.seek(0, os.SEEK_END)
    while True:
        line = fp.readline()
        if not line:
            time.sleep(0.1); continue
        yield line.rstrip("\n")

# ── NEW: Robust encoding opener ───────────────────────────────────────────────
def open_log_file(path: str):
    """Try utf‑16‑le → utf‑16‑be → utf‑8 until one succeeds."""
    for enc in ("utf-16-le", "utf-16-be", "utf-8"):
        try:
            f = open(path, "r", encoding=enc)
            f.read(1)        # force decode test
            f.seek(0)
            print(f"[ℹ️] Reading log as {enc}.")
            return f
        except UnicodeError:
            continue
    print("[❌] Could not decode log with utf‑16‑le / utf‑16‑be / utf‑8."); sys.exit(1)

# ── MAIN LOOP ────────────────────────────────────────────────────────────────
def main():
    print("[👁️‍🗨️] Real‑time log anomaly detection started.")
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    open(LOG_FILE, "a").close()              # ensure file exists

    logfile = open_log_file(LOG_FILE)

    for line in follow(logfile):
        if not line.strip(): continue

        print(f"[✏️] {line}")
        log_key_window.append(map_log_to_key(line))

        # IP extraction
        m = ip_regex.search(line); ip_found = m.group(0) if m else None

        # failed‑login streak
        if "| ID 4625 |" in line and ip_found:
            failed_streaks[ip_found] += 1
            if failed_streaks[ip_found] >= ALERT_THRESHOLD:
                msg = (f"⚠ ALERT: {failed_streaks[ip_found]} consecutive "
                       f"failed logons from {ip_found}")
                print(f"[⚠ GUI] {msg}")
                ctypes.windll.user32.MessageBoxW(0, msg,
                                                 "Security Log Alert", 0x40)
                failed_streaks[ip_found] = 0
        elif "| ID 4624 |" in line and ip_found:
            failed_streaks[ip_found] = 0

        # info prints
        print(f"[🌐 IP Type] {ip_type(ip_found) if ip_found else 'No IP found'}")
        if ip_found:
            print(f"[🔎 IP] {ip_found} | {ip_policy(ip_found)}")
            print(f"[📍 GeoIP] {geoip(ip_found)}")
        else:
            print("[🧭 IP] No valid IP found.")

        # Transformer anomaly detection
        if len(log_key_window) == WINDOW_SIZE:
            if predict_anomaly(list(log_key_window)):
                print(f"[🚨 ANOMALY] {line}")
                print(f"[🔍 Window] {list(log_key_window)}")
                log_anomaly(line, list(log_key_window))
            else:
                print(f"[✅ Normal] {line}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[👋] Goodbye!")
    except Exception as e:
        print(f"[❌] Unexpected error: {e}"); sys.exit(1)
