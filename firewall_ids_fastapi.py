
# backend/firewall_ids_fastapi.py
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
import time, random
from collections import deque, defaultdict
from pydantic import BaseModel
from typing import Union

app = FastAPI(title="Firewall + IDS Engine")

# Allow React frontend to access API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- Firewall Rules (modifiable via API) ----------
# rule format: {"action":"DENY"/"ALLOW", "src_ip":"*", "dst_ip":"*", "dst_port":"*", "protocol":"*"}
RULES = [
    {"action": "DENY", "src_ip": "10.0.0.100", "dst_ip": "*", "dst_port": "*", "protocol": "*"},
    {"action": "ALLOW", "src_ip": "*", "dst_ip": "*", "dst_port": 443, "protocol": "TCP"},
    {"action": "ALLOW", "src_ip": "192.168.1.10", "dst_ip": "*", "dst_port": 22, "protocol": "TCP"},
    {"action": "ALLOW", "src_ip": "*", "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "UDP"},
]
DEFAULT_POLICY = "DENY"

# ---------- IDS params ----------
FAIL_WINDOW = 60  # seconds
FAIL_THRESHOLD = 7
PORTSCAN_PORTS_THRESHOLD = 10

# ---------- State ----------
failed_attempts = defaultdict(lambda: deque())
distinct_ports = defaultdict(lambda: defaultdict(lambda: deque()))
logs = deque(maxlen=500)    # latest logs
alerts = deque(maxlen=200)  # latest alerts

# ---------- Helper functions ----------
def ip_match(rule_val, ip):
    return rule_val == "*" or rule_val == ip

def port_match(rule_val, port):
    if rule_val == "*": return True
    if isinstance(rule_val, tuple): return rule_val[0] <= port <= rule_val[1]
    return rule_val == port

def proto_match(rule_val, proto):
    return rule_val == "*" or rule_val.upper() == proto.upper()

def match_rule(rule, pkt):
    return (ip_match(rule["src_ip"], pkt["src_ip"]) and
            ip_match(rule["dst_ip"], pkt["dst_ip"]) and
            port_match(rule["dst_port"], pkt["dst_port"]) and
            proto_match(rule["protocol"], pkt["protocol"]))

def apply_rules(pkt):
    for r in RULES:
        if match_rule(r, pkt):
            return r["action"]
    return DEFAULT_POLICY

def record_failure(src_ip, dst_port):
    now = time.time()
    dq = failed_attempts[src_ip]
    dq.append(now)
    while dq and dq[0] < now - FAIL_WINDOW:
        dq.popleft()
    p_dq = distinct_ports[src_ip][dst_port]
    p_dq.append(now)
    while p_dq and p_dq[0] < now - FAIL_WINDOW:
        p_dq.popleft()

def check_anomalies(src_ip):
    now = time.time()
    dq = failed_attempts[src_ip]
    while dq and dq[0] < now - FAIL_WINDOW:
        dq.popleft()
    if len(dq) >= FAIL_THRESHOLD:
        return f"BRUTE_FORCE: {src_ip} has {len(dq)} failed attempts"
    # ports tried recently
    ports_tried = [p for p, d in distinct_ports[src_ip].items() if any(ts >= now - FAIL_WINDOW for ts in d)]
    if len(ports_tried) >= PORTSCAN_PORTS_THRESHOLD:
        return f"PORT_SCAN: {src_ip} tried {len(ports_tried)} distinct ports"
    return None

def process_packet(pkt):
    action = apply_rules(pkt)
    log_entry = {
        "time": time.strftime("%H:%M:%S"),
        "src": pkt["src_ip"],
        "dst": f"{pkt['dst_ip']}:{pkt['dst_port']}",
        "proto": pkt["protocol"],
        "action": action
    }
    logs.appendleft(log_entry)
    if action == "DENY":
        record_failure(pkt["src_ip"], pkt["dst_port"])
        alert_msg = check_anomalies(pkt["src_ip"])
        if alert_msg:
            alerts.appendleft({"time": log_entry["time"], "msg": alert_msg})

# ---------- Traffic Simulation ----------
def random_ip():
    # use TEST-NET-3 203.0.113.x for sample external IPs
    return f"203.0.113.{random.randint(1,254)}"

def simulate_traffic_once():
    samples = [
        {"src_ip": random_ip(), "dst_ip": "93.184.216.34", "dst_port": 443, "protocol": "TCP"},
        {"src_ip": "10.0.0.100", "dst_ip": "93.184.216.34", "dst_port": 80, "protocol": "TCP"},
        {"src_ip": random_ip(), "dst_ip": "93.184.216.34", "dst_port": random.randint(20,2000), "protocol": "TCP"},
        {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.5", "dst_port": 22, "protocol": "TCP"},
    ]
    pkt = random.choice(samples)
    process_packet(pkt)
    return pkt

# ---------- Request Models ----------
class Packet(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str

class Rule(BaseModel):
    action: str
    src_ip: str = "*"
    dst_ip: str = "*"
    dst_port: Union[int, str] = "*"  # keep simple: int or "*"
    protocol: str = "*"

# ---------- Routes ----------
@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <h2>Firewall + IDS Engine (FastAPI)</h2>
    <p>Use the React dashboard to interact or use the API endpoints.</p>
    <ul>
      <li>/api/logs</li>
      <li>/api/alerts</li>
      <li>/api/rules</li>
      <li>/simulate?count=5</li>
      <li>/check (POST) - check a packet</li>
      <li>/docs - interactive API docs</li>
    </ul>
    """

@app.get("/api/logs")
def get_logs():
    return JSONResponse(list(logs))

@app.get("/api/alerts")
def get_alerts():
    return JSONResponse(list(alerts))

@app.get("/api/rules")
def get_rules():
    return JSONResponse(RULES)

@app.post("/api/rules", status_code=201)
def add_rule(rule: Rule):
    # normalize dst_port if "*" or int
    rp = rule.dict()
    # try cast dst_port to int when possible
    if isinstance(rp["dst_port"], str) and rp["dst_port"] != "*":
        try:
            rp["dst_port"] = int(rp["dst_port"])
        except:
            raise HTTPException(status_code=400, detail="dst_port must be integer or '*'")
    RULES.append(rp)
    return JSONResponse({"status": "ok", "rules": RULES})

@app.delete("/api/rules/{idx}")
def delete_rule(idx: int):
    if idx < 0 or idx >= len(RULES):
        raise HTTPException(status_code=404, detail="rule index out of range")
    RULES.pop(idx)
    return JSONResponse({"status": "ok", "rules": RULES})

@app.get("/simulate")
def simulate(count: int = 5):
    created = []
    for _ in range(max(1, count)):
        p = simulate_traffic_once()
        created.append(p)
    return JSONResponse({"status": "ok", "simulated": len(created)})

@app.post("/check")
def check_packet(packet: Packet):
    pkt = packet.dict()
    action = apply_rules(pkt)
    # record logs/alerts as well
    process_packet(pkt)
    return JSONResponse({"action": action, "packet": pkt})

# ---------- Small stats endpoint ----------
@app.get("/api/stats")
def get_stats():
    total = len(logs)
    allowed = sum(1 for l in logs if l["action"] == "ALLOW")
    denied = total - allowed
    return JSONResponse({"total_logs": total, "allowed": allowed, "denied": denied, "rules_count": len(RULES)})

# ---------- Run with uvicorn ----------
# uvicorn firewall_ids_fastapi:app --reload

