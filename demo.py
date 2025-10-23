# from flask import Flask, jsonify, render_template_string
# import time, random
# from collections import deque, defaultdict

# app = Flask(__name__)

# # ---------- Firewall Rules ----------
# RULES = [
#     {"action": "DENY", "src_ip": "10.0.0.100", "dst_ip": "*", "dst_port": "*", "protocol": "*"},
#     {"action": "ALLOW", "src_ip": "*", "dst_ip": "*", "dst_port": 443, "protocol": "TCP"},
#     {"action": "ALLOW", "src_ip": "192.168.1.10", "dst_ip": "*", "dst_port": 22, "protocol": "TCP"},
#     {"action": "ALLOW", "src_ip": "*", "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "UDP"},
# ]
# DEFAULT_POLICY = "DENY"

# # ---------- IDS params ----------
# FAIL_WINDOW = 60
# FAIL_THRESHOLD = 7
# PORTSCAN_PORTS_THRESHOLD = 10

# # ---------- State ----------
# failed_attempts = defaultdict(lambda: deque())
# distinct_ports = defaultdict(lambda: defaultdict(lambda: deque()))
# logs = deque(maxlen=200)
# alerts = deque(maxlen=50)

# # ---------- Helpers ----------
# def ip_match(rule_val, ip): return rule_val == "*" or rule_val == ip
# def port_match(rule_val, port):
#     if rule_val == "*": return True
#     if isinstance(rule_val, tuple): return rule_val[0] <= port <= rule_val[1]
#     return rule_val == port
# def proto_match(rule_val, proto): return rule_val == "*" or rule_val.upper() == proto.upper()

# def match_rule(rule, pkt):
#     return (ip_match(rule["src_ip"], pkt["src_ip"]) and
#             ip_match(rule["dst_ip"], pkt["dst_ip"]) and
#             port_match(rule["dst_port"], pkt["dst_port"]) and
#             proto_match(rule["protocol"], pkt["protocol"]))

# def apply_rules(pkt):
#     for r in RULES:
#         if match_rule(r, pkt):
#             return r["action"]
#     return DEFAULT_POLICY

# def record_failure(src_ip, dst_port):
#     now = time.time()
#     dq = failed_attempts[src_ip]
#     dq.append(now)
#     while dq and dq[0] < now - FAIL_WINDOW: dq.popleft()
#     p_dq = distinct_ports[src_ip][dst_port]
#     p_dq.append(now)
#     while p_dq and p_dq[0] < now - FAIL_WINDOW: p_dq.popleft()

# def check_anomalies(src_ip):
#     now = time.time()
#     dq = failed_attempts[src_ip]
#     while dq and dq[0] < now - FAIL_WINDOW: dq.popleft()
#     if len(dq) >= FAIL_THRESHOLD:
#         return f"BRUTE_FORCE: {src_ip} has {len(dq)} failed attempts!"
#     ports_tried = [p for p, d in distinct_ports[src_ip].items() if any(ts >= now - FAIL_WINDOW for ts in d)]
#     if len(ports_tried) >= PORTSCAN_PORTS_THRESHOLD:
#         return f"PORT_SCAN: {src_ip} tried {len(ports_tried)} distinct ports!"
#     return None

# def process_packet(pkt):
#     action = apply_rules(pkt)
#     log_entry = {
#         "time": time.strftime("%H:%M:%S"),
#         "src": pkt["src_ip"],
#         "dst": f"{pkt['dst_ip']}:{pkt['dst_port']}",
#         "proto": pkt["protocol"],
#         "action": action
#     }
#     logs.appendleft(log_entry)

#     if action == "DENY":
#         record_failure(pkt["src_ip"], pkt["dst_port"])
#         alert_msg = check_anomalies(pkt["src_ip"])
#         if alert_msg:
#             alerts.appendleft({"time": log_entry["time"], "msg": alert_msg})

# # ---------- Demo traffic ----------
# def random_ip():
#     return f"203.0.113.{random.randint(1,254)}"

# def simulate_traffic():
#     samples = [
#         {"src_ip": random_ip(), "dst_ip": "93.184.216.34", "dst_port": 443, "protocol": "TCP"},
#         {"src_ip": "10.0.0.100", "dst_ip": "93.184.216.34", "dst_port": 80, "protocol": "TCP"},
#         {"src_ip": random_ip(), "dst_ip": "93.184.216.34", "dst_port": random.randint(20,40), "protocol": "TCP"},
#         {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.5", "dst_port": 22, "protocol": "TCP"},
#     ]
#     process_packet(random.choice(samples))

# # ---------- Routes ----------
# @app.route("/")
# def dashboard():
#     return render_template_string(DASHBOARD_HTML)

# @app.route("/api/logs")
# def get_logs(): return jsonify(list(logs))

# @app.route("/api/alerts")
# def get_alerts(): return jsonify(list(alerts))

# @app.route("/simulate")
# def simulate():
#     for _ in range(5): simulate_traffic()
#     return jsonify({"status": "ok"})

# # ---------- Simple HTML/JS Dashboard ----------
# DASHBOARD_HTML = """
# <!doctype html>
# <html>
# <head>
#   <title>Firewall + IDS Dashboard</title>
#   <style>
#     body { font-family: Arial, sans-serif; margin:20px; }
#     table { border-collapse: collapse; width:100%; margin-bottom:20px; }
#     th, td { border:1px solid #ccc; padding:6px; text-align:left; }
#     th { background:#eee; }
#     .ALLOW { color:green; font-weight:bold; }
#     .DENY { color:red; font-weight:bold; }
#   </style>
# </head>
# <body>
#   <h2>Firewall Logs</h2>
#   <table id="logTable">
#     <tr><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Action</th></tr>
#   </table>

#   <h2>IDS Alerts</h2>
#   <table id="alertTable">
#     <tr><th>Time</th><th>Message</th></tr>
#   </table>

#   <button onclick="simulate()">Generate Traffic</button>

# <script>
# async function refresh() {
#   let logRes = await fetch('/api/logs');
#   let logs = await logRes.json();
#   let logTable = document.getElementById("logTable");
#   logTable.innerHTML = "<tr><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Action</th></tr>";
#   logs.forEach(l => {
#     let row = logTable.insertRow();
#     row.insertCell(0).innerText = l.time;
#     row.insertCell(1).innerText = l.src;
#     row.insertCell(2).innerText = l.dst;
#     row.insertCell(3).innerText = l.proto;
#     let actCell = row.insertCell(4);
#     actCell.innerText = l.action;
#     actCell.className = l.action;
#   });

#   let alertRes = await fetch('/api/alerts');
#   let alerts = await alertRes.json();
#   let alertTable = document.getElementById("alertTable");
#   alertTable.innerHTML = "<tr><th>Time</th><th>Message</th></tr>";
#   alerts.forEach(a => {
#     let row = alertTable.insertRow();
#     row.insertCell(0).innerText = a.time;
#     row.insertCell(1).innerText = a.msg;
#   });
# }

# async function simulate() {
#   await fetch('/simulate');
#   refresh();
# }

# setInterval(refresh, 2000);
# refresh();


#  // Function to fetch traffic automatically
#   function autoGenerateTraffic() {
#     fetch('/generate_traffic', { method: 'POST' })
#       .then(() => {
#         // Reload page so new logs show up
#         window.location.reload();
#       })
#       .catch(err => console.error("Error generating traffic:", err));
#   }

#   // Run every 3 seconds (3000 ms)
#   setInterval(autoGenerateTraffic, 3000);
# </script>
# </body>
# </html>
# """

# if __name__ == "__main__":
#     app.run(debug=True, port=5000)