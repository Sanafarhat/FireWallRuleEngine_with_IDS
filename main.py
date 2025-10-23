from Packet import Packet
from Firewall import Firewall
from Ids import MiniIDS
import random

def create_random_packet():
    ips = ['192.168.1.10', '192.168.1.20', '192.168.1.30', '10.0.0.5']
    protocols = ['TCP', 'UDP', 'ICMP']
    ports = [80, 443, 22, 53, 21, 25, 8080]
    
    return Packet(
        source_ip=random.choice(ips),
        dest_ip='192.168.1.1',
        source_port=random.randint(1024, 65535),
        dest_port=random.choice(ports),
        protocol=random.choice(protocols),
        is_failed_attempt=False
    )

def create_malicious_packets():
    malicious_packets = []
    for _ in range(10):
        malicious_packets.append(Packet(
            source_ip='10.0.0.5',
            dest_ip='192.168.1.1',
            source_port=random.randint(40000, 50000),
            dest_port=22,
            protocol='TCP',
            is_failed_attempt=True
        ))
    return malicious_packets

if __name__ == "__main__":
    fw_rules = [
        {'source_ip': '10.0.0.5', 'action': 'BLOCK'},
        {'dest_port': 443, 'protocol': 'TCP', 'action': 'ALLOW'},
        {'dest_port': 80, 'protocol': 'TCP', 'action': 'ALLOW'},
        {'dest_port': 22, 'protocol': 'TCP', 'action': 'ALLOW'},
        {'dest_port': 25, 'action': 'BLOCK'},
    ]

    firewall = Firewall(fw_rules)
    ids = MiniIDS()

    packets_to_process = [create_random_packet() for _ in range(15)]
    packets_to_process.extend(create_malicious_packets())
    random.shuffle(packets_to_process)

    # Start HTML file generation
    html_content = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Firewall Simulation Log</title>
        <style>
            body { font-family: sans-serif; margin: 2em; background-color: #f4f4f4; }
            h1 { color: #333; }
            table { width: 100%; border-collapse: collapse; margin-top: 1em; }
            th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
            th { background-color: #555; color: white; }
            .allow { background-color: #d4edda; color: #155724; }
            .block { background-color: #f8d7da; color: #721c24; }
            .alert { background-color: #fff3cd; color: #856404; font-weight: bold; }
        </style>
    </head>
    <body>
        <h1>Firewall & Mini-IDS Traffic Log</h1>
        <table>
            <thead>
                <tr>
                    <th>Packet #</th>
                    <th>Source IP</th>
                    <th>Destination Port</th>
                    <th>Protocol</th>
                    <th>Firewall Decision</th>
                    <th>Alerts</th>
                </tr>
            </thead>
            <tbody>
    """

    for i, packet in enumerate(packets_to_process):
        fw_decision = firewall.check_packet(packet)
        alert_message = ""
        row_class = "allow" if fw_decision == "ALLOW" else "block"
        
        # Log failed attempts for IDS
        if fw_decision == 'BLOCK' and packet.is_failed_attempt:
            ids.log_failed_attempt(packet)
            
        is_suspicious = ids.check_for_anomaly(packet)
        if is_suspicious:
            alert_message = f"Brute-force attack from {packet.source_ip}"
            row_class += " alert"
            new_rule = {'source_ip': packet.source_ip, 'action': 'BLOCK'}
            if new_rule not in firewall.rules:
                firewall.rules.insert(0, new_rule)

        html_content += f"""
                <tr class="{row_class}">
                    <td>{i+1}</td>
                    <td>{packet.source_ip}</td>
                    <td>{packet.dest_port}</td>
                    <td>{packet.protocol}</td>
                    <td>{fw_decision}</td>
                    <td>{alert_message}</td>
                </tr>
        """
        
    html_content += """
            </tbody>
        </table>
    </body>
    </html>
    """

    with open("traffic_log.html", "w") as f:
        f.write(html_content)

    print("Simulation complete. Open 'traffic_log.html' in your browser to view the results.")