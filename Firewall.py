class Firewall:
    def __init__(self, rules):
        self.rules = rules

    def check_packet(self, packet):
        for rule in self.rules:
            # Check if all conditions in the rule match the packet
            match = True
            for condition, value in rule.items():
                if condition == 'source_ip' and value != packet.source_ip:
                    match = False
                    break
                if condition == 'dest_port' and value != packet.dest_port:
                    match = False
                    break
                if condition == 'protocol' and value != packet.protocol:
                    match = False
                    break
                # Add more conditions (e.g., source_port, dest_ip) as needed

            if match:
                action = rule.get('action', 'BLOCK')
                return action
        
        # Default policy: block all traffic that doesn't match any rule
        return 'BLOCK'