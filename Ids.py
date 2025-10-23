import time

class MiniIDS:
    def __init__(self, threshold=5, time_window=60):
        self.failed_attempts = {}
        self.threshold = threshold
        self.time_window = time_window

    def log_failed_attempt(self, packet):
        # Create a unique key for the source IP and destination port
        key = (packet.source_ip, packet.dest_port)
        current_time = time.time()

        if key not in self.failed_attempts:
            self.failed_attempts[key] = {'count': 1, 'last_time': current_time}
        else:
            # Check if the attempt is within the time window
            if (current_time - self.failed_attempts[key]['last_time']) <= self.time_window:
                self.failed_attempts[key]['count'] += 1
            else:
                # Reset the counter if the time window has passed
                self.failed_attempts[key]['count'] = 1
            self.failed_attempts[key]['last_time'] = current_time

    def check_for_anomaly(self, packet):
        key = (packet.source_ip, packet.dest_port)
        if key in self.failed_attempts and self.failed_attempts[key]['count'] >= self.threshold:
            print(f"⚠️  IDS ALERT! Possible brute-force attack from {packet.source_ip} on port {packet.dest_port}.")
            return True
        return False