import random
from dataclasses import dataclass

@dataclass
class Packet:
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str
    is_failed_attempt: bool = False