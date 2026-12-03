from dataclasses import dataclass
from typing import Optional

@dataclass(frozen=True)
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    length: int
    tcp_flags: str = ""

@dataclass(frozen=True)
class AlertRecord:
    timestamp: float
    rule: str
    severity: str
    src_ip: str
    dst_ip: str
    description: str
