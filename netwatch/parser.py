import time
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from .models import PacketRecord

def parse_packet(packet):
    # Extract metadata only; raw payload is deliberately not persisted.
    if IP in packet:
        ip = packet[IP]
        src, dst = ip.src, ip.dst
    elif IPv6 in packet:
        ip = packet[IPv6]
        src, dst = ip.src, ip.dst
    else:
        return None
    sport = dport = None
    flags = ""
    if TCP in packet:
        layer = packet[TCP]
        sport, dport, flags = int(layer.sport), int(layer.dport), str(layer.flags)
        proto = "TCP"
    elif UDP in packet:
        layer = packet[UDP]
        sport, dport, proto = int(layer.sport), int(layer.dport), "UDP"
    elif ICMP in packet:
        proto = "ICMP"
    else:
        proto = str(ip.proto) if IP in packet else str(ip.nh)
    return PacketRecord(float(getattr(packet, "time", time.time())), src, dst,
                        sport, dport, proto, len(packet), flags)
