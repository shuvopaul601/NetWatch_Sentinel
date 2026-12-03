"""Detection thresholds for NetWatch Sentinel.

These are starter heuristics, not universal signatures. Tune them against
normal traffic on the monitored network to reduce false positives.
"""
DETECTION_WINDOW_SECONDS = 10

# Scanning heuristics
TCP_PORT_SCAN_UNIQUE_PORTS = 15
UDP_PORT_SCAN_UNIQUE_PORTS = 12
HORIZONTAL_SCAN_UNIQUE_HOSTS = 20

# Flood / rate heuristics
SYN_FLOOD_PACKETS = 100
UDP_FLOOD_PACKETS = 150
ICMP_FLOOD_PACKETS = 100
SOURCE_PACKET_SPIKE = 250

# Alert and memory controls
ALERT_COOLDOWN_SECONDS = 30
MAX_TRACKED_KEYS = 5000
