"""Stateful, metadata-only anomaly detection rules."""
from collections import defaultdict, deque
from .config import (
    DETECTION_WINDOW_SECONDS,
    TCP_PORT_SCAN_UNIQUE_PORTS,
    UDP_PORT_SCAN_UNIQUE_PORTS,
    HORIZONTAL_SCAN_UNIQUE_HOSTS,
    SYN_FLOOD_PACKETS,
    UDP_FLOOD_PACKETS,
    ICMP_FLOOD_PACKETS,
    SOURCE_PACKET_SPIKE,
    ALERT_COOLDOWN_SECONDS,
    MAX_TRACKED_KEYS,
)
from .models import AlertRecord


class AnomalyDetector:
    """Detect simple scan/flood/rate patterns over rolling time windows.

    The detector intentionally uses packet metadata only. It does not inspect
    application payloads. It is designed for one ordered capture stream.
    """

    def __init__(self):
        self.port_events = defaultdict(deque)       # (src, dst, proto) -> (ts, dport)
        self.horizontal_events = defaultdict(deque) # (src, proto, dport) -> (ts, dst)
        self.syn_events = defaultdict(deque)        # dst -> (ts, src)
        self.udp_events = defaultdict(deque)         # dst -> (ts, src)
        self.icmp_events = defaultdict(deque)       # dst -> (ts, src)
        self.source_events = defaultdict(deque)     # src -> timestamps
        self.last_alert = {}

    def _cooldown_ready(self, key, now):
        previous = self.last_alert.get(key)
        return previous is None or now - previous >= ALERT_COOLDOWN_SECONDS

    def _cooldown_ok(self, key, now):
        if not self._cooldown_ready(key, now):
            return False
        self.last_alert[key] = now
        return True

    @staticmethod
    def _prune_pairs(queue, cutoff):
        while queue and queue[0][0] < cutoff:
            queue.popleft()

    def _alert(self, packet, rule, severity, description, scope=None):
        key = (rule, scope if scope is not None else packet.src_ip, packet.dst_ip)
        if not self._cooldown_ok(key, packet.timestamp):
            return None
        return AlertRecord(
            timestamp=packet.timestamp,
            rule=rule,
            severity=severity,
            src_ip=packet.src_ip,
            dst_ip=packet.dst_ip,
            description=description,
        )

    def _trim_state(self):
        # Bound state growth on long-running captures.
        stores = (
            self.port_events, self.horizontal_events, self.syn_events,
            self.udp_events, self.icmp_events, self.source_events,
        )
        for store in stores:
            while len(store) > MAX_TRACKED_KEYS:
                store.pop(next(iter(store)))
        while len(self.last_alert) > MAX_TRACKED_KEYS * 2:
            self.last_alert.pop(next(iter(self.last_alert)))

    def inspect(self, packet):
        alerts = []
        now = packet.timestamp
        cutoff = now - DETECTION_WINDOW_SECONDS

        # Per-source packet-rate spike. This is a generic indicator, not proof
        # of malicious activity.
        source_q = self.source_events[packet.src_ip]
        source_q.append(now)
        while source_q and source_q[0] < cutoff:
            source_q.popleft()
        source_alert_key = ("SOURCE_PACKET_SPIKE", packet.src_ip, packet.dst_ip)
        if len(source_q) >= SOURCE_PACKET_SPIKE and self._cooldown_ready(source_alert_key, now):
            alert = self._alert(
                packet, "SOURCE_PACKET_SPIKE", "MEDIUM",
                f"Source sent {len(source_q)} packets within "
                f"{DETECTION_WINDOW_SECONDS}s.",
                scope=packet.src_ip,
            )
            if alert:
                alerts.append(alert)

        if packet.protocol == "TCP":
            # Vertical scan: one source probing many destination ports on a host.
            if packet.dst_port is not None:
                key = (packet.src_ip, packet.dst_ip, "TCP")
                q = self.port_events[key]
                q.append((now, packet.dst_port))
                self._prune_pairs(q, cutoff)
                vertical_key = ("TCP_PORT_SCAN", packet.src_ip, packet.dst_ip)
                unique_ports = (len({port for _, port in q})
                                if len(q) >= TCP_PORT_SCAN_UNIQUE_PORTS and self._cooldown_ready(vertical_key, now)
                                else 0)
                if unique_ports >= TCP_PORT_SCAN_UNIQUE_PORTS:
                    alert = self._alert(
                        packet, "TCP_PORT_SCAN", "HIGH",
                        f"Source contacted {unique_ports} distinct TCP "
                        f"destination ports on {packet.dst_ip} within "
                        f"{DETECTION_WINDOW_SECONDS}s.",
                        scope=packet.src_ip,
                    )
                    if alert:
                        alerts.append(alert)

                # Horizontal scan: one source probes the same port on many hosts.
                hkey = (packet.src_ip, "TCP", packet.dst_port)
                hq = self.horizontal_events[hkey]
                hq.append((now, packet.dst_ip))
                self._prune_pairs(hq, cutoff)
                horizontal_key = ("TCP_HORIZONTAL_SCAN", packet.src_ip, packet.dst_ip)
                hosts = (len({dst for _, dst in hq})
                         if len(hq) >= HORIZONTAL_SCAN_UNIQUE_HOSTS and self._cooldown_ready(horizontal_key, now)
                         else 0)
                if hosts >= HORIZONTAL_SCAN_UNIQUE_HOSTS:
                    alert = self._alert(
                        packet, "TCP_HORIZONTAL_SCAN", "HIGH",
                        f"Source contacted TCP port {packet.dst_port} on "
                        f"{hosts} distinct destination hosts within "
                        f"{DETECTION_WINDOW_SECONDS}s.",
                        scope=packet.src_ip,
                    )
                    if alert:
                        alerts.append(alert)

            # SYN flood heuristic: count initial SYNs (S set, ACK not set)
            # targeting the same destination in the rolling window.
            if "S" in packet.tcp_flags and "A" not in packet.tcp_flags:
                q = self.syn_events[packet.dst_ip]
                q.append((now, packet.src_ip))
                self._prune_pairs(q, cutoff)
                if len(q) >= SYN_FLOOD_PACKETS:
                    alert = self._alert(
                        packet, "SYN_FLOOD", "CRITICAL",
                        f"Observed {len(q)} initial TCP SYN packets targeting "
                        f"{packet.dst_ip} within {DETECTION_WINDOW_SECONDS}s.",
                        scope=packet.dst_ip,
                    )
                    if alert:
                        alerts.append(alert)

        elif packet.protocol == "UDP":
            if packet.dst_port is not None:
                key = (packet.src_ip, packet.dst_ip, "UDP")
                q = self.port_events[key]
                q.append((now, packet.dst_port))
                self._prune_pairs(q, cutoff)
                udp_scan_key = ("UDP_PORT_SCAN", packet.src_ip, packet.dst_ip)
                unique_ports = (len({port for _, port in q})
                                if len(q) >= UDP_PORT_SCAN_UNIQUE_PORTS and self._cooldown_ready(udp_scan_key, now)
                                else 0)
                if unique_ports >= UDP_PORT_SCAN_UNIQUE_PORTS:
                    alert = self._alert(
                        packet, "UDP_PORT_SCAN", "HIGH",
                        f"Source contacted {unique_ports} distinct UDP "
                        f"destination ports on {packet.dst_ip} within "
                        f"{DETECTION_WINDOW_SECONDS}s.",
                        scope=packet.src_ip,
                    )
                    if alert:
                        alerts.append(alert)

            q = self.udp_events[packet.dst_ip]
            q.append((now, packet.src_ip))
            self._prune_pairs(q, cutoff)
            if len(q) >= UDP_FLOOD_PACKETS:
                alert = self._alert(
                    packet, "UDP_FLOOD", "HIGH",
                    f"Observed {len(q)} UDP packets targeting {packet.dst_ip} "
                    f"within {DETECTION_WINDOW_SECONDS}s.",
                    scope=packet.dst_ip,
                )
                if alert:
                    alerts.append(alert)

        elif packet.protocol == "ICMP":
            q = self.icmp_events[packet.dst_ip]
            q.append((now, packet.src_ip))
            self._prune_pairs(q, cutoff)
            if len(q) >= ICMP_FLOOD_PACKETS:
                alert = self._alert(
                    packet, "ICMP_FLOOD", "HIGH",
                    f"Observed {len(q)} ICMP packets targeting {packet.dst_ip} "
                    f"within {DETECTION_WINDOW_SECONDS}s.",
                    scope=packet.dst_ip,
                )
                if alert:
                    alerts.append(alert)

        self._trim_state()
        return alerts
