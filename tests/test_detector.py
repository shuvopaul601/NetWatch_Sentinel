import unittest
from netwatch.detector import AnomalyDetector
from netwatch.models import PacketRecord

class DetectorTests(unittest.TestCase):
    def packet(self, ts, proto="TCP", src_port=50000, dst_port=80, flags="S",
               src="192.0.2.10", dst="198.51.100.20"):
        return PacketRecord(ts, src, dst, src_port, dst_port, proto, 60, flags)

    def test_tcp_port_scan(self):
        detector = AnomalyDetector()
        alerts = []
        for i in range(15):
            alerts.extend(detector.inspect(self.packet(i * 0.1, dst_port=1000 + i)))
        self.assertIn("TCP_PORT_SCAN", {a.rule for a in alerts})

    def test_udp_flood(self):
        detector = AnomalyDetector()
        alerts = []
        for i in range(150):
            alerts.extend(detector.inspect(self.packet(i * 0.01, proto="UDP", flags="")))
        self.assertIn("UDP_FLOOD", {a.rule for a in alerts})

    def test_icmp_flood(self):
        detector = AnomalyDetector()
        alerts = []
        for i in range(100):
            alerts.extend(detector.inspect(self.packet(i * 0.01, proto="ICMP", dst_port=None, flags="")))
        self.assertIn("ICMP_FLOOD", {a.rule for a in alerts})

    def test_syn_flood(self):
        detector = AnomalyDetector()
        alerts = []
        for i in range(100):
            alerts.extend(detector.inspect(self.packet(i * 0.01, dst_port=443, flags="S")))
        self.assertIn("SYN_FLOOD", {a.rule for a in alerts})

if __name__ == "__main__":
    unittest.main()
