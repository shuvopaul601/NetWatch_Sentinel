import tempfile
import unittest
import tempfile
from pathlib import Path
from netwatch.database import Database
from netwatch.models import PacketRecord

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Raw
    from scapy.all import Ether
    from netwatch.parser import parse_packet
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class DatabaseBatchTests(unittest.TestCase):
    def test_batch_database_insert(self):
        record = PacketRecord(1.0, "192.0.2.10", "198.51.100.20", 12345, 443, "TCP", 60, "S")
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(str(Path(tmp)/"test.sqlite3"))
            self.assertEqual(db.insert_packets([record, record]), 2)
            self.assertEqual(len(db.recent_packets(10)), 2)
            db.close()


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is required for packet parser tests")
class PacketParserTests(unittest.TestCase):
    def test_parse_ipv4_tcp_metadata(self):
        packet = Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/TCP(sport=12345,dport=443,flags="S")/Raw(b"test")
        record = parse_packet(packet)
        self.assertEqual(record.src_ip, "192.0.2.10")
        self.assertEqual(record.dst_ip, "198.51.100.20")
        self.assertEqual(record.protocol, "TCP")
        self.assertEqual(record.src_port, 12345)
        self.assertEqual(record.dst_port, 443)
        self.assertIn("S", record.tcp_flags)
        self.assertGreater(record.length, 0)

    def test_parse_ipv4_udp_metadata(self):
        packet = Ether()/IP(src="192.0.2.11", dst="198.51.100.21")/UDP(sport=53000,dport=53)
        record = parse_packet(packet)
        self.assertEqual(record.protocol, "UDP")
        self.assertEqual(record.dst_port, 53)

if __name__ == "__main__":
    unittest.main()
