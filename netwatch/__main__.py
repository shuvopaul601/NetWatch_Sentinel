import argparse
import sys
import time
from .capture import PacketCapture
from .database import Database
from .detector import AnomalyDetector
from .platform_utils import default_database_path, list_interfaces

def main():
    parser = argparse.ArgumentParser(prog="netwatch", description="NetWatch Sentinel")
    parser.add_argument("-i", "--interface")
    parser.add_argument("--list-interfaces", action="store_true")
    parser.add_argument("--gui", action="store_true")
    parser.add_argument("--db", default=str(default_database_path()))
    args = parser.parse_args()
    if args.list_interfaces:
        print("\n".join(list_interfaces()))
        return 0
    if args.gui:
        from .gui import launch
        return launch(args.db)
    if not args.interface:
        parser.print_help()
        return 2
    db, detector = Database(args.db), AnomalyDetector()
    def handle(p):
        db.insert_packet(p)
        print(f"{p.src_ip}:{p.src_port or '-'} -> {p.dst_ip}:{p.dst_port or '-'} {p.protocol} len={p.length}")
        for alert in detector.inspect(p):
            db.insert_alert(alert)
            print(f"[ALERT] {alert.severity} {alert.rule}: {alert.description}")
    capture = PacketCapture(args.interface, handle)
    try:
        capture.start()
        print(f"Capturing on {args.interface}; Ctrl+C to stop.")
        while True:
            time.sleep(.5)
    except KeyboardInterrupt:
        pass
    finally:
        capture.stop()
        db.close()
    return 0

if __name__ == "__main__":
    sys.exit(main())
