# NetWatch Sentinel 2.0

**Cross-platform network packet metadata monitor and heuristic anomaly detection desktop application.**

NetWatch Sentinel captures packets from a selected interface with Scapy, extracts packet metadata, evaluates rolling-window heuristic rules, and stores packet and alert records in SQLite.

Version 2.0 introduces a SOC-inspired PyQt6 interface with a security dashboard, live traffic monitor, alert investigation workflow, network analytics, CSV exports, and a detection-rule reference.

> **Authorization:** Capture only networks and devices you own or are explicitly authorized to monitor. Packet metadata can still be sensitive.

## Features

### Monitoring and detection
- Live packet capture using Scapy.
- IPv4 and IPv6 source/destination metadata.
- TCP/UDP ports, TCP flags, packet length, timestamp, and protocol.
- TCP/UDP port-scan, TCP horizontal-scan, SYN-flood, UDP-flood, ICMP-flood, and source packet-rate heuristics.
- SQLite packet and alert persistence.
- Metadata-only storage; raw packet payloads are not persisted.

### SOC-style GUI
- Dark enterprise dashboard with sidebar navigation.
- Database-backed KPI cards for packets, alerts, open incidents, and unique IP endpoints.
- Current capture packet-rate indicator.
- Rolling packet-rate graph.
- Protocol distribution chart and top source endpoint chart.
- Recent security alerts.
- Live traffic table with text filtering and packet metadata detail.
- Alert center with severity/status filters and text search.
- Acknowledge and resolve alert workflow.
- Network analytics and top-talker table.
- CSV export for packet and alert records.
- Detection-rule threshold reference.

### Navigation
| Screen | Purpose |
|---|---|
| Dashboard | KPIs, traffic rate, protocol mix, top talkers, recent alerts |
| Live Traffic | Live packet metadata, search filter, packet detail |
| Alerts Center | Search/filter alerts, acknowledge or resolve |
| Network Analytics | Protocol distribution and top source endpoints |
| Reports | Export packet and alert records to CSV |
| Detection Rules | View current heuristic thresholds |

All dashboard statistics and charts are based on actual local database records or the current capture session. No fabricated alert counts or sample traffic are inserted.

## Detection rules

| Rule | Default threshold | Severity |
|---|---:|---|
| TCP_PORT_SCAN | 15 unique TCP destination ports | HIGH |
| UDP_PORT_SCAN | 12 unique UDP destination ports | HIGH |
| TCP_HORIZONTAL_SCAN | 20 unique destination hosts | HIGH |
| SYN_FLOOD | 100 initial SYN packets | CRITICAL |
| UDP_FLOOD | 150 UDP packets | HIGH |
| ICMP_FLOOD | 100 ICMP packets | HIGH |
| SOURCE_PACKET_SPIKE | 250 packets from one source | MEDIUM |

Default rolling window: 10 seconds. Alert cooldown: 30 seconds. These are threshold-based metadata heuristics, not validated attack signatures. Legitimate activity can trigger false positives. Alerts are investigation leads, not proof of compromise.

## Technology
- Python 3.10+
- Scapy 2.6+
- PyQt6 6.7+
- Matplotlib 3.8+
- SQLite

## Project structure

```text
NetWatch_Sentinel/
├── netwatch/
│   ├── __init__.py
│   ├── __main__.py
│   ├── capture.py
│   ├── parser.py
│   ├── detector.py
│   ├── database.py
│   ├── models.py
│   ├── config.py
│   ├── platform_utils.py
│   └── gui.py
├── tests/
│   └── test_detector.py
├── setup.bat
├── run_gui.bat
├── run_cli.bat
├── list_interfaces.bat
├── setup.sh
├── run_gui.sh
├── run_cli.sh
├── list_interfaces.sh
├── requirements.txt
└── README.md
```

## Prerequisites

- Python 3.10 or newer.
- Windows: install [Npcap](https://npcap.com/).
- Linux: install libpcap and suitable capture permissions. Debian/Ubuntu/Kali example:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip libpcap0.8 libpcap-dev
```

- macOS: ensure BPF device access and libpcap support.
- Permission to capture on the selected interface.

The setup scripts install Python dependencies only. They do not install Npcap, system libpcap packages, or grant elevated privileges.

## Install on Windows 10/11

1. Install Python 3.10+ from https://www.python.org/downloads/.
2. Install Npcap from https://npcap.com/.
3. Extract the project.
4. Run `setup.bat`.
5. Launch the GUI with `run_gui.bat`, or CLI with `run_cli.bat`.
6. Run `list_interfaces.bat` to list capture interfaces.

## Install on Linux

```bash
chmod +x setup.sh run_gui.sh run_cli.sh list_interfaces.sh
./setup.sh
./run_gui.sh
```

CLI: `./run_cli.sh`  
List interfaces: `./list_interfaces.sh`

## Install on macOS

Install Python 3.10+ and ensure BPF capture access is configured, then:

```bash
chmod +x setup.sh run_gui.sh run_cli.sh list_interfaces.sh
./setup.sh
./run_gui.sh
```

CLI: `./run_cli.sh`

macOS may require administrator privileges or approved BPF access. Scripts do not automatically elevate privileges.

## GUI usage

1. Launch the application.
2. Select the active interface in the top bar.
3. Click **Start Capture**.
4. Review Dashboard for packet rate and database-backed statistics.
5. Open **Live Traffic** to inspect packets. Filter by IP, protocol, or port; double-click a row for metadata details.
6. Open **Alerts Center** to filter by severity/status or search by rule and IP.
7. Select an alert and choose **Acknowledge** or **Resolve**.
8. Open **Network Analytics** for protocol distribution and top source endpoints.
9. Use **Reports** to export packet or alert records to CSV.
10. Click **Stop** to stop capture.

**Wi-Fi interface note:** Select the actual Npcap Wi-Fi adapter, not `NPF_Loopback`. Loopback captures only traffic visible on the local loopback interface. Managed-mode Wi-Fi capture does not automatically expose all nearby wireless traffic.

## CLI usage

List interfaces:

```bash
python -m netwatch --list-interfaces
```

Start capture:

```bash
python -m netwatch --interface "INTERFACE_NAME"
```

Custom database:

```bash
python -m netwatch --interface "INTERFACE_NAME" --db "path/to/netwatch.db"
```

Launch GUI directly:

```bash
python -m netwatch --gui
```

Stop CLI capture with `Ctrl+C`.

## Database

Default locations:
- Windows: `%LOCALAPPDATA%\\NetWatchSentinel\\netwatch.db`
- macOS: `~/Library/Application Support/NetWatchSentinel/netwatch.db`
- Linux: `$XDG_DATA_HOME/netwatch-sentinel/netwatch.db`, or `~/.local/share/netwatch-sentinel/netwatch.db`

`packets` stores timestamp, source/destination IPs, ports, protocol, length, and TCP flags. `alerts` stores timestamp, rule, severity, source/destination IPs, description, and workflow status.

The application automatically migrates a v0.1 database to add the alert `status` field without deleting existing records.

## Configuration

Edit `netwatch/config.py` and restart:

```python
DETECTION_WINDOW_SECONDS = 10
TCP_PORT_SCAN_UNIQUE_PORTS = 15
UDP_PORT_SCAN_UNIQUE_PORTS = 12
HORIZONTAL_SCAN_UNIQUE_HOSTS = 20
SYN_FLOOD_PACKETS = 100
UDP_FLOOD_PACKETS = 150
ICMP_FLOOD_PACKETS = 100
SOURCE_PACKET_SPIKE = 250
ALERT_COOLDOWN_SECONDS = 30
MAX_TRACKED_KEYS = 5000
```

Tune thresholds against a normal traffic baseline.

## Tests

```bash
python -m unittest discover -s tests -v
```

The included tests use synthetic metadata and do not validate live capture, production detection accuracy, or high-load performance.

## Limitations

- Heuristics can produce false positives and false negatives.
- Raw packet payloads and PCAP files are not retained.
- No TLS decryption, TCP stream reconstruction, signature IDS engine, or ML classifier is included.
- Endpoint counts are unique IP addresses observed as packet sources/destinations, not authenticated devices.
- The capture engine sees only traffic exposed by the selected interface and OS capture backend.
- Detection is intended for one ordered capture stream, not distributed multi-sensor correlation.
- Alert workflow status is local to the SQLite database.

## Planned enhancements

Potential future work includes PDF incident reports, richer time-series analytics, editable GUI detection rules, desktop/email notifications, offline PCAP analysis, and packaged installers. These are not included as completed functionality in this release.

**Project:** NetWatch Sentinel 2.0.0  
**Interface:** PyQt6 GUI + CLI  
**Capture:** Scapy  
**Storage:** SQLite  
**Platforms:** Windows, Linux, macOS

No license is included. Add a `LICENSE` file before publishing under an open-source license.


## Interface selection and loopback note

The interface selector displays the adapter description and capture interface. For normal LAN/Wi-Fi monitoring, select the physical **Wi-Fi** adapter (or Ethernet adapter). Do not select an adapter whose label contains **LOOPBACK** unless you specifically want traffic generated by applications on this same computer. Loopback traffic commonly uses `127.0.0.1` or `::1`; it does not represent ordinary traffic to/from other devices on your Wi-Fi network.

On Windows, packet capture typically requires Npcap and permission to capture on the selected adapter. If the Wi-Fi adapter does not appear, refresh the interface list and verify Npcap installation.

## 2.0.1 UI refinement

This update adds readable dark-themed dialogs, clearer interface descriptions, loopback warnings, improved dashboard chart presentation, more accurate packet-rate calculation, and refined table/scrollbar styling.


## 2.0.2 stability notes
- Live packet rows are populated with sorting disabled to prevent Qt row reordering during cell insertion.
- Capture uses a bounded in-memory queue and batches up to 200 metadata records per dispatch (approximately 200 ms flush interval).
- SQLite writes are committed per batch rather than once per packet.
- The live table retains at most 1,200 visible rows; historical metadata remains in SQLite.
- If the bounded queue fills under very high load, packets are dropped rather than allowing unbounded memory growth. The capture engine exposes received/dropped/parse-error counters through `PacketCapture.stats()`.
- The application stores packet metadata only; it does not persist raw packet payloads.
