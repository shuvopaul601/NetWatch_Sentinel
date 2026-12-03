"""NetWatch Sentinel 2.0 - SOC-inspired PyQt6 desktop interface."""
import sys
import time
from collections import Counter, deque
from datetime import datetime

from PyQt6.QtCore import QObject, pyqtSignal, QTimer, Qt
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QComboBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QFrame, QStackedWidget, QLineEdit, QFileDialog,
    QAbstractItemView, QDialog, QDialogButtonBox, QSizePolicy, QScrollArea
)
from scapy.all import conf
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure

from .capture import PacketCapture
from .database import Database
from .detector import AnomalyDetector
from . import config

C = {"bg":"#0b1020","panel":"#111a2e","panel2":"#17233b","border":"#283754",
     "text":"#e8eefb","muted":"#91a2bd","purple":"#8b7cff","blue":"#43a5f5",
     "cyan":"#35c7d9","green":"#34d399","yellow":"#fbbf24",
     "orange":"#fb923c","red":"#fb7185"}


class Bridge(QObject):
    packet_batch = pyqtSignal(object)
    alert = pyqtSignal(object)
    error = pyqtSignal(str)


def label(text,size=10,color=None,bold=False):
    w=QLabel(text); w.setFont(QFont("Segoe UI",size,QFont.Weight.Bold if bold else QFont.Weight.Normal))
    w.setStyleSheet(f"color:{color or C['text']};")
    return w


class ThemedDialog(QDialog):
    """Consistent dark, high-contrast application dialog."""
    def __init__(self, title, message, kind="info", parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(440)
        self.setStyleSheet(f"""
            QDialog {{ background: {C['panel']}; color: {C['text']}; }}
            QLabel#dialogTitle {{ color: {C['text']}; font-size: 15px; font-weight: 700; }}
            QLabel#dialogBody {{ color: #dce6f7; font-size: 10pt; }}
            QPushButton {{ background: {C['panel2']}; color: {C['text']}; border: 1px solid {C['border']}; border-radius: 7px; padding: 8px 18px; min-width: 72px; }}
            QPushButton:hover {{ background: #293957; border-color: {C['purple']}; }}
        """)
        layout=QVBoxLayout(self); layout.setContentsMargins(22,20,22,18); layout.setSpacing(14)
        accent={"info":C['blue'],"success":C['green'],"warning":C['yellow'],"error":C['red']}.get(kind,C['blue'])
        head=QHBoxLayout()
        mark=QLabel("●"); mark.setStyleSheet(f"color:{accent};font-size:19px;")
        heading=QLabel(title); heading.setObjectName("dialogTitle")
        head.addWidget(mark); head.addWidget(heading); head.addStretch(); layout.addLayout(head)
        body=QLabel(message); body.setObjectName("dialogBody"); body.setWordWrap(True); body.setTextInteractionFlags(body.textInteractionFlags() | Qt.TextInteractionFlag.TextSelectableByMouse)
        body.setMinimumHeight(55); layout.addWidget(body)
        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        buttons.accepted.connect(self.accept); layout.addWidget(buttons, alignment=__import__('PyQt6.QtCore',fromlist=['Qt']).Qt.AlignmentFlag.AlignRight)

def notify(parent, title, message, kind="info"):
    ThemedDialog(title, str(message), kind, parent).exec()


class Metric(QFrame):
    def __init__(self,title,accent,initial="0",hint=""):
        super().__init__(); self.setObjectName("metric")
        self.setStyleSheet(f"QFrame#metric{{background:{C['panel']};border:1px solid {C['border']};border-left:4px solid {accent};border-radius:10px;}}")
        lay=QVBoxLayout(self); lay.setContentsMargins(14,11,14,11); lay.setSpacing(5)
        lay.addWidget(label(title.upper(),8,C["muted"],True))
        self.value=label(initial,23,C["text"],True); lay.addWidget(self.value)
        self.hint=label(hint,8,C["muted"]); lay.addWidget(self.hint)
        self.setMinimumHeight(105)
    def set(self,value,hint=None):
        self.value.setText(str(value))
        if hint is not None: self.hint.setText(hint)


class ChartPanel(QFrame):
    def __init__(self,title,subtitle=""):
        super().__init__(); self.setObjectName("chartPanel")
        self.setStyleSheet(f"QFrame#chartPanel{{background:{C['panel']};border:1px solid {C['border']};border-radius:10px;}}")
        lay=QVBoxLayout(self); lay.setContentsMargins(13,10,13,9)
        lay.addWidget(label(title,11,C["text"],True))
        if subtitle: lay.addWidget(label(subtitle,8,C["muted"]))
        self.fig=Figure(figsize=(5,2.1),dpi=100,facecolor=C["panel"])
        self.canvas=FigureCanvas(self.fig); self.canvas.setMinimumHeight(185); self.canvas.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Expanding); lay.addWidget(self.canvas,1)


class MainWindow(QMainWindow):
    def __init__(self,db_path):
        super().__init__()
        self.setWindowTitle("NetWatch Sentinel 2.0.2 | Security Operations Center")
        self.setMinimumSize(1000,650); self.resize(1540,900)
        self.db=Database(db_path); self.detector=AnomalyDetector(); self.capture=None
        self.bridge=Bridge(); self.bridge.packet_batch.connect(self.add_packets)
        self.bridge.alert.connect(self.add_alert); self.bridge.error.connect(self.capture_error)
        self.session_packets=0; self.last_count=0; self.protocols=Counter(); self.capture_dropped=0
        self.rates=deque([0]*30,maxlen=30)
        self._build()
        self.load_recent()
        self.timer=QTimer(self); self.timer.timeout.connect(self.update_dashboard); self.timer.start(2000)

    def _build(self):
        root=QWidget(); root.setObjectName("root"); self.setCentralWidget(root)
        outer=QVBoxLayout(root); outer.setContentsMargins(0,0,0,0); outer.setSpacing(0)

        topbar=QFrame(); topbar.setObjectName("topbar")
        top=QHBoxLayout(topbar); top.setContentsMargins(20,11,20,11)
        brand=QVBoxLayout()
        brand.addWidget(label("NETWATCH  SENTINEL",17,C["purple"],True))
        brand.addWidget(label("NETWORK SECURITY OPERATIONS CENTER",8,C["muted"],True))
        top.addLayout(brand); top.addStretch()
        self.engine=label("●  ENGINE IDLE",9,C["yellow"],True); top.addWidget(self.engine); top.addSpacing(12)
        top.addWidget(label("INTERFACE",8,C["muted"],True))
        self.interfaces=QComboBox(); self.interfaces.setMinimumWidth(225); self.refresh_interfaces(); top.addWidget(self.interfaces)
        refresh=QPushButton("↻"); refresh.setToolTip("Refresh interfaces"); refresh.clicked.connect(self.refresh_interfaces); top.addWidget(refresh)
        self.start=QPushButton("▶  Start Capture"); self.start.setObjectName("primary")
        self.stop=QPushButton("■  Stop"); self.stop.setObjectName("danger"); self.stop.setEnabled(False)
        self.start.clicked.connect(self.start_capture); self.stop.clicked.connect(self.stop_capture)
        top.addWidget(self.start); top.addWidget(self.stop); outer.addWidget(topbar)

        body=QHBoxLayout(); body.setContentsMargins(0,0,0,0); body.setSpacing(0); outer.addLayout(body,1)
        sidebar=QFrame(); sidebar.setObjectName("sidebar"); sidebar.setFixedWidth(205)
        side=QVBoxLayout(sidebar); side.setContentsMargins(12,18,12,14); side.setSpacing(5)
        side.addWidget(label("WORKSPACE",8,C["muted"],True))
        self.nav=[]
        for i,(ico,name) in enumerate([("▦","Dashboard"),("◉","Live Traffic"),("⚑","Alerts Center"),
                                        ("⌁","Network Analytics"),("▤","Reports"),("⚙","Detection Rules")]):
            b=QPushButton(f"{ico}    {name}"); b.setObjectName("nav"); b.setCheckable(True)
            b.clicked.connect(lambda checked=False,index=i:self.navigate(index))
            side.addWidget(b); self.nav.append(b)
        side.addStretch(); side.addWidget(label("SENSOR STATUS",8,C["muted"],True))
        self.sensor=label("●  Standby",9,C["yellow"],True); side.addWidget(self.sensor)
        side.addWidget(label("Version 2.0.2  •  Stability release",8,C["muted"]))
        body.addWidget(sidebar)

        self.stack=QStackedWidget()
        self.stack.addWidget(self.dashboard_page())
        self.stack.addWidget(self.traffic_page())
        self.stack.addWidget(self.alerts_page())
        self.stack.addWidget(self.analytics_page())
        self.stack.addWidget(self.reports_page())
        self.stack.addWidget(self.rules_page())
        body.addWidget(self.stack,1)
        self.navigate(0)
        self.statusBar().showMessage(f"SQLite: {self.db.path}  |  Metadata-only monitoring")
        self.setStyleSheet(self.styles())

    def styles(self):
        return f"""
        QMainWindow,QWidget#root{{background:{C['bg']};color:{C['text']};}}
        QFrame#topbar{{background:#0f1729;border-bottom:1px solid {C['border']};}}
        QFrame#sidebar{{background:#0e1729;border-right:1px solid {C['border']};}}
        QLabel{{color:{C['text']};}}
        QPushButton{{background:{C['panel2']};color:{C['text']};border:1px solid {C['border']};border-radius:7px;padding:8px 11px;font-weight:600;}}
        QPushButton:hover{{border-color:{C['purple']};background:#24314d;}}
        QPushButton:disabled{{color:#66758d;background:#202a3e;}}
        QPushButton#primary{{background:#6657d9;border-color:#8275ff;color:white;padding:9px 13px;}}
        QPushButton#danger{{background:#432337;border-color:#71354e;color:#ff9db0;}}
        QPushButton#nav{{text-align:left;background:transparent;border:0;padding:11px 12px;color:#9aabc5;}}
        QPushButton#nav:checked{{background:#242348;color:#c1b8ff;border-left:3px solid {C['purple']};}}
        QComboBox,QLineEdit{{background:{C['panel2']};color:{C['text']};border:1px solid {C['border']};border-radius:6px;padding:8px;}}
        QComboBox QAbstractItemView{{background:{C['panel2']};color:{C['text']};}}
        QTableWidget{{background:{C['panel']};alternate-background-color:#142039;color:{C['text']};border:1px solid {C['border']};gridline-color:#25334d;selection-background-color:#34315f;}}
        QHeaderView::section{{background:#1b2942;color:#d5e1f5;border:0;border-bottom:1px solid {C['border']};padding:11px 8px;font-weight:700;}}
        QTableWidget::item{{padding:5px;}}
        QToolTip{{background:#1b2942;color:{C['text']};border:1px solid {C['border']};padding:5px;}}
        QScrollBar:vertical{{background:{C['bg']};width:11px;margin:2px;}}
        QScrollBar::handle:vertical{{background:#354665;border-radius:5px;min-height:25px;}}
        QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{{height:0;}}
        QStatusBar{{background:#0e1729;color:{C['muted']};border-top:1px solid {C['border']};}}
        """

    def page(self,title,subtitle):
        w=QWidget(); l=QVBoxLayout(w); l.setContentsMargins(20,18,20,16); l.setSpacing(12)
        h=QVBoxLayout(); h.addWidget(label(title,19,C["text"],True)); h.addWidget(label(subtitle,9,C["muted"]))
        l.addLayout(h); return w,l

    def table(self,headers):
        t=QTableWidget(0,len(headers)); t.setHorizontalHeaderLabels(headers)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        t.verticalHeader().setVisible(False); t.setAlternatingRowColors(True)
        t.verticalHeader().setDefaultSectionSize(32); t.setShowGrid(True)
        t.setSortingEnabled(False); t.setWordWrap(False)
        t.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        t.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        return t

    def dashboard_page(self):
        w,l=self.page("Security Overview","Live network telemetry, detection activity and sensor status")
        row=QHBoxLayout()
        self.m_packets=Metric("Packets observed",C["blue"],"0","All-time database")
        self.m_rate=Metric("Packet rate",C["cyan"],"0 pps","Current capture rate")
        self.m_alerts=Metric("Security alerts",C["red"],"0","All-time detections")
        self.m_open=Metric("Open incidents",C["orange"],"0","Awaiting investigation")
        self.m_hosts=Metric("Unique endpoints",C["purple"],"0","Unique source / destination IPs")
        for x in [self.m_packets,self.m_rate,self.m_alerts,self.m_open,self.m_hosts]: row.addWidget(x,1)
        l.addLayout(row)
        sev=QHBoxLayout(); self.sev_cards={}
        for name,color in [("CRITICAL",C["red"]),("HIGH",C["orange"]),("MEDIUM",C["yellow"]),("LOW",C["green"])]:
            m=Metric(name+" severity",color,"0","Detected incidents"); self.sev_cards[name]=m; sev.addWidget(m,1)
        l.addLayout(sev)
        charts=QHBoxLayout()
        self.traffic_chart=ChartPanel("Traffic activity","Packets per second • rolling live window")
        self.protocol_chart=ChartPanel("Protocol distribution","Stored packet records by protocol")
        charts.addWidget(self.traffic_chart,3); charts.addWidget(self.protocol_chart,2); l.addLayout(charts,2)
        bottom=QHBoxLayout()
        self.talkers_chart=ChartPanel("Top source endpoints","Most active source IPs by packet count")
        panel=QFrame(); panel.setObjectName("chartPanel")
        panel.setStyleSheet(f"QFrame#chartPanel{{background:{C['panel']};border:1px solid {C['border']};border-radius:10px;}}")
        pl=QVBoxLayout(panel); head=QHBoxLayout(); head.addWidget(label("Recent security alerts",11,C["text"],True)); head.addStretch()
        view=QPushButton("View all →"); view.clicked.connect(lambda:self.navigate(2)); head.addWidget(view); pl.addLayout(head)
        self.recent_table=self.table(["Time","Severity","Rule","Source"]); self.recent_table.setMaximumHeight(215); pl.addWidget(self.recent_table)
        bottom.addWidget(self.talkers_chart,1); bottom.addWidget(panel,2); l.addLayout(bottom,2)
        return w

    def traffic_page(self):
        w,l=self.page("Live Traffic Monitor","Inspect packet metadata from the selected network interface")
        bar=QHBoxLayout(); self.packet_filter=QLineEdit(); self.packet_filter.setPlaceholderText("Filter IP address, protocol or port…")
        self.packet_filter.textChanged.connect(self.filter_packets); bar.addWidget(self.packet_filter,1)
        clear=QPushButton("Clear visible rows"); clear.clicked.connect(lambda:self.packet_table.setRowCount(0)); bar.addWidget(clear)
        l.addLayout(bar); self.packet_table=self.table(["Timestamp","Source endpoint","Destination endpoint","Protocol","Length","TCP flags"])
        self.packet_table.cellDoubleClicked.connect(self.packet_detail); l.addWidget(self.packet_table,1)
        return w

    def alerts_page(self):
        w,l=self.page("Alerts & Incident Center","Search detections, inspect evidence and manage local incident workflow status")
        bar=QHBoxLayout(); self.alert_search=QLineEdit(); self.alert_search.setPlaceholderText("Search rule, IP or description…")
        self.alert_search.textChanged.connect(self.reload_alerts)
        self.severity_filter=QComboBox(); self.severity_filter.addItems(["ALL","CRITICAL","HIGH","MEDIUM","LOW"])
        self.severity_filter.currentTextChanged.connect(self.reload_alerts)
        self.status_filter=QComboBox(); self.status_filter.addItems(["ALL","OPEN","ACKNOWLEDGED","RESOLVED"])
        self.status_filter.currentTextChanged.connect(self.reload_alerts)
        bar.addWidget(self.alert_search,2); bar.addWidget(self.severity_filter); bar.addWidget(self.status_filter)
        ack=QPushButton("Acknowledge"); ack.clicked.connect(lambda:self.change_alert_status("ACKNOWLEDGED"))
        done=QPushButton("Resolve"); done.clicked.connect(lambda:self.change_alert_status("RESOLVED"))
        bar.addWidget(ack); bar.addWidget(done); l.addLayout(bar)
        self.alert_table=self.table(["ID","Timestamp","Severity","Status","Rule","Source","Destination","Description"])
        self.alert_table.setColumnHidden(0,True); self.alert_table.cellDoubleClicked.connect(self.alert_detail)
        l.addWidget(self.alert_table,1)
        l.addWidget(label("Double-click an alert for details. Select a row to acknowledge or resolve it.",8,C["muted"]))
        return w

    def analytics_page(self):
        w,l=self.page("Network Analytics","Protocol mix and top source endpoints derived from SQLite packet records")
        charts=QHBoxLayout(); self.analytics_protocol=ChartPanel("Protocol mix","Observed protocol counts")
        self.analytics_talkers=ChartPanel("Top talkers","Source IPs ranked by packet count")
        charts.addWidget(self.analytics_protocol); charts.addWidget(self.analytics_talkers); l.addLayout(charts,2)
        l.addWidget(label("Top source endpoints",11,C["text"],True))
        self.talker_table=self.table(["Source IP","Packets","Total bytes"]); l.addWidget(self.talker_table,1)
        return w

    def reports_page(self):
        w,l=self.page("Reports & Data Export","Export stored network metadata for offline review and incident documentation")
        panel=QFrame(); panel.setStyleSheet(f"background:{C['panel']};border:1px solid {C['border']};border-radius:10px;")
        pl=QVBoxLayout(panel); pl.setContentsMargins(20,20,20,20)
        pl.addWidget(label("Export center",14,C["text"],True))
        pl.addWidget(label("Create portable CSV files using records stored in the local SQLite database.",9,C["muted"]))
        p=QPushButton("Export packet metadata (.csv)"); p.clicked.connect(lambda:self.export_csv("packets"))
        a=QPushButton("Export security alerts (.csv)"); a.clicked.connect(lambda:self.export_csv("alerts"))
        pl.addWidget(p); pl.addWidget(a); pl.addStretch(); l.addWidget(panel); l.addStretch()
        return w

    def rules_page(self):
        w,l=self.page("Detection Rules","Active heuristic thresholds. Edit netwatch/config.py and restart to change values.")
        self.rule_table=self.table(["Parameter","Current value","Purpose"])
        rules=[
            ("DETECTION_WINDOW_SECONDS",config.DETECTION_WINDOW_SECONDS,"Rolling detection window"),
            ("TCP_PORT_SCAN_UNIQUE_PORTS",config.TCP_PORT_SCAN_UNIQUE_PORTS,"Distinct TCP ports per source / destination"),
            ("UDP_PORT_SCAN_UNIQUE_PORTS",config.UDP_PORT_SCAN_UNIQUE_PORTS,"Distinct UDP ports per source / destination"),
            ("HORIZONTAL_SCAN_UNIQUE_HOSTS",config.HORIZONTAL_SCAN_UNIQUE_HOSTS,"Distinct hosts probed on one TCP port"),
            ("SYN_FLOOD_PACKETS",config.SYN_FLOOD_PACKETS,"Initial TCP SYN packets per destination"),
            ("UDP_FLOOD_PACKETS",config.UDP_FLOOD_PACKETS,"UDP packets per destination"),
            ("ICMP_FLOOD_PACKETS",config.ICMP_FLOOD_PACKETS,"ICMP packets per destination"),
            ("SOURCE_PACKET_SPIKE",config.SOURCE_PACKET_SPIKE,"Packets per source IP"),
            ("ALERT_COOLDOWN_SECONDS",config.ALERT_COOLDOWN_SECONDS,"Duplicate alert suppression interval"),
            ("MAX_TRACKED_KEYS",config.MAX_TRACKED_KEYS,"Maximum detector state keys"),
        ]
        for values in rules:
            r=self.rule_table.rowCount(); self.rule_table.insertRow(r)
            for c,v in enumerate(values): self.rule_table.setItem(r,c,QTableWidgetItem(str(v)))
        l.addWidget(self.rule_table,1)
        note=QFrame(); note.setStyleSheet("background:#2b2630;border:1px solid #5a4650;border-radius:8px;")
        nl=QVBoxLayout(note); nl.addWidget(label("Detection disclaimer",10,C["orange"],True))
        nl.addWidget(label("These are threshold-based metadata heuristics, not validated attack signatures. Legitimate high-volume activity can trigger false positives. An alert is an investigation lead, not proof of compromise.",9,C["muted"]))
        l.addWidget(note); return w

    def navigate(self,index):
        self.stack.setCurrentIndex(index)
        for i,b in enumerate(self.nav): b.setChecked(i==index)
        if index==2: self.reload_alerts()
        if index==3: self.refresh_analytics()

    def refresh_interfaces(self):
        old=self.interfaces.currentData() if hasattr(self,"interfaces") else None
        if not hasattr(self,"interfaces"): return
        self.interfaces.clear()
        try:
            # Scapy's interface registry exposes both the capture name and adapter description.
            entries=[]
            for iface in conf.ifaces.values():
                name=str(getattr(iface,"name","") or "")
                if not name: continue
                desc=str(getattr(iface,"description","") or getattr(iface,"network_name","") or name)
                ip=str(getattr(iface,"ip","") or "")
                is_loopback=("loopback" in (name+" "+desc).lower() or name.lower() in {"lo","lo0"})
                display=f"{'↻ LOOPBACK' if is_loopback else '◉ ADAPTER'}  {desc}"
                if ip: display += f"  [{ip}]"
                entries.append((display,name,is_loopback))
            if not entries:
                entries=[(n,n,("loopback" in n.lower() or n.lower() in {"lo","lo0"})) for n in conf.ifaces]
            for display,name,is_loopback in entries:
                self.interfaces.addItem(display, (name,is_loopback))
            ix=self.interfaces.findData(old) if old else -1
            if ix>=0: self.interfaces.setCurrentIndex(ix)
            self.interfaces.setToolTip("Choose the physical Wi-Fi/Ethernet adapter to monitor. Loopback captures only traffic generated on this computer.")
        except Exception as e:
            notify(self,"Interface discovery",e,"warning")

    def start_capture(self):
        data=self.interfaces.currentData()
        iface,is_loopback=data if data else (self.interfaces.currentText(),False)
        if not iface: notify(self,"Interface required","Select a network interface before starting capture.","warning"); return
        if is_loopback:
            notify(self,"Loopback interface selected",
                   "You selected a loopback adapter. It captures localhost traffic (127.0.0.1 / ::1) generated by this computer, not ordinary Wi-Fi network traffic.\n\nFor Wi-Fi monitoring, select the physical Wi-Fi adapter (often named WLAN or Wi-Fi).", "warning")
        try:
            self.capture=PacketCapture(iface,self.process_packets, batch_callback=True, queue_size=12000, batch_size=200, flush_interval=0.20); self.capture.start()
            self.start.setEnabled(False); self.stop.setEnabled(True)
            self.engine.setText("●  CAPTURING"); self.engine.setStyleSheet(f"color:{C['green']};font-weight:700;")
            self.sensor.setText("●  Active"); self.sensor.setStyleSheet(f"color:{C['green']};font-weight:700;")
            mode="localhost traffic" if is_loopback else "network adapter traffic"
            self.statusBar().showMessage(f"Capture active on {iface} • {mode} • Metadata-only monitoring")
        except Exception as e:
            self.capture=None; notify(self,"Capture error",e,"error")

    def stop_capture(self):
        if self.capture:
            try: self.capture.stop()
            except Exception as e: notify(self,"Capture stop",str(e),"warning")
            self.capture=None
        if hasattr(self,"start"):
            self.start.setEnabled(True); self.stop.setEnabled(False)
            self.engine.setText("●  ENGINE IDLE"); self.engine.setStyleSheet(f"color:{C['yellow']};font-weight:700;")
            self.sensor.setText("●  Standby"); self.sensor.setStyleSheet(f"color:{C['yellow']};font-weight:700;")

    def process_packets(self, packets):
        """Worker-thread batch processing; only bounded batches reach Qt."""
        try:
            self.db.insert_packets(packets)
            alerts=[]
            for packet in packets:
                alerts.extend(self.detector.inspect(packet))
            if alerts:
                self.db.insert_alerts(alerts)
                for alert in alerts:
                    self.bridge.alert.emit(alert)
            self.bridge.packet_batch.emit(packets)
        except Exception as exc:
            self.bridge.error.emit(str(exc))

    def add_packets(self, packets):
        """Render one batch on the GUI thread; keep the visible table bounded."""
        if not packets:
            return
        self.session_packets += len(packets)
        for packet in packets:
            self.protocols[packet.protocol] += 1
            row=self.packet_table.rowCount(); self.packet_table.insertRow(row)
            vals=[datetime.fromtimestamp(packet.timestamp).strftime("%H:%M:%S.%f")[:-3],
                  f"{packet.src_ip}:{packet.src_port or '-'}",
                  f"{packet.dst_ip}:{packet.dst_port or '-'}",
                  packet.protocol,str(packet.length),packet.tcp_flags or "—"]
            for col,value in enumerate(vals):
                self.packet_table.setItem(row,col,QTableWidgetItem(value))
        # Avoid expensive per-packet filtering and cap GUI memory use.
        excess=self.packet_table.rowCount()-1200
        if excess>0:
            self.packet_table.setUpdatesEnabled(False)
            for _ in range(excess):
                self.packet_table.removeRow(0)
            self.packet_table.setUpdatesEnabled(True)
        if self.packet_filter.text().strip():
            self.filter_packets()

    def add_alert(self,a):
        self.reload_alerts(); self.update_dashboard()

    def update_dashboard(self):
        rate=(self.session_packets-self.last_count)/2.0; self.last_count=self.session_packets; self.rates.append(rate)
        if self.capture:
            stats=self.capture.stats()
            if stats["dropped"] != self.capture_dropped:
                self.capture_dropped=stats["dropped"]
                self.statusBar().showMessage(
                    f"Capture queue pressure: {self.capture_dropped:,} packets dropped; "
                    f"{stats['queued']:,} queued. Consider a capture filter.", 10000)
        current=self.stack.currentIndex()
        if current==3:
            self.refresh_analytics()
            return
        if current!=0:
            return
        s=self.db.dashboard_summary()
        self.m_packets.set(f"{s['packets']:,}",f"{s['bytes'] / (1024*1024):,.2f} MB metadata volume")
        self.m_rate.set(f"{rate:,.1f} pps","Average over last 2 seconds")
        self.m_alerts.set(f"{s['alerts']:,}","All-time detections")
        self.m_open.set(f"{s['open']:,}","Awaiting investigation")
        self.m_hosts.set(f"{s['endpoints']:,}","Unique source / destination IPs")
        for k,card in self.sev_cards.items(): card.set(f"{s[k.lower()]:,}","Detected incidents")
        self.draw_traffic(); self.draw_protocol(self.protocol_chart)
        self.draw_talkers(); self.draw_recent_alerts()

    def style_axes(self,ax):
        ax.set_facecolor(C["panel"]); ax.tick_params(colors=C["muted"],labelsize=8)
        for spine in ax.spines.values(): spine.set_color(C["border"])
        ax.grid(axis="y",color="#263653",alpha=.55,linewidth=.6); ax.set_axisbelow(True)

    def draw_traffic(self):
        fig=self.traffic_chart.fig; fig.clear(); ax=fig.add_subplot(111); self.style_axes(ax)
        x=list(range(len(self.rates))); y=list(self.rates)
        ax.plot(x,y,color=C["blue"],linewidth=2,marker="o",markersize=2)
        ax.fill_between(x,y,color=C["blue"],alpha=.13)
        ax.set_ylabel("Packets / second",color=C["muted"],fontsize=8)
        ax.set_xlabel("Recent capture intervals",color=C["muted"],fontsize=8)
        ax.set_ylim(bottom=0)
        if not any(y): ax.text(.5,.55,"Waiting for live packet data",ha="center",va="center",color=C["muted"],transform=ax.transAxes,fontsize=9)
        fig.tight_layout(pad=1.3); self.traffic_chart.canvas.draw_idle()

    def draw_protocol(self,panel):
        rows=self.db.protocol_distribution(); fig=panel.fig; fig.clear(); ax=fig.add_subplot(111)
        ax.set_facecolor(C["panel"])
        if rows:
            labels=[r["protocol"] for r in rows]; values=[r["count"] for r in rows]
            colors=[C["blue"],C["purple"],C["cyan"],C["green"],C["yellow"],C["orange"],C["red"],"#64748b"]
            wedges,_=ax.pie(values,startangle=90,colors=colors[:len(values)],
                wedgeprops={"width":.38,"edgecolor":C["panel"],"linewidth":2})
            ax.text(0,.04,f"{sum(values):,}",ha="center",va="center",color=C["text"],fontsize=13,fontweight="bold")
            ax.text(0,-.16,"PACKETS",ha="center",va="center",color=C["muted"],fontsize=7)
            ax.legend(wedges,labels,loc="center left",bbox_to_anchor=(.78,.5),
                frameon=False,labelcolor=C["muted"],fontsize=8)
        else:
            ax.text(.5,.5,"No captured data yet",ha="center",va="center",color=C["muted"],transform=ax.transAxes)
            ax.set_xticks([]); ax.set_yticks([])
        fig.tight_layout(pad=1); panel.canvas.draw_idle()

    def draw_talkers(self):
        rows=self.db.top_talkers(6); fig=self.talkers_chart.fig; fig.clear()
        ax=fig.add_subplot(111); self.style_axes(ax)
        if rows:
            ax.barh([r["src_ip"] for r in reversed(rows)],[r["packets"] for r in reversed(rows)],color=C["purple"])
            ax.tick_params(axis="y",labelsize=8)
        else: ax.text(.5,.5,"No source traffic recorded",ha="center",va="center",color=C["muted"],transform=ax.transAxes)
        fig.tight_layout(pad=1.2); self.talkers_chart.canvas.draw_idle()

    def draw_recent_alerts(self):
        self.recent_table.setRowCount(0)
        for r in self.db.recent_alerts(6):
            row=self.recent_table.rowCount(); self.recent_table.insertRow(row)
            vals=[datetime.fromtimestamp(r["timestamp"]).strftime("%H:%M:%S"),r["severity"],r["rule"],r["src_ip"]]
            for c,v in enumerate(vals):
                item=QTableWidgetItem(str(v))
                if c==1: item.setForeground(QColor(self.severity_color(v)))
                self.recent_table.setItem(row,c,item)

    def severity_kind(self,s):
        return {"CRITICAL":"error","HIGH":"error","MEDIUM":"warning","LOW":"success"}.get(s,"info")

    def severity_color(self,s):
        return {"CRITICAL":C["red"],"HIGH":C["orange"],"MEDIUM":C["yellow"],"LOW":C["green"]}.get(s,C["text"])

    def reload_alerts(self,*_):
        if not hasattr(self,"alert_table"): return
        rows=self.db.recent_alerts(1000,self.status_filter.currentText(),
            self.severity_filter.currentText(),self.alert_search.text().strip())
        self.alert_table.setRowCount(0)
        for r in rows:
            row=self.alert_table.rowCount(); self.alert_table.insertRow(row)
            vals=[r["id"],datetime.fromtimestamp(r["timestamp"]).strftime("%Y-%m-%d %H:%M:%S"),
                  r["severity"],r["status"],r["rule"],r["src_ip"],r["dst_ip"],r["description"]]
            for c,v in enumerate(vals):
                item=QTableWidgetItem(str(v))
                if c==2: item.setForeground(QColor(self.severity_color(v)))
                self.alert_table.setItem(row,c,item)

    def change_alert_status(self,status):
        row=self.alert_table.currentRow()
        if row<0: notify(self,"Select alert","Select an alert row first.","warning"); return
        aid=int(self.alert_table.item(row,0).text())
        self.db.set_alert_status(aid,status); self.reload_alerts(); self.update_dashboard()
        self.statusBar().showMessage(f"Alert #{aid} marked {status.lower()}",4000)

    def alert_detail(self,row,col):
        v=[self.alert_table.item(row,c).text() if self.alert_table.item(row,c) else "" for c in range(self.alert_table.columnCount())]
        notify(self,"Alert investigation",
            f"Alert ID: {v[0]}\nTime: {v[1]}\nSeverity: {v[2]}\nStatus: {v[3]}\nRule: {v[4]}\n"
            f"Source: {v[5]}\nDestination: {v[6]}\n\nDetails:\n{v[7]}", self.severity_kind(v[2]))

    def packet_detail(self,row,col):
        v=[self.packet_table.item(row,c).text() if self.packet_table.item(row,c) else "" for c in range(self.packet_table.columnCount())]
        notify(self,"Packet metadata",
            f"Time: {v[0]}\nSource: {v[1]}\nDestination: {v[2]}\nProtocol: {v[3]}\nLength: {v[4]} bytes\nTCP flags: {v[5]}\n\nRaw payload is not retained.","info")

    def filter_packets(self,*_):
        if not hasattr(self,"packet_table"): return
        term=self.packet_filter.text().lower().strip()
        for r in range(self.packet_table.rowCount()):
            visible=not term or any(term in (self.packet_table.item(r,c).text().lower() if self.packet_table.item(r,c) else "")
                                    for c in range(self.packet_table.columnCount()))
            self.packet_table.setRowHidden(r,not visible)

    def refresh_analytics(self):
        self.draw_protocol(self.analytics_protocol)
        rows=self.db.top_talkers(10); fig=self.analytics_talkers.fig; fig.clear()
        ax=fig.add_subplot(111); self.style_axes(ax)
        if rows: ax.barh([r["src_ip"] for r in reversed(rows)],[r["packets"] for r in reversed(rows)],color=C["cyan"])
        else: ax.text(.5,.5,"No data yet",ha="center",va="center",color=C["muted"],transform=ax.transAxes)
        fig.tight_layout(pad=1.2); self.analytics_talkers.canvas.draw_idle()
        self.talker_table.setRowCount(0)
        for r in rows:
            row=self.talker_table.rowCount(); self.talker_table.insertRow(row)
            for c,v in enumerate((r["src_ip"],r["packets"],f"{r['bytes']:,}")):
                self.talker_table.setItem(row,c,QTableWidgetItem(str(v)))

    def export_csv(self,table):
        name=f"netwatch_{table}_{datetime.now():%Y%m%d_%H%M%S}.csv"
        path,_=QFileDialog.getSaveFileName(self,"Export CSV",name,"CSV files (*.csv)")
        if not path: return
        try:
            n=self.db.export_csv(table,path)
            notify(self,"Export complete",f"Exported {n:,} {table} records.","success")
        except Exception as e: notify(self,"Export failed",str(e),"error")

    def load_recent(self):
        for r in reversed(self.db.recent_packets(500)):
            row=self.packet_table.rowCount(); self.packet_table.insertRow(row)
            vals=[datetime.fromtimestamp(r["timestamp"]).strftime("%H:%M:%S"),
                  f"{r['src_ip']}:{r['src_port'] or '-'}",f"{r['dst_ip']}:{r['dst_port'] or '-'}",
                  r["protocol"],str(r["length"]),r["tcp_flags"] or "—"]
            for c,v in enumerate(vals): self.packet_table.setItem(row,c,QTableWidgetItem(str(v)))
        self.reload_alerts(); self.update_dashboard()

    def capture_error(self,message): self.statusBar().showMessage(f"Capture processing error: {message}",8000)

    def closeEvent(self,event):
        self.stop_capture(); self.db.close(); event.accept()


def launch(db_path):
    app=QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("NetWatch Sentinel")
    window=MainWindow(db_path); window.show()
    return app.exec()
