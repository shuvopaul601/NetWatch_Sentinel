"""SQLite storage and real-data analytics for NetWatch Sentinel."""
import csv
import sqlite3
from pathlib import Path
from threading import RLock


class Database:
    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        self.lock = RLock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA busy_timeout=5000")
            self._initialize()

    def _initialize(self):
        with self.conn:
            self.conn.execute("""CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp REAL NOT NULL,
                src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, src_port INTEGER,
                dst_port INTEGER, protocol TEXT NOT NULL, length INTEGER NOT NULL,
                tcp_flags TEXT)""")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_src_dst ON packets(src_ip,dst_ip)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(protocol)")
            self.conn.execute("""CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp REAL NOT NULL,
                rule TEXT NOT NULL, severity TEXT NOT NULL, src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL, description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN')""")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)")
            columns = {r["name"] for r in self.conn.execute("PRAGMA table_info(alerts)")}
            if "status" not in columns:
                self.conn.execute("ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'OPEN'")

    def insert_packet(self, p):
        with self.lock, self.conn:
            self.conn.execute("""INSERT INTO packets
                (timestamp,src_ip,dst_ip,src_port,dst_port,protocol,length,tcp_flags)
                VALUES(?,?,?,?,?,?,?,?)""",
                (p.timestamp,p.src_ip,p.dst_ip,p.src_port,p.dst_port,p.protocol,p.length,p.tcp_flags))

    def insert_packets(self, packets):
        """Persist a packet batch in one transaction instead of one commit per packet."""
        rows = [(p.timestamp, p.src_ip, p.dst_ip, p.src_port, p.dst_port,
                 p.protocol, p.length, p.tcp_flags) for p in packets]
        if not rows:
            return 0
        with self.lock, self.conn:
            self.conn.executemany("""INSERT INTO packets
                (timestamp,src_ip,dst_ip,src_port,dst_port,protocol,length,tcp_flags)
                VALUES(?,?,?,?,?,?,?,?)""", rows)
        return len(rows)

    def insert_alerts(self, alerts):
        rows = [(a.timestamp, a.rule, a.severity, a.src_ip, a.dst_ip,
                 a.description) for a in alerts]
        if not rows:
            return 0
        with self.lock, self.conn:
            self.conn.executemany("""INSERT INTO alerts
                (timestamp,rule,severity,src_ip,dst_ip,description,status)
                VALUES(?,?,?,?,?,?, 'OPEN')""", rows)
        return len(rows)

    def insert_alert(self, a):
        with self.lock, self.conn:
            self.conn.execute("""INSERT INTO alerts
                (timestamp,rule,severity,src_ip,dst_ip,description,status)
                VALUES(?,?,?,?,?,?, 'OPEN')""",
                (a.timestamp,a.rule,a.severity,a.src_ip,a.dst_ip,a.description))

    def set_alert_status(self, alert_id, status):
        if status not in {"OPEN","ACKNOWLEDGED","RESOLVED"}:
            raise ValueError("Unsupported alert status")
        with self.lock, self.conn:
            self.conn.execute("UPDATE alerts SET status=? WHERE id=?", (status,int(alert_id)))

    def recent_packets(self, limit=500):
        with self.lock:
            return self.conn.execute("SELECT * FROM packets ORDER BY timestamp DESC LIMIT ?",(int(limit),)).fetchall()

    def recent_alerts(self, limit=500, status=None, severity=None, search=None):
        sql="SELECT * FROM alerts WHERE 1=1"; args=[]
        if status and status!="ALL": sql+=" AND status=?"; args.append(status)
        if severity and severity!="ALL": sql+=" AND severity=?"; args.append(severity)
        if search:
            sql+=" AND (rule LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR description LIKE ?)"
            args.extend([f"%{search}%"]*4)
        sql+=" ORDER BY timestamp DESC LIMIT ?"; args.append(int(limit))
        with self.lock:
            return self.conn.execute(sql,args).fetchall()

    def dashboard_summary(self):
        with self.lock:
            p=self.conn.execute("""SELECT COUNT(*) total,COALESCE(SUM(length),0) bytes,
                COUNT(DISTINCT src_ip) sources,COUNT(DISTINCT dst_ip) destinations FROM packets""").fetchone()
            e=self.conn.execute("""SELECT COUNT(DISTINCT ip) total FROM
                (SELECT src_ip ip FROM packets UNION SELECT dst_ip ip FROM packets)""").fetchone()
            a=self.conn.execute("""SELECT COUNT(*) total,
                SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END) critical,
                SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END) high,
                SUM(CASE WHEN severity='MEDIUM' THEN 1 ELSE 0 END) medium,
                SUM(CASE WHEN severity='LOW' THEN 1 ELSE 0 END) low,
                SUM(CASE WHEN status='OPEN' THEN 1 ELSE 0 END) open_count FROM alerts""").fetchone()
            return {"packets":p["total"] or 0,"bytes":p["bytes"] or 0,
                "sources":p["sources"] or 0,"destinations":p["destinations"] or 0,
                "endpoints":e["total"] or 0,"alerts":a["total"] or 0,
                "critical":a["critical"] or 0,"high":a["high"] or 0,
                "medium":a["medium"] or 0,"low":a["low"] or 0,"open":a["open_count"] or 0}

    def protocol_distribution(self, limit=8):
        with self.lock:
            return self.conn.execute("SELECT protocol,COUNT(*) count FROM packets GROUP BY protocol ORDER BY count DESC LIMIT ?",(int(limit),)).fetchall()

    def top_talkers(self, limit=10):
        with self.lock:
            return self.conn.execute("""SELECT src_ip,COUNT(*) packets,COALESCE(SUM(length),0) bytes
                FROM packets GROUP BY src_ip ORDER BY packets DESC LIMIT ?""",(int(limit),)).fetchall()

    def export_csv(self, table, destination):
        if table not in {"packets","alerts"}: raise ValueError("Unsupported export table")
        with self.lock:
            rows=self.conn.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC").fetchall()
        with open(destination,"w",newline="",encoding="utf-8-sig") as f:
            w=csv.writer(f)
            if rows:
                w.writerow(rows[0].keys()); w.writerows([tuple(r) for r in rows])
            else: w.writerow(["No records"])
        return len(rows)

    def close(self):
        with self.lock: self.conn.close()
