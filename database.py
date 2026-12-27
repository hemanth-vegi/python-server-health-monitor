"""SQLite persistence for historical health checks and alerts (v4.0).

Provides:
- default_host()     : local hostname fallback for single-host and migration defaults
- init_db()          : create tables, indexes, WAL mode, and migrate v2/v3 schemas
- log_health_check() : persist a single host-tagged resource + I/O sample
- log_alert()        : persist a host-tagged alert, anomaly, or recovery event
- purge_old_records(): retention job (drops records older than N days)
- get_hosts()        : list distinct monitored hosts recorded in SQLite
- get_host_latest()  : latest timestamp and metrics per monitored host
- get_summary()      : peak and average CPU/memory/disk over the last N hours
- get_history()      : chronological time-series rows for charts and CSV export
- get_recent_alerts(): recent alert/anomaly/recovery events over the last N hours
"""
import logging
import os
import socket
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger("server_health.database")

DB_PATH = Path(os.environ.get("HEALTH_DB_PATH") or (Path(__file__).parent / "health_history.db"))
RETENTION_DAYS = 30

_IO_COLUMNS = (
    ("net_sent_kbps", "REAL NOT NULL DEFAULT 0.0"),
    ("net_recv_kbps", "REAL NOT NULL DEFAULT 0.0"),
    ("disk_read_kbps", "REAL NOT NULL DEFAULT 0.0"),
    ("disk_write_kbps", "REAL NOT NULL DEFAULT 0.0"),
)


def default_host():
    return socket.gethostname() or "localhost"


def _sql_host_default():
    return default_host().replace("'", "''")


def _normalize_host_filter(host):
    if host is None:
        return None
    cleaned = str(host).strip()
    if not cleaned or cleaned.lower() == "all":
        return None
    return cleaned


def get_connection(db_path=DB_PATH):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _migrate_health_checks(conn):
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(health_checks)").fetchall()}
    for col_name, col_def in _IO_COLUMNS:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE health_checks ADD COLUMN {col_name} {col_def}")
    if "host" not in existing:
        host_default = _sql_host_default()
        conn.execute(f"ALTER TABLE health_checks ADD COLUMN host TEXT NOT NULL DEFAULT '{host_default}'")
        conn.execute(
            "UPDATE health_checks SET host = ? WHERE host IS NULL OR host = ''",
            (default_host(),),
        )


def _migrate_alerts(conn):
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
    if "host" not in existing:
        host_default = _sql_host_default()
        conn.execute(f"ALTER TABLE alerts ADD COLUMN host TEXT NOT NULL DEFAULT '{host_default}'")
        conn.execute(
            "UPDATE alerts SET host = ? WHERE host IS NULL OR host = ''",
            (default_host(),),
        )


def init_db(db_path=DB_PATH):
    host_default = _sql_host_default()
    with get_connection(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS health_checks (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT    NOT NULL,
                host            TEXT    NOT NULL DEFAULT '{host_default}',
                cpu             REAL    NOT NULL,
                memory          REAL    NOT NULL,
                disk            REAL    NOT NULL,
                net_sent_kbps   REAL    NOT NULL DEFAULT 0.0,
                net_recv_kbps   REAL    NOT NULL DEFAULT 0.0,
                disk_read_kbps  REAL    NOT NULL DEFAULT 0.0,
                disk_write_kbps REAL    NOT NULL DEFAULT 0.0
            )
            """
        )
        _migrate_health_checks(conn)
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_health_checks_timestamp
            ON health_checks (timestamp)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_health_checks_host_timestamp
            ON health_checks (host, timestamp)
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS alerts (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT    NOT NULL,
                host      TEXT    NOT NULL DEFAULT '{host_default}',
                metric    TEXT    NOT NULL,
                severity  TEXT    NOT NULL,
                value     REAL,
                threshold REAL,
                message   TEXT    NOT NULL
            )
            """
        )
        _migrate_alerts(conn)
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
            ON alerts (timestamp)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_host_timestamp
            ON alerts (host, timestamp)
            """
        )
        conn.commit()
    logger.info("Database ready at %s", db_path)


def log_health_check(
    cpu,
    memory,
    disk,
    db_path=DB_PATH,
    timestamp=None,
    net_sent_kbps=0.0,
    net_recv_kbps=0.0,
    disk_read_kbps=0.0,
    disk_write_kbps=0.0,
    host=None,
):
    ts = (timestamp or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    host_name = (host or "").strip() or default_host()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO health_checks (
                timestamp, host, cpu, memory, disk,
                net_sent_kbps, net_recv_kbps, disk_read_kbps, disk_write_kbps
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, host_name, cpu, memory, disk, net_sent_kbps, net_recv_kbps, disk_read_kbps, disk_write_kbps),
        )
        conn.commit()


def log_alert(metric, severity, message, value=None, threshold=None, db_path=DB_PATH, timestamp=None, host=None):
    ts = (timestamp or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    host_name = (host or "").strip() or default_host()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO alerts (timestamp, host, metric, severity, value, threshold, message)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, host_name, metric, severity, value, threshold, message),
        )
        conn.commit()


def purge_old_records(days=RETENTION_DAYS, db_path=DB_PATH):
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        cur = conn.execute("DELETE FROM health_checks WHERE timestamp < ?", (cutoff,))
        alert_cur = conn.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
        conn.commit()
        deleted = cur.rowcount + alert_cur.rowcount
    if deleted:
        logger.info("Retention: purged %d record(s) older than %d days", deleted, days)
    return deleted


def get_hosts(db_path=DB_PATH):
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT host FROM health_checks
            UNION
            SELECT DISTINCT host FROM alerts
            ORDER BY host
            """
        ).fetchall()
    return [row["host"] for row in rows if row["host"]]


def get_host_latest(db_path=DB_PATH):
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT hc.host, hc.timestamp, hc.cpu, hc.memory, hc.disk
            FROM health_checks hc
            INNER JOIN (
                SELECT host, MAX(id) AS max_id
                FROM health_checks
                GROUP BY host
            ) latest ON hc.id = latest.max_id
            ORDER BY hc.host
            """
        ).fetchall()
    return [dict(r) for r in rows]


def get_summary(hours=24, db_path=DB_PATH, host=None):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    host_filter = _normalize_host_filter(host)
    query = """
        SELECT
            MAX(cpu)    AS peak_cpu,
            MAX(memory) AS peak_memory,
            MAX(disk)   AS peak_disk,
            AVG(cpu)    AS avg_cpu,
            AVG(memory) AS avg_memory,
            AVG(disk)   AS avg_disk,
            COUNT(*)    AS samples
        FROM health_checks
        WHERE timestamp >= ?
    """
    params = [cutoff]
    if host_filter is not None:
        query += " AND host = ?"
        params.append(host_filter)

    with get_connection(db_path) as conn:
        row = conn.execute(query, params).fetchone()
    return dict(row) if row else {}


def get_history(hours=24, limit=500, db_path=DB_PATH, host=None):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    host_filter = _normalize_host_filter(host)
    query = """
        SELECT timestamp, host, cpu, memory, disk,
               net_sent_kbps, net_recv_kbps, disk_read_kbps, disk_write_kbps
        FROM health_checks
        WHERE timestamp >= ?
    """
    params = [cutoff]
    if host_filter is not None:
        query += " AND host = ?"
        params.append(host_filter)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in reversed(rows)]


def get_recent_alerts(hours=24, limit=20, db_path=DB_PATH, host=None):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    host_filter = _normalize_host_filter(host)
    query = """
        SELECT timestamp, host, metric, severity, value, threshold, message
        FROM alerts
        WHERE timestamp >= ?
    """
    params = [cutoff]
    if host_filter is not None:
        query += " AND host = ?"
        params.append(host_filter)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]
