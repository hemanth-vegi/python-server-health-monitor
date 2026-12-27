"""SQLite persistence for historical health checks and alerts (v3.0).

Provides:
- init_db()          : create tables, indexes, WAL mode, and migrate v2 schemas
- log_health_check() : persist a single resource + I/O sample
- log_alert()        : persist an alert or recovery event
- purge_old_records(): retention job (drops records older than N days)
- get_summary()      : peak and average CPU/memory/disk over the last N hours
- get_history()      : chronological time-series rows for charts and CSV export
- get_recent_alerts(): recent alert/recovery events over the last N hours
"""
import logging
import os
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


def get_connection(db_path=DB_PATH):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _migrate_health_checks(conn):
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(health_checks)").fetchall()}
    for col_name, col_def in _IO_COLUMNS:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE health_checks ADD COLUMN {col_name} {col_def}")


def init_db(db_path=DB_PATH):
    with get_connection(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS health_checks (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT    NOT NULL,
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
            CREATE TABLE IF NOT EXISTS alerts (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT    NOT NULL,
                metric    TEXT    NOT NULL,
                severity  TEXT    NOT NULL,
                value     REAL,
                threshold REAL,
                message   TEXT    NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
            ON alerts (timestamp)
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
):
    ts = (timestamp or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO health_checks (
                timestamp, cpu, memory, disk,
                net_sent_kbps, net_recv_kbps, disk_read_kbps, disk_write_kbps
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, cpu, memory, disk, net_sent_kbps, net_recv_kbps, disk_read_kbps, disk_write_kbps),
        )
        conn.commit()


def log_alert(metric, severity, message, value=None, threshold=None, db_path=DB_PATH, timestamp=None):
    ts = (timestamp or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO alerts (timestamp, metric, severity, value, threshold, message)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (ts, metric, severity, value, threshold, message),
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


def get_summary(hours=24, db_path=DB_PATH):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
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
            """,
            (cutoff,),
        ).fetchone()
    return dict(row) if row else {}


def get_history(hours=24, limit=500, db_path=DB_PATH):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT timestamp, cpu, memory, disk,
                   net_sent_kbps, net_recv_kbps, disk_read_kbps, disk_write_kbps
            FROM health_checks
            WHERE timestamp >= ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (cutoff, limit),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def get_recent_alerts(hours=24, limit=20, db_path=DB_PATH):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT timestamp, metric, severity, value, threshold, message
            FROM alerts
            WHERE timestamp >= ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (cutoff, limit),
        ).fetchall()
    return [dict(r) for r in rows]
