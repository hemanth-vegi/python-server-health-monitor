"""SQLite persistence for health checks, alerts, SLAs, incidents, rollups, and audit log (v6.0).

Provides:
- default_host()             : local hostname fallback for single-host and migration defaults
- init_db()                  : create tables, indexes, WAL mode, and migrate v2-v5 schemas
- check_db_health()          : lightweight connectivity probe for /healthz
- log_health_check()         : persist a single host-tagged resource + I/O sample
- log_alert()                : persist a host-tagged alert, anomaly, or recovery event
- log_endpoint_check()       : persist a single HTTP/probe check result
- log_endpoint_checks()      : batch-persist HTTP/probe check results
- get_endpoint_checks()      : fetch historical endpoint/probe checks over a lookback window
- open_or_escalate_incident(): open a new incident or escalate WARNING -> CRITICAL
- acknowledge_incident()     : transition an incident to acknowledged with optional notes
- resolve_incident()         : transition an incident to resolved with optional notes
- resolve_active_incident()  : auto-resolve active incident(s) on RECOVERED
- append_incident_note()     : append remediation or operator notes to an incident
- get_incidents()            : list incidents filtered by status/window/host
- compute_slo()              : per-endpoint uptime %, P50/P95 latency, and MTTR over window
- log_audit_event()          : persist operator and system audit log entries
- get_audit_log()            : retrieve recent audit log entries (newest first)
- rollup_hourly_metrics()    : aggregate raw health_checks into health_checks_hourly
- backup_db()                : safe online backup using sqlite3.Connection.backup()
- purge_old_records()        : retention job (drops records older than N days) and rolls up
- get_hosts()                : list distinct monitored hosts recorded in SQLite
- get_host_latest()          : latest timestamp and metrics per monitored host
- get_summary()              : peak and average CPU/memory/disk over the last N hours
- get_history()              : chronological time-series rows (hourly rollups when hours > 48)
- get_recent_alerts()        : recent alert/anomaly/recovery events over the last N hours
"""
import logging
import math
import os
import socket
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger("server_health.database")

DB_PATH = Path(os.environ.get("HEALTH_DB_PATH") or (Path(__file__).parent / "health_history.db"))
RETENTION_DAYS = 30

INCIDENT_SEVERITY_RANK = {"OK": 0, "WARNING": 1, "CRITICAL": 2}
INCIDENT_STATUSES = ("open", "acknowledged", "resolved")

_IO_COLUMNS = (
    ("net_sent_kbps", "REAL NOT NULL DEFAULT 0.0"),
    ("net_recv_kbps", "REAL NOT NULL DEFAULT 0.0"),
    ("disk_read_kbps", "REAL NOT NULL DEFAULT 0.0"),
    ("disk_write_kbps", "REAL NOT NULL DEFAULT 0.0"),
)

_ENDPOINT_COLUMNS = (
    ("host", None),  # populated dynamically with host_default
    ("name", "TEXT NOT NULL DEFAULT ''"),
    ("url", "TEXT NOT NULL DEFAULT ''"),
    ("ok", "INTEGER NOT NULL DEFAULT 0"),
    ("status_code", "INTEGER"),
    ("latency_ms", "REAL"),
    ("error", "TEXT"),
)

_INCIDENT_COLUMNS = (
    ("host", None),  # populated dynamically with host_default
    ("metric", "TEXT NOT NULL DEFAULT ''"),
    ("severity", "TEXT NOT NULL DEFAULT 'WARNING'"),
    ("status", "TEXT NOT NULL DEFAULT 'open'"),
    ("opened_at", "TEXT NOT NULL DEFAULT ''"),
    ("acknowledged_at", "TEXT"),
    ("resolved_at", "TEXT"),
    ("summary", "TEXT NOT NULL DEFAULT ''"),
    ("notes", "TEXT NOT NULL DEFAULT ''"),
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


def _format_ts(timestamp=None):
    if timestamp is None:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(timestamp, datetime):
        return timestamp.strftime("%Y-%m-%d %H:%M:%S")
    return str(timestamp).strip()


def _parse_ts(ts_str):
    if not ts_str:
        return None
    text = str(ts_str).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _percentile(sorted_values, q):
    """Compute linear-interpolation percentile (0.0 <= q <= 1.0) on a sorted list."""
    n = len(sorted_values)
    if n == 0:
        return None
    if n == 1:
        return round(float(sorted_values[0]), 2)
    pos = (n - 1) * q
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return round(float(sorted_values[low]), 2)
    frac = pos - low
    val = sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac
    return round(float(val), 2)


def _append_note_text(existing, new_note, ts):
    addition = str(new_note or "").strip()
    if not addition:
        return existing or ""
    entry = addition if addition.startswith("[") else f"[{ts}] {addition}"
    if existing and existing.strip():
        return f"{existing.rstrip()}\n{entry}"
    return entry


def get_connection(db_path=DB_PATH):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def check_db_health(db_path=DB_PATH):
    """Run a lightweight connectivity check against SQLite for /healthz."""
    start = time.perf_counter()
    try:
        with get_connection(db_path) as conn:
            conn.execute("SELECT 1").fetchone()
        return {
            "connected": True,
            "latency_ms": round((time.perf_counter() - start) * 1000.0, 2),
        }
    except Exception as exc:  # noqa: BLE001 - health endpoint reports error cleanly
        return {
            "connected": False,
            "latency_ms": round((time.perf_counter() - start) * 1000.0, 2),
            "error": str(exc),
        }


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


def _migrate_endpoint_checks(conn):
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(endpoint_checks)").fetchall()}
    host_default = _sql_host_default()
    for col_name, col_def in _ENDPOINT_COLUMNS:
        if col_name not in existing:
            definition = f"TEXT NOT NULL DEFAULT '{host_default}'" if col_name == "host" else col_def
            conn.execute(f"ALTER TABLE endpoint_checks ADD COLUMN {col_name} {definition}")


def _migrate_incidents(conn):
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(incidents)").fetchall()}
    host_default = _sql_host_default()
    for col_name, col_def in _INCIDENT_COLUMNS:
        if col_name not in existing:
            definition = f"TEXT NOT NULL DEFAULT '{host_default}'" if col_name == "host" else col_def
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {col_name} {definition}")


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
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS endpoint_checks (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT    NOT NULL,
                host        TEXT    NOT NULL DEFAULT '{host_default}',
                name        TEXT    NOT NULL,
                url         TEXT    NOT NULL,
                ok          INTEGER NOT NULL,
                status_code INTEGER,
                latency_ms  REAL,
                error       TEXT
            )
            """
        )
        _migrate_endpoint_checks(conn)
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_endpoint_checks_timestamp
            ON endpoint_checks (timestamp)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_endpoint_checks_host_timestamp
            ON endpoint_checks (host, timestamp)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_endpoint_checks_host_name_ts
            ON endpoint_checks (host, name, timestamp)
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS incidents (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                host            TEXT    NOT NULL DEFAULT '{host_default}',
                metric          TEXT    NOT NULL,
                severity        TEXT    NOT NULL,
                status          TEXT    NOT NULL DEFAULT 'open',
                opened_at       TEXT    NOT NULL,
                acknowledged_at TEXT,
                resolved_at     TEXT,
                summary         TEXT    NOT NULL,
                notes           TEXT    NOT NULL DEFAULT ''
            )
            """
        )
        _migrate_incidents(conn)
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_status
            ON incidents (status)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_host_metric_status
            ON incidents (host, metric, status)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_opened_at
            ON incidents (opened_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT    NOT NULL,
                actor     TEXT    NOT NULL DEFAULT 'system',
                action    TEXT    NOT NULL,
                target    TEXT    NOT NULL DEFAULT '',
                detail    TEXT    NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp
            ON audit_log (timestamp)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS health_checks_hourly (
                hour_bucket TEXT    NOT NULL,
                host        TEXT    NOT NULL,
                samples     INTEGER NOT NULL DEFAULT 0,
                avg_cpu     REAL    NOT NULL DEFAULT 0.0,
                max_cpu     REAL    NOT NULL DEFAULT 0.0,
                avg_memory  REAL    NOT NULL DEFAULT 0.0,
                max_memory  REAL    NOT NULL DEFAULT 0.0,
                avg_disk    REAL    NOT NULL DEFAULT 0.0,
                max_disk    REAL    NOT NULL DEFAULT 0.0,
                PRIMARY KEY (hour_bucket, host)
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_health_checks_hourly_bucket
            ON health_checks_hourly (hour_bucket)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_health_checks_hourly_host_bucket
            ON health_checks_hourly (host, hour_bucket)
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
    ts = _format_ts(timestamp)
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
    ts = _format_ts(timestamp)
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


def log_endpoint_check(
    name,
    url,
    ok,
    status_code=None,
    latency_ms=None,
    error=None,
    db_path=DB_PATH,
    timestamp=None,
    host=None,
):
    ts = _format_ts(timestamp)
    host_name = (host or "").strip() or default_host()
    lat = None
    if latency_ms is not None:
        try:
            val = float(latency_ms)
            if math.isfinite(val):
                lat = round(val, 2)
        except (TypeError, ValueError):
            lat = None
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO endpoint_checks (timestamp, host, name, url, ok, status_code, latency_ms, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, host_name, str(name), str(url), 1 if ok else 0, status_code, lat, error),
        )
        conn.commit()


def log_endpoint_checks(endpoints, db_path=DB_PATH, timestamp=None, host=None):
    """Batch-insert HTTP endpoint health check results for a snapshot."""
    if not endpoints:
        return 0
    ts = _format_ts(timestamp)
    host_name = (host or "").strip() or default_host()
    rows = []
    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        name = str(ep.get("name") or "").strip()
        url = str(ep.get("url") or "").strip()
        if not name or not url:
            continue
        lat = None
        if ep.get("latency_ms") is not None:
            try:
                val = float(ep["latency_ms"])
                if math.isfinite(val):
                    lat = round(val, 2)
            except (TypeError, ValueError):
                lat = None
        rows.append(
            (
                ts,
                host_name,
                name,
                url,
                1 if ep.get("ok") else 0,
                ep.get("status_code"),
                lat,
                ep.get("error"),
            )
        )
    if not rows:
        return 0
    with get_connection(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO endpoint_checks (timestamp, host, name, url, ok, status_code, latency_ms, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    return len(rows)


def get_endpoint_checks(hours=24, db_path=DB_PATH, host=None, name=None, limit=50000):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    host_filter = _normalize_host_filter(host)
    query = """
        SELECT id, timestamp, host, name, url, ok, status_code, latency_ms, error
        FROM endpoint_checks
        WHERE timestamp >= ?
    """
    params = [cutoff]
    if host_filter is not None:
        query += " AND host = ?"
        params.append(host_filter)
    if name:
        query += " AND name = ?"
        params.append(str(name))
    query += " ORDER BY id ASC LIMIT ?"
    params.append(limit)
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        item["ok"] = bool(item["ok"])
        result.append(item)
    return result


def open_or_escalate_incident(host, metric, severity, summary, db_path=DB_PATH, timestamp=None, notes=None):
    """Open a new incident or escalate an active WARNING incident to CRITICAL.

    Returns `(incident_dict, action)` where action is 'opened', 'escalated', or 'existing'.
    """
    ts = _format_ts(timestamp)
    host_name = (host or "").strip() or default_host()
    sev = str(severity or "WARNING").upper()
    with get_connection(db_path) as conn:
        existing = conn.execute(
            """
            SELECT * FROM incidents
            WHERE host = ? AND metric = ? AND status IN ('open', 'acknowledged')
            ORDER BY id DESC LIMIT 1
            """,
            (host_name, str(metric)),
        ).fetchone()

        if existing is None:
            initial_notes = _append_note_text("", notes, ts) if notes else ""
            cur = conn.execute(
                """
                INSERT INTO incidents (host, metric, severity, status, opened_at, summary, notes)
                VALUES (?, ?, ?, 'open', ?, ?, ?)
                """,
                (host_name, str(metric), sev, ts, str(summary), initial_notes),
            )
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (cur.lastrowid,)).fetchone()
            conn.commit()
            return dict(row), "opened"

        old_sev = str(existing["severity"] or "WARNING").upper()
        if INCIDENT_SEVERITY_RANK.get(sev, 0) > INCIDENT_SEVERITY_RANK.get(old_sev, 0):
            updated_notes = _append_note_text(
                existing["notes"], f"Escalated from {old_sev} to {sev}: {summary}", ts
            )
            if notes:
                updated_notes = _append_note_text(updated_notes, notes, ts)
            conn.execute(
                """
                UPDATE incidents
                SET severity = ?, summary = ?, notes = ?
                WHERE id = ?
                """,
                (sev, str(summary), updated_notes, existing["id"]),
            )
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (existing["id"],)).fetchone()
            conn.commit()
            return dict(row), "escalated"

        return dict(existing), "existing"


def get_incident(incident_id, db_path=DB_PATH):
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (int(incident_id),)).fetchone()
    return dict(row) if row is not None else None


def acknowledge_incident(incident_id, notes=None, db_path=DB_PATH, timestamp=None):
    """Transition an incident to acknowledged. Returns None if not found."""
    ts = _format_ts(timestamp)
    with get_connection(db_path) as conn:
        existing = conn.execute("SELECT * FROM incidents WHERE id = ?", (int(incident_id),)).fetchone()
        if existing is None:
            return None
        if existing["status"] == "resolved":
            raise ValueError("Incident is already resolved.")
        ack_at = existing["acknowledged_at"] or ts
        updated_notes = _append_note_text(existing["notes"], notes, ts) if notes else (existing["notes"] or "")
        conn.execute(
            """
            UPDATE incidents
            SET status = 'acknowledged', acknowledged_at = ?, notes = ?
            WHERE id = ?
            """,
            (ack_at, updated_notes, int(incident_id)),
        )
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (int(incident_id),)).fetchone()
        conn.commit()
    return dict(row)


def resolve_incident(incident_id, notes=None, db_path=DB_PATH, timestamp=None):
    """Transition an incident to resolved. Returns None if not found."""
    ts = _format_ts(timestamp)
    with get_connection(db_path) as conn:
        existing = conn.execute("SELECT * FROM incidents WHERE id = ?", (int(incident_id),)).fetchone()
        if existing is None:
            return None
        res_at = existing["resolved_at"] or ts
        updated_notes = _append_note_text(existing["notes"], notes, ts) if notes else (existing["notes"] or "")
        conn.execute(
            """
            UPDATE incidents
            SET status = 'resolved', resolved_at = ?, notes = ?
            WHERE id = ?
            """,
            (res_at, updated_notes, int(incident_id)),
        )
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (int(incident_id),)).fetchone()
        conn.commit()
    return dict(row)


def resolve_active_incident(host, metric, notes=None, db_path=DB_PATH, timestamp=None):
    """Auto-resolve active (open or acknowledged) incident(s) for (host, metric)."""
    ts = _format_ts(timestamp)
    host_name = (host or "").strip() or default_host()
    resolved = []
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM incidents
            WHERE host = ? AND metric = ? AND status IN ('open', 'acknowledged')
            ORDER BY id ASC
            """,
            (host_name, str(metric)),
        ).fetchall()
        for row in rows:
            updated_notes = _append_note_text(
                row["notes"], notes or "Auto-resolved on RECOVERED.", ts
            )
            conn.execute(
                """
                UPDATE incidents
                SET status = 'resolved', resolved_at = ?, notes = ?
                WHERE id = ?
                """,
                (ts, updated_notes, row["id"]),
            )
            updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (row["id"],)).fetchone()
            resolved.append(dict(updated))
        if rows:
            conn.commit()
    return resolved


def append_incident_note(incident_id, note, db_path=DB_PATH, timestamp=None):
    """Atomically append a line of text to an incident's notes field."""
    addition = str(note or "").strip()
    if not addition:
        return get_incident(incident_id, db_path=db_path)
    ts = _format_ts(timestamp)
    entry = addition if addition.startswith("[") else f"[{ts}] {addition}"
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE incidents
            SET notes = CASE
                WHEN notes IS NULL OR TRIM(notes) = '' THEN ?
                ELSE RTRIM(notes) || char(10) || ?
            END
            WHERE id = ?
            """,
            (entry, entry, int(incident_id)),
        )
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (int(incident_id),)).fetchone()
        conn.commit()
    return dict(row)


def get_incidents(status=None, hours=None, host=None, limit=200, db_path=DB_PATH, include_active=True):
    """Return incidents ordered with open/acknowledged first, then newest."""
    host_filter = _normalize_host_filter(host)
    clauses = []
    params = []

    status_filter = None
    if status is not None and str(status).strip().lower() not in ("", "all"):
        status_filter = str(status).strip().lower()
        clauses.append("status = ?")
        params.append(status_filter)

    if hours is not None and int(hours) > 0:
        cutoff = (datetime.now() - timedelta(hours=int(hours))).strftime("%Y-%m-%d %H:%M:%S")
        if include_active and status_filter != "resolved":
            clauses.append("(opened_at >= ? OR COALESCE(resolved_at, '') >= ? OR status IN ('open', 'acknowledged'))")
            params.extend([cutoff, cutoff])
        else:
            clauses.append("(opened_at >= ? OR COALESCE(resolved_at, '') >= ?)")
            params.extend([cutoff, cutoff])

    if host_filter is not None:
        clauses.append("host = ?")
        params.append(host_filter)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT * FROM incidents
        {where_sql}
        ORDER BY
            CASE status
                WHEN 'open' THEN 0
                WHEN 'acknowledged' THEN 1
                ELSE 2
            END,
            id DESC
        LIMIT ?
    """
    params.append(int(limit))
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def compute_slo(hours=24, host=None, db_path=DB_PATH):
    """Compute per-endpoint uptime %, P50/P95 latency (ms), and incident MTTR over `hours`."""
    lookback = max(1, int(hours))
    cutoff = (datetime.now() - timedelta(hours=lookback)).strftime("%Y-%m-%d %H:%M:%S")
    host_filter = _normalize_host_filter(host)

    ep_query = """
        SELECT timestamp, host, name, url, ok, status_code, latency_ms, error
        FROM endpoint_checks
        WHERE timestamp >= ?
    """
    ep_params = [cutoff]
    if host_filter is not None:
        ep_query += " AND host = ?"
        ep_params.append(host_filter)
    ep_query += " ORDER BY id ASC"

    inc_query = """
        SELECT status, opened_at, resolved_at
        FROM incidents
        WHERE (opened_at >= ? OR COALESCE(resolved_at, '') >= ? OR status IN ('open', 'acknowledged'))
    """
    inc_params = [cutoff, cutoff]
    if host_filter is not None:
        inc_query += " AND host = ?"
        inc_params.append(host_filter)

    with get_connection(db_path) as conn:
        ep_rows = conn.execute(ep_query, ep_params).fetchall()
        inc_rows = conn.execute(inc_query, inc_params).fetchall()

    grouped = {}
    all_latencies = []
    total_checks = 0
    ok_checks = 0

    for row in ep_rows:
        key = (row["host"], row["name"], row["url"])
        bucket = grouped.get(key)
        if bucket is None:
            bucket = {
                "host": row["host"],
                "name": row["name"],
                "url": row["url"],
                "total_checks": 0,
                "ok_checks": 0,
                "failed_checks": 0,
                "latencies": [],
                "last_ok": False,
                "last_status_code": None,
                "last_latency_ms": None,
                "last_checked_at": None,
                "last_error": None,
            }
            grouped[key] = bucket

        is_ok = bool(row["ok"])
        total_checks += 1
        bucket["total_checks"] += 1
        if is_ok:
            ok_checks += 1
            bucket["ok_checks"] += 1
        else:
            bucket["failed_checks"] += 1

        lat = row["latency_ms"]
        if lat is not None and math.isfinite(float(lat)):
            lat_f = float(lat)
            bucket["latencies"].append(lat_f)
            all_latencies.append(lat_f)

        bucket["last_ok"] = is_ok
        bucket["last_status_code"] = row["status_code"]
        bucket["last_latency_ms"] = round(float(lat), 2) if lat is not None and math.isfinite(float(lat)) else None
        bucket["last_checked_at"] = row["timestamp"]
        bucket["last_error"] = row["error"]

    endpoints_slo = []
    for key in sorted(grouped.keys()):
        b = grouped[key]
        lats = sorted(b["latencies"])
        total_ep = b["total_checks"]
        uptime_pct = round((b["ok_checks"] / total_ep) * 100.0, 2) if total_ep else None
        avg_lat = round(sum(lats) / len(lats), 2) if lats else None
        endpoints_slo.append(
            {
                "host": b["host"],
                "name": b["name"],
                "url": b["url"],
                "total_checks": total_ep,
                "ok_checks": b["ok_checks"],
                "failed_checks": b["failed_checks"],
                "uptime_percent": uptime_pct,
                "p50_latency_ms": _percentile(lats, 0.50),
                "p95_latency_ms": _percentile(lats, 0.95),
                "avg_latency_ms": avg_lat,
                "last_ok": b["last_ok"],
                "last_status_code": b["last_status_code"],
                "last_latency_ms": b["last_latency_ms"],
                "last_checked_at": b["last_checked_at"],
                "last_error": b["last_error"],
            }
        )

    all_latencies.sort()
    overall_uptime = round((ok_checks / total_checks) * 100.0, 2) if total_checks else None
    overall_avg_lat = round(sum(all_latencies) / len(all_latencies), 2) if all_latencies else None

    open_count = 0
    ack_count = 0
    resolved_count = 0
    resolve_durations = []

    for inc in inc_rows:
        st = inc["status"]
        if st == "open":
            open_count += 1
        elif st == "acknowledged":
            ack_count += 1
        elif st == "resolved":
            resolved_at_str = inc["resolved_at"] or ""
            if resolved_at_str >= cutoff:
                resolved_count += 1
                opened_dt = _parse_ts(inc["opened_at"])
                resolved_dt = _parse_ts(resolved_at_str)
                if opened_dt is not None and resolved_dt is not None:
                    delta = (resolved_dt - opened_dt).total_seconds()
                    if delta >= 0:
                        resolve_durations.append(delta)

    mttr_seconds = round(sum(resolve_durations) / len(resolve_durations), 2) if resolve_durations else None
    mttr_minutes = round(mttr_seconds / 60.0, 2) if mttr_seconds is not None else None

    return {
        "hours": lookback,
        "host": host_filter or "all",
        "overall_uptime_percent": overall_uptime,
        "total_checks": total_checks,
        "ok_checks": ok_checks,
        "failed_checks": total_checks - ok_checks,
        "overall_p50_latency_ms": _percentile(all_latencies, 0.50),
        "overall_p95_latency_ms": _percentile(all_latencies, 0.95),
        "overall_avg_latency_ms": overall_avg_lat,
        "mttr_seconds": mttr_seconds,
        "mttr_minutes": mttr_minutes,
        "open_incidents": open_count,
        "acknowledged_incidents": ack_count,
        "resolved_incidents": resolved_count,
        "total_incidents": open_count + ack_count + resolved_count,
        "endpoints": endpoints_slo,
    }


def log_audit_event(action, actor="system", target="", detail="", db_path=DB_PATH, timestamp=None):
    """Persist an operator or system audit log entry."""
    ts = _format_ts(timestamp)
    actor_str = str(actor or "system").strip() or "system"
    action_str = str(action or "").strip()
    target_str = str(target or "").strip()
    detail_str = str(detail or "").strip()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO audit_log (timestamp, actor, action, target, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ts, actor_str, action_str, target_str, detail_str),
        )
        conn.commit()
        return cur.lastrowid


def get_audit_log(limit=50, hours=None, action=None, db_path=DB_PATH):
    """Return recent audit log entries ordered newest first."""
    clauses = []
    params = []
    if hours is not None and int(hours) > 0:
        cutoff = (datetime.now() - timedelta(hours=int(hours))).strftime("%Y-%m-%d %H:%M:%S")
        clauses.append("timestamp >= ?")
        params.append(cutoff)
    if action is not None and str(action).strip():
        clauses.append("action = ?")
        params.append(str(action).strip())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT id, timestamp, actor, action, target, detail
        FROM audit_log
        {where_sql}
        ORDER BY id DESC
        LIMIT ?
    """
    params.append(max(1, min(1000, int(limit))))
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def rollup_hourly_metrics(db_path=DB_PATH):
    """Aggregate raw health_checks into health_checks_hourly idempotently."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO health_checks_hourly (
                hour_bucket, host, samples,
                avg_cpu, max_cpu,
                avg_memory, max_memory,
                avg_disk, max_disk
            )
            SELECT
                substr(timestamp, 1, 13) || ':00:00' AS hour_bucket,
                host,
                COUNT(*) AS samples,
                ROUND(AVG(cpu), 2) AS avg_cpu,
                ROUND(MAX(cpu), 2) AS max_cpu,
                ROUND(AVG(memory), 2) AS avg_memory,
                ROUND(MAX(memory), 2) AS max_memory,
                ROUND(AVG(disk), 2) AS avg_disk,
                ROUND(MAX(disk), 2) AS max_disk
            FROM health_checks
            WHERE length(timestamp) >= 13
            GROUP BY hour_bucket, host
            ON CONFLICT(hour_bucket, host) DO UPDATE SET
                samples    = excluded.samples,
                avg_cpu    = excluded.avg_cpu,
                max_cpu    = excluded.max_cpu,
                avg_memory = excluded.avg_memory,
                max_memory = excluded.max_memory,
                avg_disk   = excluded.avg_disk,
                max_disk   = excluded.max_disk
            """
        )
        conn.commit()
        upserted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
    return upserted


def backup_db(output_path, db_path=DB_PATH):
    """Create a safe online backup using sqlite3.Connection.backup() (WAL-safe)."""
    source = Path(db_path)
    if not source.exists():
        raise FileNotFoundError(f"Source database not found: {source}")
    target = Path(output_path)
    if target.resolve() == source.resolve():
        raise ValueError("Backup output path must differ from the source database path.")
    target.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(str(source), timeout=10)
    try:
        dst_conn = sqlite3.connect(str(target), timeout=10)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()
    return target.resolve()


def purge_old_records(days=RETENTION_DAYS, db_path=DB_PATH):
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    cutoff_hour = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:00:00")
    with get_connection(db_path) as conn:
        cur = conn.execute("DELETE FROM health_checks WHERE timestamp < ?", (cutoff,))
        alert_cur = conn.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
        ep_cur = conn.execute("DELETE FROM endpoint_checks WHERE timestamp < ?", (cutoff,))
        inc_cur = conn.execute(
            "DELETE FROM incidents WHERE status = 'resolved' AND COALESCE(resolved_at, opened_at) < ?",
            (cutoff,),
        )
        audit_cur = conn.execute("DELETE FROM audit_log WHERE timestamp < ?", (cutoff,))
        hourly_cur = conn.execute("DELETE FROM health_checks_hourly WHERE hour_bucket < ?", (cutoff_hour,))
        conn.commit()
        deleted = (
            cur.rowcount
            + alert_cur.rowcount
            + ep_cur.rowcount
            + inc_cur.rowcount
            + audit_cur.rowcount
            + hourly_cur.rowcount
        )
    rollup_hourly_metrics(db_path=db_path)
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
            UNION
            SELECT DISTINCT host FROM endpoint_checks
            UNION
            SELECT DISTINCT host FROM incidents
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
    host_filter = _normalize_host_filter(host)
    if int(hours) > 48:
        cutoff_hour = (datetime.now() - timedelta(hours=int(hours))).strftime("%Y-%m-%d %H:00:00")
        rollup_query = """
            SELECT
                hour_bucket AS timestamp,
                host,
                avg_cpu     AS cpu,
                avg_memory  AS memory,
                avg_disk    AS disk,
                max_cpu,
                max_memory,
                max_disk,
                samples,
                0.0 AS net_sent_kbps,
                0.0 AS net_recv_kbps,
                0.0 AS disk_read_kbps,
                0.0 AS disk_write_kbps
            FROM health_checks_hourly
            WHERE hour_bucket >= ?
        """
        r_params = [cutoff_hour]
        if host_filter is not None:
            rollup_query += " AND host = ?"
            r_params.append(host_filter)
        rollup_query += " ORDER BY hour_bucket DESC, host DESC LIMIT ?"
        r_params.append(limit)
        with get_connection(db_path) as conn:
            rollup_rows = conn.execute(rollup_query, r_params).fetchall()
        if rollup_rows:
            result = []
            for r in reversed(rollup_rows):
                item = dict(r)
                item["resolution"] = "hourly"
                result.append(item)
            return result

    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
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
