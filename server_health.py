"""Python Server Health Monitor v7.0 ("Complete Modular Observability Platform").

Real-time observability & incident automation tool featuring:
- Live rich terminal dashboard (CPU, Memory, multi-drive Disk, I/O rates, Top Processes, HTTP & synthetic probes)
- Modular zero-dependency Web Dashboard & Central Collector (--web, --with-web, or --server)
  serving static/index.html, static/styles.css, and static/app.js with ETag caching and
  path-traversal protection, SSE streaming, multi-host status strip, Custom Metrics card,
  Log Watcher panel, Listening Ports, Top Processes live filter, live Thresholds modal,
  Incident Lifecycle panel (Ack/Resolve), Service SLA & Uptime bar (P50/P95 latency, MTTR),
  Capacity & Drift Forecast card, Quick Silence (15m/1h), collapsible Audit Log,
  optional HTTP Basic Auth, Resources/Throughput chart toggle, Dark/Light theme,
  keyboard shortcuts, OpenAPI 3.0 spec (/api/openapi.json), Executive Reports (HTML/MD/JSON),
  /healthz, request limits, and rate limiting
- Opt-in custom metric plugins (plugins.py + plugins/) with fault & timeout isolation
- Incremental local log watcher with regex alerting and rotation/truncation reset (log_watcher.py)
- Scheduled executive digest reports with keep_last pruning and optional alert dispatch
- OS service generator CLI (--generate-service {systemd,windows-task})
- Synthetic TCP, DNS, and TLS certificate expiration probes (stdlib socket/ssl)
- Pure-Python linear regression capacity forecasting (disk ETA, memory drift, CPU trend)
- Multi-host Agent mode (--agent --server-url <url>) pushing bearer-authenticated snapshots
- Rolling Z-score anomaly detection on CPU, Memory, and HTTP latency
- Automatic config.yaml hot-reload on mtime change without restarting
- SQLite history, hourly rollups (>48h charts), endpoint_checks, incidents, and audit_log (WAL, 30d retention)
- Safe online SQLite backup CLI (--backup <output.db>)
- Async webhook & SMTP email alerting with cooldowns, silence windows, severity routing, retries
- Opt-in safe remediation engine (disabled & dry_run by default, allowlisted diagnostics/webhooks)

Usage:
    python server_health.py                                        # live terminal dashboard
    python server_health.py --web                                  # headless collector + web dashboard
    python server_health.py --server --host 0.0.0.0 --port 8080    # central multi-host collector
    python server_health.py --agent --server-url http://host:8080  # push metrics to central collector
    python server_health.py --with-web                             # terminal + web dashboard together
    python server_health.py --once                                 # run a single check and exit
    python server_health.py --summary --hours 72
    python server_health.py --export metrics.csv --hours 24
    python server_health.py --report html --hours 24 --out report.html
    python server_health.py --backup backup_health.db
    python server_health.py --generate-service systemd --out server-health.service
    python server_health.py --generate-service windows-task --out register_task.ps1
"""
import argparse
import logging
import logging.handlers
import math
import os
import socket
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

import requests
import yaml
from rich.live import Live

import alerting
import dashboard
import database
import log_watcher
import plugins
import probes
import remediation
import reporting
import service_install
import telemetry
import web_dashboard

PROJECT_DIR = Path(__file__).parent
CONFIG_PATH = PROJECT_DIR / "config.yaml"
REPORT_PATH = PROJECT_DIR / "server_health_report.txt"
LOG_PATH = PROJECT_DIR / "server_health.log"
THRESHOLD_KEYS = (
    "cpu_limit",
    "cpu_critical",
    "memory_limit",
    "memory_critical",
    "disk_limit",
    "disk_critical",
)
THRESHOLD_PAIRS = (
    ("cpu_limit", "cpu_critical", "CPU"),
    ("memory_limit", "memory_critical", "Memory"),
    ("disk_limit", "disk_critical", "Disk"),
)

logger = logging.getLogger("server_health")


def setup_logging(console_output=False):
    handlers = [
        logging.handlers.RotatingFileHandler(
            LOG_PATH, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        ),
    ]
    if console_output:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def _validate_config(data):
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError("Configuration root must be a YAML mapping.")
    if "interval_seconds" in data:
        interval = data["interval_seconds"]
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval <= 0:
            raise ValueError("'interval_seconds' must be a positive number.")
    for key in ("cpu_limit", "memory_limit", "disk_limit", "cpu_critical", "memory_critical", "disk_critical"):
        if key in data:
            val = data[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"'{key}' must be numeric.")
    for dict_key in ("alerts", "anomaly", "health_check", "remediation", "rate_limits", "web_auth", "plugins", "scheduled_reports"):
        if dict_key in data and data[dict_key] is not None and not isinstance(data[dict_key], dict):
            raise ValueError(f"'{dict_key}' must be a mapping.")
    for list_key in ("health_checks", "silences", "probes", "log_watches"):
        if list_key in data and data[list_key] is not None and not isinstance(data[list_key], list):
            raise ValueError(f"'{list_key}' must be a list.")
    return data


def load_config(config_path=CONFIG_PATH):
    with open(config_path, "r", encoding="utf-8") as f:
        return _validate_config(yaml.safe_load(f))


def update_config_thresholds(config_path, updates):
    """Validate and atomically persist warning/critical threshold updates to config.yaml."""
    if not isinstance(updates, dict) or not updates:
        raise ValueError("Request body must be a non-empty JSON object with threshold fields.")

    unknown = sorted(set(updates.keys()) - set(THRESHOLD_KEYS))
    if unknown:
        raise ValueError(f"Unsupported threshold key(s): {', '.join(unknown)}.")

    path = Path(config_path)
    current = load_config(path) if path.exists() else {}
    merged = dict(current)

    parsed_updates = {}
    for key, raw_val in updates.items():
        if isinstance(raw_val, bool):
            raise ValueError(f"'{key}' must be a finite number.")
        try:
            num = float(raw_val)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"'{key}' must be a finite number.") from exc
        if not math.isfinite(num):
            raise ValueError(f"'{key}' must be a finite number.")
        if num == int(num):
            num = int(num)
        parsed_updates[key] = num
        merged[key] = num

    for warn_key, crit_key, label in THRESHOLD_PAIRS:
        warn_val = float(merged.get(warn_key, 80))
        crit_val = float(merged.get(crit_key, 90))
        if not (0 < warn_val < crit_val <= 100):
            raise ValueError(
                f"{label} thresholds must satisfy 0 < {warn_key} ({warn_val}) < {crit_key} ({crit_val}) <= 100."
            )

    _validate_config(merged)
    yaml_text = yaml.safe_dump(merged, sort_keys=False, allow_unicode=True)

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(yaml_text)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(str(tmp_path), str(path))
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    return {k: merged[k] for k in THRESHOLD_KEYS if k in merged}


class ConfigReloader:
    """Watches config.yaml mtime and safely hot-reloads valid updates without crashing."""

    def __init__(self, config_path=CONFIG_PATH):
        self.config_path = Path(config_path)
        self._mtime_ns = None
        self._config = {}
        self._load_initial()

    @property
    def config(self):
        return self._config

    def _load_initial(self):
        self._mtime_ns = self.config_path.stat().st_mtime_ns
        self._config = load_config(self.config_path)

    def check_and_reload(self, force=False):
        """Return (reloaded: bool, config: dict). Keeps previous config on invalid YAML."""
        try:
            current_mtime = self.config_path.stat().st_mtime_ns
        except OSError as exc:
            logger.warning("Cannot stat config file %s: %s; keeping previous config", self.config_path, exc)
            return False, self._config

        if not force and current_mtime == self._mtime_ns:
            return False, self._config

        try:
            new_config = load_config(self.config_path)
        except (OSError, yaml.YAMLError, ValueError) as exc:
            logger.error(
                "Invalid config update in %s (%s); keeping previous valid configuration",
                self.config_path,
                exc,
            )
            # Record seen mtime so we do not spam logs every loop tick until the file changes again.
            self._mtime_ns = current_mtime
            return False, self._config

        self._mtime_ns = current_mtime
        self._config = new_config
        logger.info("Hot-reloaded configuration from %s", self.config_path)
        return True, self._config


def resolve_api_token(config, cli_token=None):
    if cli_token is not None and str(cli_token).strip():
        return str(cli_token).strip()
    env_token = os.environ.get("HEALTH_API_TOKEN")
    if env_token is not None and env_token.strip():
        return env_token.strip()
    cfg_token = (config or {}).get("api_token")
    if cfg_token is not None and str(cfg_token).strip():
        return str(cfg_token).strip()
    return ""


def resolve_web_auth(config):
    auth_cfg = (config or {}).get("web_auth") or {}
    enabled = bool(auth_cfg.get("enabled", False))
    username = str(auth_cfg.get("username") or "admin").strip() or "admin"
    env_password = os.environ.get("HEALTH_WEB_PASSWORD")
    if env_password is not None and env_password != "":
        password = env_password
    else:
        password = str(auth_cfg.get("password") or "")
    return {"enabled": enabled, "username": username, "password": password}


def normalize_ingest_url(server_url):
    cleaned = str(server_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("Server URL must not be empty.")
    if cleaned.endswith("/api/ingest"):
        return cleaned
    return f"{cleaned}/api/ingest"


def push_snapshot(server_url, snapshot, api_token=None, timeout=5):
    """Push a telemetry snapshot to a central collector's POST /api/ingest endpoint."""
    ingest_url = normalize_ingest_url(server_url)
    headers = {"Content-Type": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    try:
        resp = requests.post(ingest_url, json=snapshot, headers=headers, timeout=timeout)
        if 200 <= resp.status_code < 300:
            return True, resp.status_code
        return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
    except requests.RequestException as exc:
        return False, f"{exc.__class__.__name__}: {exc}"


def build_anomaly_detector(config):
    anom_cfg = (config or {}).get("anomaly") or {}
    return telemetry.AnomalyDetector(
        window_size=anom_cfg.get("window_size", 30),
        z_threshold=anom_cfg.get("z_threshold", 3.0),
        min_samples=anom_cfg.get("min_samples", 10),
        min_std_percent=anom_cfg.get("min_std_percent", 1.0),
        min_std_latency_ms=anom_cfg.get("min_std_latency_ms", 5.0),
        enabled=anom_cfg.get("enabled", True),
    )


def _apply_hot_reload(
    new_config,
    shared_state,
    manager,
    detector,
    dash=None,
    remediation_engine=None,
    plugin_manager=None,
    watcher=None,
    report_runner=None,
):
    interval = max(0.5, float(new_config.get("interval_seconds", 5)))
    shared_state.set_stale_after(3 * interval)

    alert_cfg = new_config.get("alerts") or {}
    manager.reconfigure(
        webhooks=alert_cfg.get("webhooks", []),
        consecutive_threshold=alert_cfg.get("consecutive_checks", 3),
        timeout=alert_cfg.get("timeout_seconds", 5),
        enabled=alert_cfg.get("enabled", True),
        send_recovery=alert_cfg.get("send_recovery", True),
        max_retries=alert_cfg.get("max_retries", 2),
        cooldown_seconds=alert_cfg.get("cooldown_seconds", 300),
        silences=new_config.get("silences") or [],
    )

    anom_cfg = new_config.get("anomaly") or {}
    detector.reconfigure(
        window_size=anom_cfg.get("window_size", 30),
        z_threshold=anom_cfg.get("z_threshold", 3.0),
        min_samples=anom_cfg.get("min_samples", 10),
        min_std_percent=anom_cfg.get("min_std_percent", 1.0),
        min_std_latency_ms=anom_cfg.get("min_std_latency_ms", 5.0),
        enabled=anom_cfg.get("enabled", True),
    )

    if remediation_engine is not None:
        rem_cfg = new_config.get("remediation") or {}
        remediation_engine.reconfigure(
            enabled=rem_cfg.get("enabled", False),
            dry_run=rem_cfg.get("dry_run", True),
            rules=rem_cfg.get("rules") or [],
            default_cooldown_seconds=rem_cfg.get("default_cooldown_seconds", 300),
            timeout_seconds=rem_cfg.get("timeout_seconds", 5),
            allowlisted_urls=rem_cfg.get("allowlisted_urls"),
        )

    if plugin_manager is not None:
        p_cfg = new_config.get("plugins") or {}
        raw_dir = p_cfg.get("directory") or "plugins"
        p_dir = Path(raw_dir)
        if not p_dir.is_absolute():
            p_dir = plugin_manager.base_dir / p_dir
        plugin_manager.reconfigure(
            enabled=p_cfg.get("enabled", False),
            allowlist=p_cfg.get("allowlist") or [],
            plugins_dir=p_dir,
            timeout_seconds=p_cfg.get("timeout_seconds", plugins.DEFAULT_PLUGIN_TIMEOUT_SECONDS),
        )

    if watcher is not None:
        watcher.reconfigure(new_config.get("log_watches") or [])

    if report_runner is not None:
        sr_cfg = new_config.get("scheduled_reports") or {}
        report_runner.reconfigure(
            enabled=sr_cfg.get("enabled", False),
            interval_hours=sr_cfg.get("interval_hours", 24),
            fmt=sr_cfg.get("format", "html"),
            output_dir=sr_cfg.get("output_dir", "reports"),
            keep_last=sr_cfg.get("keep_last", 14),
            notify=sr_cfg.get("notify", False),
            disk_critical=float(new_config.get("disk_critical", 90.0)),
        )

    if dash is not None:
        dash.add_event(f"Config reloaded (interval {interval}s)", style="cyan")
    return interval


def collect_metrics(config):
    return telemetry.collect_core_metrics(config)


def _get_health_check_targets(config):
    targets = []
    single = config.get("health_check")
    if isinstance(single, dict) and single.get("enabled") and single.get("url"):
        targets.append(
            {
                "name": single.get("name", "HTTP Service"),
                "url": single["url"],
                "timeout_seconds": single.get("timeout_seconds", 5),
            }
        )
    for idx, item in enumerate(config.get("health_checks") or [], start=1):
        if isinstance(item, dict) and item.get("enabled", True) and item.get("url"):
            targets.append(
                {
                    "name": item.get("name", f"Service {idx}"),
                    "url": item["url"],
                    "timeout_seconds": item.get("timeout_seconds", 5),
                }
            )
    return targets


def check_endpoints(config):
    results = []
    for target in _get_health_check_targets(config):
        start = time.perf_counter()
        try:
            resp = requests.get(target["url"], timeout=target["timeout_seconds"])
            latency_ms = (time.perf_counter() - start) * 1000.0
            ok = 200 <= resp.status_code < 400
            results.append(
                {
                    "name": target["name"],
                    "url": target["url"],
                    "ok": ok,
                    "status_code": resp.status_code,
                    "latency_ms": latency_ms,
                    "error": None if ok else f"HTTP {resp.status_code}",
                }
            )
        except requests.RequestException as exc:
            latency_ms = (time.perf_counter() - start) * 1000.0
            results.append(
                {
                    "name": target["name"],
                    "url": target["url"],
                    "ok": False,
                    "status_code": None,
                    "latency_ms": latency_ms,
                    "error": exc.__class__.__name__,
                }
            )
    return results


def collect_snapshot(config, io_tracker, hostname=None, plugin_manager=None):
    sys_info = telemetry.collect_system_info(hostname=hostname)
    metrics = collect_metrics(config)
    endpoints = check_endpoints(config)
    probe_results = probes.run_probes(config)
    custom_metrics = plugin_manager.collect(config) if plugin_manager is not None else []
    io_rates = io_tracker.sample()
    disks = telemetry.collect_all_disks(config)
    processes = telemetry.collect_top_processes(limit=10)
    return {
        "host": sys_info["hostname"],
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "system": sys_info,
        "metrics": metrics,
        "endpoints": endpoints,
        "probes": probe_results,
        "custom_metrics": custom_metrics,
        "io_rates": io_rates,
        "disks": disks,
        "processes": processes,
        "anomalies": [],
    }


def write_report(metrics, endpoints=None, io_rates=None, report_path=REPORT_PATH, host=None, probes_results=None):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    host_label = f" [{host}]" if host else ""
    lines = [f"\n[{timestamp}]{host_label} SYSTEM HEALTH"]
    for m in metrics:
        status = dashboard.status_for(m["usage"], m["warning"], m["critical"])
        lines.append(f"{m['name']}: {m['usage']:.1f}% - {status}")
    if io_rates:
        lines.append(
            f"Net I/O: UP {io_rates['net_sent_kbps']:.1f} KB/s | DOWN {io_rates['net_recv_kbps']:.1f} KB/s"
        )
        lines.append(
            f"Disk I/O: R {io_rates['disk_read_kbps']:.1f} KB/s | W {io_rates['disk_write_kbps']:.1f} KB/s"
        )
    for ep in endpoints or []:
        if ep["ok"]:
            lines.append(f"HTTP {ep['name']}: UP ({ep['status_code']}, {ep['latency_ms']:.0f}ms)")
        else:
            lines.append(f"HTTP {ep['name']}: DOWN ({ep.get('error') or ep.get('status_code')})")
    for pr in probes_results or []:
        p_type = str(pr.get("type") or "probe").upper()
        sev = str(pr.get("severity") or ("OK" if pr.get("ok") else "CRITICAL")).upper()
        lat = f"{pr['latency_ms']:.0f}ms" if pr.get("latency_ms") is not None else "-"
        if p_type == "TLS" and pr.get("days_remaining") is not None:
            lines.append(f"PROBE {p_type} {pr['name']}: {sev} ({pr['days_remaining']:.1f}d left, {lat})")
        elif p_type == "DNS" and pr.get("ok"):
            lines.append(f"PROBE {p_type} {pr['name']}: UP ({pr.get('ip_count', 0)} IP, {lat})")
        elif pr.get("ok"):
            lines.append(f"PROBE {p_type} {pr['name']}: UP ({lat})")
        else:
            lines.append(f"PROBE {p_type} {pr['name']}: DOWN ({pr.get('error') or 'failed'})")
    lines.append("-" * 35)
    with open(report_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def print_summary(hours=24, host=None):
    database.init_db()
    summary = database.get_summary(hours=hours, host=host)
    if not summary or not summary.get("samples"):
        print(f"No health data recorded in the last {hours} hours.")
        return
    scope = f"host={host}" if host else "all hosts"
    print(f"=== Health Summary (last {hours} hours, {scope}) ===")
    print(f"Samples taken : {summary['samples']}")
    print(f"CPU    peak / avg : {summary['peak_cpu']:.1f}% / {summary['avg_cpu']:.1f}%")
    print(f"Memory peak / avg : {summary['peak_memory']:.1f}% / {summary['avg_memory']:.1f}%")
    print(f"Disk   peak / avg : {summary['peak_disk']:.1f}% / {summary['avg_disk']:.1f}%")

    recent_alerts = database.get_recent_alerts(hours=hours, limit=10, host=host)
    if recent_alerts:
        print(f"\nRecent Alerts ({len(recent_alerts)} shown):")
        for alert in recent_alerts:
            host_tag = f"[{alert['host']}] " if alert.get("host") else ""
            print(f"  [{alert['timestamp']}] {host_tag}[{alert['severity']}] {alert['message']}")


def export_csv_file(output_path, hours=24, host=None):
    database.init_db()
    rows = database.get_history(hours=hours, limit=100000, host=host)
    csv_text = web_dashboard.build_csv_export(rows)
    target = Path(output_path)
    target.write_text(csv_text, encoding="utf-8")
    print(f"Exported {len(rows)} sample(s) from the last {hours}h to {target.resolve()}")


def generate_report_file(fmt, output_path=None, hours=24, host=None, db_path=None, disk_critical=90.0):
    target_db = db_path or database.DB_PATH
    database.init_db(db_path=target_db)
    content, _content_type, _ext = reporting.generate_report(
        fmt=fmt, hours=hours, host=host, db_path=target_db, disk_critical=disk_critical
    )
    if output_path:
        target = Path(output_path)
        target.write_text(content, encoding="utf-8")
        print(f"Generated {fmt.upper()} report for the last {hours}h at {target.resolve()}")
    else:
        print(content, end="" if content.endswith("\n") else "\n")


def backup_db_file(output_path, db_path=None):
    target_db = db_path or database.DB_PATH
    dest = database.backup_db(output_path, db_path=target_db)
    size_bytes = dest.stat().st_size
    print(f"Backup created safely from {Path(target_db).resolve()} to {dest} ({size_bytes} bytes)")
    return dest


def _persist_snapshot(snapshot, host=None, db_path=None):
    target_db = db_path or database.DB_PATH
    host_name = host or snapshot.get("host") or database.default_host()
    metrics = snapshot["metrics"]
    io_rates = snapshot["io_rates"]
    cpu = next(m["usage"] for m in metrics if m["name"] == "CPU")
    mem = next(m["usage"] for m in metrics if m["name"] == "Memory")
    disk = next(m["usage"] for m in metrics if m["name"] == "Disk")
    database.log_health_check(
        cpu,
        mem,
        disk,
        db_path=target_db,
        net_sent_kbps=io_rates["net_sent_kbps"],
        net_recv_kbps=io_rates["net_recv_kbps"],
        disk_read_kbps=io_rates["disk_read_kbps"],
        disk_write_kbps=io_rates["disk_write_kbps"],
        host=host_name,
    )
    combined_checks = list(snapshot.get("endpoints") or []) + list(snapshot.get("probes") or [])
    database.log_endpoint_checks(
        combined_checks,
        db_path=target_db,
        timestamp=snapshot.get("timestamp"),
        host=host_name,
    )
    write_report(
        metrics,
        snapshot["endpoints"],
        io_rates=io_rates,
        host=host_name,
        probes_results=snapshot.get("probes"),
    )


def _process_alerts(
    metrics,
    endpoints,
    manager,
    dash=None,
    host=None,
    anomalies=None,
    alert_on_anomaly=True,
    db_path=None,
    remediation_engine=None,
    probes=None,
    custom_metrics=None,
    log_alerts=None,
):
    target_db = db_path or database.DB_PATH
    host_name = host or database.default_host()
    host_prefix = f"[{host}] " if host else ""

    for m in metrics:
        warning = m.get("warning", 100)
        critical = m.get("critical", 100)
        severity = dashboard.status_for(m["usage"], warning, critical)
        state = manager.update(m["name"], severity, host=host_name)
        threshold = critical if severity == "CRITICAL" else warning
        if state in ("alert", "escalated"):
            prefix = "ESCALATED" if state == "escalated" else "ALERT"
            msg = f"{prefix} [{severity}]: {m['name']} at {m['usage']:.1f}% (limit {threshold}%)"
            style = "bold red" if severity == "CRITICAL" else "yellow"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style=style)
            logger.warning("%s%s", host_prefix, msg)
            database.log_alert(
                m["name"], severity, msg, value=m["usage"], threshold=threshold, db_path=target_db, host=host_name
            )
            incident, inc_action = database.open_or_escalate_incident(
                host_name, m["name"], severity, msg, db_path=target_db
            )
            if remediation_engine is not None:
                remediation_engine.trigger_for_incident(
                    incident,
                    incident_action=inc_action,
                    value=m["usage"],
                    threshold=threshold,
                    db_path=target_db,
                )
            manager.dispatch(m["name"], m["usage"], threshold, severity=severity, host=host_name)
        elif state == "recovered":
            msg = f"RECOVERED: {m['name']} back to {m['usage']:.1f}%"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="green")
            logger.info("%s%s", host_prefix, msg)
            database.log_alert(
                m["name"], "RECOVERED", msg, value=m["usage"], threshold=warning, db_path=target_db, host=host_name
            )
            database.resolve_active_incident(
                host_name,
                m["name"],
                notes=f"Auto-resolved on RECOVERED ({m['usage']:.1f}%).",
                db_path=target_db,
            )
            manager.dispatch(m["name"], m["usage"], warning, severity="RECOVERED", host=host_name)

    for ep in endpoints:
        ep_key = f"HTTP:{ep['name']}"
        ep_severity = "OK" if ep.get("ok") else "CRITICAL"
        state = manager.update(ep_key, ep_severity, host=host_name)
        if state in ("alert", "escalated"):
            msg = f"ALERT [CRITICAL]: {ep['name']} ({ep.get('url', '')}) is DOWN ({ep.get('error')})"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="bold red")
            logger.warning("%s%s", host_prefix, msg)
            database.log_alert(ep_key, "CRITICAL", msg, db_path=target_db, host=host_name)
            incident, inc_action = database.open_or_escalate_incident(
                host_name, ep_key, "CRITICAL", msg, db_path=target_db
            )
            if remediation_engine is not None:
                remediation_engine.trigger_for_incident(
                    incident,
                    incident_action=inc_action,
                    value=0.0,
                    threshold=0.0,
                    db_path=target_db,
                )
            manager.dispatch(ep_key, 0.0, 0.0, severity="CRITICAL", custom_message=msg, host=host_name)
        elif state == "recovered":
            msg = f"RECOVERED: {ep['name']} ({ep.get('url', '')}) is back UP ({ep.get('status_code')})"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="green")
            logger.info("%s%s", host_prefix, msg)
            database.log_alert(ep_key, "RECOVERED", msg, db_path=target_db, host=host_name)
            database.resolve_active_incident(
                host_name,
                ep_key,
                notes=f"Auto-resolved on RECOVERED (HTTP {ep.get('status_code')}).",
                db_path=target_db,
            )
            manager.dispatch(ep_key, 100.0, 0.0, severity="RECOVERED", custom_message=msg, host=host_name)

    for probe in probes or []:
        p_type = str(probe.get("type") or "probe").upper()
        p_name = str(probe.get("name") or "probe")
        p_url = probe.get("url") or probe.get("target") or ""
        p_key = f"PROBE:{p_type}:{p_name}"
        p_severity = str(probe.get("severity") or ("OK" if probe.get("ok") else "CRITICAL")).upper()
        state = manager.update(p_key, p_severity, host=host_name)
        is_tls = p_type == "TLS"
        days_rem = probe.get("days_remaining")
        if is_tls and days_rem is not None:
            p_value = float(days_rem)
            p_threshold = float(probe.get("critical_days", 7) if p_severity == "CRITICAL" else probe.get("warn_days", 30))
        else:
            p_value = 0.0 if p_severity != "OK" else 100.0
            p_threshold = 0.0

        if state in ("alert", "escalated"):
            prefix = "ESCALATED" if state == "escalated" else "ALERT"
            detail = probe.get("error") or "probe check failed"
            if is_tls:
                msg = f"{prefix} [{p_severity}]: TLS probe '{p_name}' ({p_url}) {detail}"
            else:
                msg = f"{prefix} [{p_severity}]: {p_type} probe '{p_name}' ({p_url}) failed ({detail})"
            style = "bold red" if p_severity == "CRITICAL" else "yellow"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style=style)
            logger.warning("%s%s", host_prefix, msg)
            database.log_alert(
                p_key,
                p_severity,
                msg,
                value=p_value if (is_tls and days_rem is not None) else None,
                threshold=p_threshold if (is_tls and days_rem is not None) else None,
                db_path=target_db,
                host=host_name,
            )
            incident, inc_action = database.open_or_escalate_incident(
                host_name, p_key, p_severity, msg, db_path=target_db
            )
            if remediation_engine is not None:
                remediation_engine.trigger_for_incident(
                    incident,
                    incident_action=inc_action,
                    value=p_value,
                    threshold=p_threshold,
                    db_path=target_db,
                )
            manager.dispatch(p_key, p_value, p_threshold, severity=p_severity, custom_message=msg, host=host_name)
        elif state == "recovered":
            if is_tls and days_rem is not None:
                msg = f"RECOVERED: TLS probe '{p_name}' ({p_url}) healthy ({float(days_rem):.1f}d remaining)"
            elif p_type == "DNS":
                msg = f"RECOVERED: DNS probe '{p_name}' ({p_url}) resolved {probe.get('ip_count', 0)} IP(s)"
            else:
                msg = f"RECOVERED: {p_type} probe '{p_name}' ({p_url}) is back UP"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="green")
            logger.info("%s%s", host_prefix, msg)
            database.log_alert(
                p_key,
                "RECOVERED",
                msg,
                value=p_value if (is_tls and days_rem is not None) else None,
                threshold=p_threshold if (is_tls and days_rem is not None) else None,
                db_path=target_db,
                host=host_name,
            )
            database.resolve_active_incident(
                host_name,
                p_key,
                notes=f"Auto-resolved on RECOVERED ({msg}).",
                db_path=target_db,
            )
            manager.dispatch(p_key, p_value, p_threshold, severity="RECOVERED", custom_message=msg, host=host_name)

    for cm in custom_metrics or []:
        c_warn = cm.get("warning")
        c_crit = cm.get("critical")
        if c_warn is None and c_crit is None:
            continue
        c_name = str(cm.get("name") or "custom")
        c_key = f"CUSTOM:{c_name}"
        c_unit = f" {cm['unit']}" if cm.get("unit") else ""
        c_val = float(cm.get("value", 0.0))
        c_sev = plugins.evaluate_custom_metric_severity(cm)
        c_threshold = float(c_crit if c_sev == "CRITICAL" and c_crit is not None else (c_warn if c_warn is not None else (c_crit or 0.0)))
        state = manager.update(c_key, c_sev, host=host_name)
        if state in ("alert", "escalated"):
            prefix = "ESCALATED" if state == "escalated" else "ALERT"
            msg = f"{prefix} [{c_sev}]: Custom metric '{c_name}' at {c_val:.2f}{c_unit} (limit {c_threshold:g}{c_unit})"
            style = "bold red" if c_sev == "CRITICAL" else "yellow"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style=style)
            logger.warning("%s%s", host_prefix, msg)
            database.log_alert(
                c_key, c_sev, msg, value=c_val, threshold=c_threshold, db_path=target_db, host=host_name
            )
            incident, inc_action = database.open_or_escalate_incident(
                host_name, c_key, c_sev, msg, db_path=target_db
            )
            if remediation_engine is not None:
                remediation_engine.trigger_for_incident(
                    incident,
                    incident_action=inc_action,
                    value=c_val,
                    threshold=c_threshold,
                    db_path=target_db,
                )
            manager.dispatch(c_key, c_val, c_threshold, severity=c_sev, custom_message=msg, host=host_name)
        elif state == "recovered":
            msg = f"RECOVERED: Custom metric '{c_name}' back to {c_val:.2f}{c_unit}"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="green")
            logger.info("%s%s", host_prefix, msg)
            database.log_alert(
                c_key, "RECOVERED", msg, value=c_val, threshold=c_threshold, db_path=target_db, host=host_name
            )
            database.resolve_active_incident(
                host_name,
                c_key,
                notes=f"Auto-resolved on RECOVERED ({c_val:.2f}{c_unit}).",
                db_path=target_db,
            )
            manager.dispatch(c_key, c_val, c_threshold, severity="RECOVERED", custom_message=msg, host=host_name)

    for la in log_alerts or []:
        w_name = str(la.get("watch") or "log")
        l_key = f"LOG:{w_name}"
        l_sev = str(la.get("severity") or "WARNING").upper()
        l_status = str(la.get("status") or "alert").lower()
        l_count = float(la.get("count", 0))
        l_threshold = float(la.get("threshold", 0))
        msg = la.get("message") or f"LOG ALERT [{l_sev}]: '{w_name}' exceeded threshold"
        if l_status == "recovered":
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="green")
            logger.info("%s%s", host_prefix, msg)
            database.log_alert(
                l_key, "RECOVERED", msg, value=l_count, threshold=l_threshold, db_path=target_db, host=host_name
            )
            database.resolve_active_incident(
                host_name,
                l_key,
                notes=f"Auto-resolved on RECOVERED ({int(l_count)} matches in window).",
                db_path=target_db,
            )
            manager.dispatch(l_key, l_count, l_threshold, severity="RECOVERED", custom_message=msg, host=host_name)
        else:
            style = "bold red" if l_sev == "CRITICAL" else "yellow"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style=style)
            logger.warning("%s%s", host_prefix, msg)
            database.log_alert(
                l_key, l_sev, msg, value=l_count, threshold=l_threshold, db_path=target_db, host=host_name
            )
            incident, inc_action = database.open_or_escalate_incident(
                host_name, l_key, l_sev, msg, db_path=target_db
            )
            if remediation_engine is not None:
                remediation_engine.trigger_for_incident(
                    incident,
                    incident_action=inc_action,
                    value=l_count,
                    threshold=l_threshold,
                    db_path=target_db,
                )
            manager.dispatch(l_key, l_count, l_threshold, severity=l_sev, custom_message=msg, host=host_name)

    for anom in anomalies or []:
        msg = anom.get("message") or f"ANOMALY: {anom.get('metric')} spike detected"
        if dash is not None:
            dash.add_event(f"{host_prefix}{msg}", style="bold yellow")
        logger.warning("%s%s", host_prefix, msg)
        database.log_alert(
            anom.get("metric", "metric"),
            "ANOMALY",
            msg,
            value=anom.get("value"),
            threshold=anom.get("threshold"),
            db_path=target_db,
            host=host_name,
        )
        if alert_on_anomaly:
            manager.dispatch(
                anom.get("metric", "metric"),
                anom.get("value", 0.0),
                anom.get("threshold", 0.0),
                severity="ANOMALY",
                custom_message=msg,
                host=host_name,
            )


def run_once(config):
    database.init_db()
    io_tracker = telemetry.IOTracker()
    plugin_manager = plugins.PluginManager.from_config(config, base_dir=PROJECT_DIR)
    snapshot = collect_snapshot(config, io_tracker, plugin_manager=plugin_manager)
    _persist_snapshot(snapshot)

    dash = dashboard.Dashboard()
    dash.console.print(
        dash.render(
            snapshot["metrics"],
            endpoints=snapshot["endpoints"],
            io_rates=snapshot["io_rates"],
            disks=snapshot["disks"],
            processes=snapshot["processes"][:5],
            probes=snapshot.get("probes"),
        )
    )


def run_agent(
    config,
    server_url,
    api_token=None,
    node_name=None,
    once=False,
    config_reloader=None,
):
    ingest_url = normalize_ingest_url(server_url)
    host_name = (node_name or "").strip() or socket.gethostname()
    io_tracker = telemetry.IOTracker()
    detector = build_anomaly_detector(config)
    plugin_manager = plugins.PluginManager.from_config(config, base_dir=PROJECT_DIR)
    current_config = config
    interval = max(0.5, float(current_config.get("interval_seconds", 5)))
    timeout = (current_config.get("alerts") or {}).get("timeout_seconds", 5)

    print(f"Server Health Monitor v7.0 agent '{host_name}' pushing to {ingest_url}")
    if not once:
        print(f"Collecting & pushing every {interval}s. Press Ctrl+C to stop.")

    try:
        while True:
            if config_reloader is not None:
                reloaded, updated = config_reloader.check_and_reload()
                if reloaded:
                    current_config = updated
                    interval = max(0.5, float(current_config.get("interval_seconds", 5)))
                    timeout = (current_config.get("alerts") or {}).get("timeout_seconds", 5)
                    anom_cfg = current_config.get("anomaly") or {}
                    detector.reconfigure(
                        window_size=anom_cfg.get("window_size", 30),
                        z_threshold=anom_cfg.get("z_threshold", 3.0),
                        min_samples=anom_cfg.get("min_samples", 10),
                        min_std_percent=anom_cfg.get("min_std_percent", 1.0),
                        min_std_latency_ms=anom_cfg.get("min_std_latency_ms", 5.0),
                        enabled=anom_cfg.get("enabled", True),
                    )
                    p_cfg = current_config.get("plugins") or {}
                    raw_dir = p_cfg.get("directory") or "plugins"
                    p_dir = Path(raw_dir) if Path(raw_dir).is_absolute() else (PROJECT_DIR / raw_dir)
                    plugin_manager.reconfigure(
                        enabled=p_cfg.get("enabled", False),
                        allowlist=p_cfg.get("allowlist") or [],
                        plugins_dir=p_dir,
                        timeout_seconds=p_cfg.get("timeout_seconds", plugins.DEFAULT_PLUGIN_TIMEOUT_SECONDS),
                    )

            snapshot = collect_snapshot(current_config, io_tracker, hostname=host_name, plugin_manager=plugin_manager)
            snapshot["anomalies"] = detector.observe_snapshot(snapshot, host=host_name)
            token = resolve_api_token(current_config, cli_token=api_token)
            ok, detail = push_snapshot(ingest_url, snapshot, api_token=token, timeout=timeout)
            if ok:
                logger.info("Pushed snapshot for '%s' (%s)", host_name, detail)
                if once:
                    print(f"Snapshot pushed for '{host_name}' (HTTP {detail}).")
            else:
                logger.warning("Failed to push snapshot for '%s': %s", host_name, detail)
                if once:
                    print(f"Failed to push snapshot: {detail}", file=sys.stderr)
                    sys.exit(1)

            if once:
                return
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nAgent stopped.")
    finally:
        logger.info("Server Health Monitor agent stopped")


def run_monitor(
    config,
    web_only=False,
    with_web=False,
    host="127.0.0.1",
    port=8080,
    config_reloader=None,
    api_token=None,
    server_mode=False,
):
    database.init_db()
    purged = database.purge_old_records()
    if purged:
        logger.info("Retention: purged %d old record(s)", purged)
    else:
        database.rollup_hourly_metrics()

    cfg_lock = threading.Lock()
    current_config = config
    interval = max(0.5, float(current_config.get("interval_seconds", 5)))
    local_host = database.default_host()

    alert_cfg = current_config.get("alerts", {}) or {}
    manager = alerting.AlertManager(
        webhooks=alert_cfg.get("webhooks", []),
        consecutive_threshold=alert_cfg.get("consecutive_checks", 3),
        timeout=alert_cfg.get("timeout_seconds", 5),
        enabled=alert_cfg.get("enabled", True),
        send_recovery=alert_cfg.get("send_recovery", True),
        max_retries=alert_cfg.get("max_retries", 2),
        cooldown_seconds=alert_cfg.get("cooldown_seconds", 300),
        silences=current_config.get("silences") or [],
    )
    manager.start()

    remediation_engine = remediation.RemediationEngine.from_config(current_config, db_path=database.DB_PATH)
    detector = build_anomaly_detector(current_config)
    plugin_manager = plugins.PluginManager.from_config(current_config, base_dir=PROJECT_DIR)
    watcher = log_watcher.LogWatcher.from_config(current_config, base_dir=PROJECT_DIR)
    report_runner = reporting.ScheduledReportRunner.from_config(
        current_config,
        base_dir=PROJECT_DIR,
        db_path=database.DB_PATH,
        alert_manager=manager,
        anomaly_detector=detector,
    )
    io_tracker = telemetry.IOTracker()
    shared_state = web_dashboard.SharedMonitorState(stale_after_seconds=3 * interval)
    dash = None if (web_only or server_mode) else dashboard.Dashboard()

    def _get_config():
        with cfg_lock:
            return current_config

    def _reload_if_changed(record_audit=True, force=False):
        nonlocal current_config, interval
        if config_reloader is None:
            return False
        reloaded, updated = config_reloader.check_and_reload(force=force)
        if not reloaded:
            return False
        with cfg_lock:
            current_config = updated
            interval = _apply_hot_reload(
                current_config,
                shared_state,
                manager,
                detector,
                dash=dash,
                remediation_engine=remediation_engine,
                plugin_manager=plugin_manager,
                watcher=watcher,
                report_runner=report_runner,
            )
            current_interval = interval
        if record_audit:
            database.log_audit_event(
                "config_reloaded",
                actor="system",
                target=str(config_reloader.config_path),
                detail=f"interval={current_interval}s",
                db_path=database.DB_PATH,
            )
        return True

    def _on_ingest_alert(snapshot, ingest_host):
        cfg = _get_config()
        anom_enabled = (cfg.get("anomaly") or {}).get("alert_on_anomaly", True)
        _process_alerts(
            snapshot.get("metrics") or [],
            snapshot.get("endpoints") or [],
            manager,
            dash=dash,
            host=ingest_host,
            anomalies=snapshot.get("anomalies") or [],
            alert_on_anomaly=anom_enabled,
            db_path=database.DB_PATH,
            remediation_engine=remediation_engine,
            probes=snapshot.get("probes") or [],
            custom_metrics=snapshot.get("custom_metrics") or [],
        )

    httpd = None
    if web_only or with_web or server_mode:
        cfg_path = config_reloader.config_path if config_reloader is not None else CONFIG_PATH
        httpd = web_dashboard.start_background_server(
            shared_state,
            host=host,
            port=port,
            fallback_collector=lambda: collect_snapshot(_get_config(), io_tracker, plugin_manager=plugin_manager),
            token_provider=lambda: resolve_api_token(_get_config(), cli_token=api_token),
            web_auth_provider=lambda: resolve_web_auth(_get_config()),
            disk_critical_provider=lambda: float(_get_config().get("disk_critical", 90.0)),
            alert_manager=manager,
            anomaly_detector=detector,
            stale_after_seconds=3 * interval,
            alert_callback=_on_ingest_alert,
            rate_limits=_get_config().get("rate_limits"),
            log_watcher=watcher,
            config_provider=_get_config,
            threshold_updater=lambda updates: update_config_thresholds(cfg_path, updates),
            config_reload_callback=lambda: _reload_if_changed(record_audit=False, force=True),
        )

    if web_only or server_mode:
        mode_label = "central collector & web dashboard" if server_mode else "web dashboard"
        print(f"Server Health Monitor v7.0 {mode_label} running at http://{host}:{port}")
        print(f"Health probe      : http://{host}:{port}/healthz")
        print(f"Prometheus metrics: http://{host}:{port}/metrics")
        print(f"OpenAPI 3.0 spec  : http://{host}:{port}/api/openapi.json")
        print(f"SSE live stream   : http://{host}:{port}/api/stream")
        if server_mode and not resolve_api_token(_get_config(), cli_token=api_token):
            print("WARNING: No api_token / HEALTH_API_TOKEN set; POST /api/ingest will return 401 until configured.")
        print(f"Collecting local metrics every {interval}s. Press Ctrl+C to stop.")
        try:
            while True:
                _reload_if_changed(record_audit=True)
                cfg = _get_config()
                sleep_interval = interval
                snapshot = collect_snapshot(cfg, io_tracker, hostname=local_host, plugin_manager=plugin_manager)
                anomalies = detector.observe_snapshot(snapshot, host=local_host)
                snapshot["anomalies"] = anomalies
                _log_matches, log_alerts = watcher.poll()
                shared_state.update(snapshot, host=local_host)
                _persist_snapshot(snapshot, host=local_host)
                _process_alerts(
                    snapshot["metrics"],
                    snapshot["endpoints"],
                    manager,
                    host=local_host,
                    anomalies=anomalies,
                    alert_on_anomaly=(cfg.get("anomaly") or {}).get("alert_on_anomaly", True),
                    db_path=database.DB_PATH,
                    remediation_engine=remediation_engine,
                    probes=snapshot.get("probes"),
                    custom_metrics=snapshot.get("custom_metrics"),
                    log_alerts=log_alerts,
                )
                report_runner.maybe_run(host=local_host)
                time.sleep(sleep_interval)
        except KeyboardInterrupt:
            print("\nMonitoring stopped.")
        finally:
            if httpd is not None:
                httpd.shutdown()
                httpd.server_close()
            remediation_engine.wait_all(timeout=2.0)
            manager.stop()
            logger.info("Server Health Monitor stopped")
        return

    dash.console.print("===== SYSTEM HEALTH MONITOR v7.0 =====")
    dash.console.print(f"CPU  warn/crit: {current_config['cpu_limit']}% / {current_config.get('cpu_critical', 100)}%")
    dash.console.print(f"MEM  warn/crit: {current_config['memory_limit']}% / {current_config.get('memory_critical', 100)}%")
    dash.console.print(f"DISK warn/crit: {current_config['disk_limit']}% / {current_config.get('disk_critical', 100)}%")
    if with_web:
        dash.console.print(f"Web Dashboard : http://{host}:{port}")
    dash.console.print(f"Interval: {interval}s  |  Config hot-reload enabled  |  Press Ctrl+C to stop.\n")

    try:
        with Live(dash.render([]), console=dash.console, refresh_per_second=4) as live:
            while True:
                _reload_if_changed(record_audit=True)
                cfg = _get_config()
                sleep_interval = interval
                snapshot = collect_snapshot(cfg, io_tracker, hostname=local_host, plugin_manager=plugin_manager)
                anomalies = detector.observe_snapshot(snapshot, host=local_host)
                snapshot["anomalies"] = anomalies
                _log_matches, log_alerts = watcher.poll()
                shared_state.update(snapshot, host=local_host)
                _persist_snapshot(snapshot, host=local_host)
                _process_alerts(
                    snapshot["metrics"],
                    snapshot["endpoints"],
                    manager,
                    dash=dash,
                    host=local_host,
                    anomalies=anomalies,
                    alert_on_anomaly=(cfg.get("anomaly") or {}).get("alert_on_anomaly", True),
                    db_path=database.DB_PATH,
                    remediation_engine=remediation_engine,
                    probes=snapshot.get("probes"),
                    custom_metrics=snapshot.get("custom_metrics"),
                    log_alerts=log_alerts,
                )
                report_runner.maybe_run(host=local_host)

                live.update(
                    dash.render(
                        snapshot["metrics"],
                        endpoints=snapshot["endpoints"],
                        io_rates=snapshot["io_rates"],
                        disks=snapshot["disks"],
                        processes=snapshot["processes"][:5],
                        probes=snapshot.get("probes"),
                    )
                )
                time.sleep(sleep_interval)
    except KeyboardInterrupt:
        dash.console.print("\nMonitoring stopped.")
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        remediation_engine.wait_all(timeout=2.0)
        manager.stop()
        logger.info("Server Health Monitor stopped")


def main():
    parser = argparse.ArgumentParser(description="Python Server Health Monitor v7.0")
    parser.add_argument(
        "--config",
        default=str(CONFIG_PATH),
        help="Path to YAML configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print peak/average metrics and recent alerts over the last N hours and exit",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=24,
        help="Lookback window in hours for --summary, --export, and --report (default: 24)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Collect a single snapshot, save/display (or push in --agent mode), and exit",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Run headless collector with the local Web Dashboard",
    )
    parser.add_argument(
        "--server",
        action="store_true",
        help="Run in central multi-host collector mode (Web UI + POST /api/ingest + /metrics)",
    )
    parser.add_argument(
        "--agent",
        action="store_true",
        help="Run in remote agent mode pushing snapshots to --server-url",
    )
    parser.add_argument(
        "--server-url",
        default=None,
        help="Central collector URL for --agent (e.g. http://192.168.1.10:8080)",
    )
    parser.add_argument(
        "--api-token",
        default=None,
        help="Bearer token for POST /api/ingest (overrides HEALTH_API_TOKEN env var and config.yaml)",
    )
    parser.add_argument(
        "--node-name",
        default=None,
        help="Hostname override reported in --agent mode (or host filter for --summary/--export/--report)",
    )
    parser.add_argument(
        "--with-web",
        action="store_true",
        help="Run both the live terminal dashboard and the local Web Dashboard",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for the Web Dashboard / Collector (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port for the Web Dashboard / Collector (default: 8080)",
    )
    parser.add_argument(
        "--export",
        metavar="FILE",
        help="Export historical metrics for the last --hours to a CSV file and exit",
    )
    parser.add_argument(
        "--report",
        choices=("html", "md", "json"),
        default=None,
        help="Generate an Executive Health & SLA Report (html, md, or json) and exit",
    )
    parser.add_argument(
        "--out",
        metavar="FILE",
        default=None,
        help="Output file path for --report or --generate-service (prints to stdout when omitted)",
    )
    parser.add_argument(
        "--backup",
        metavar="FILE",
        default=None,
        help="Create a safe online SQLite backup to FILE (WAL-safe) and exit",
    )
    parser.add_argument(
        "--generate-service",
        choices=("systemd", "windows-task"),
        default=None,
        help="Generate a Linux systemd unit or Windows Task Scheduler PowerShell script and exit",
    )
    args = parser.parse_args()

    setup_logging(
        console_output=args.summary
        or args.once
        or bool(args.export)
        or bool(args.report)
        or bool(args.backup)
        or bool(args.generate_service)
        or args.agent
        or args.server
    )

    if args.generate_service:
        content = service_install.generate_service(
            args.generate_service,
            python_exe=sys.executable,
            project_dir=PROJECT_DIR.resolve(),
            host=args.host if args.host != "127.0.0.1" else None,
            port=args.port,
        )
        if args.out:
            target = Path(args.out)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            print(f"Generated {args.generate_service} service definition at {target.resolve()}")
        else:
            print(content, end="" if content.endswith("\n") else "\n")
        return

    if args.backup:
        try:
            backup_db_file(args.backup)
        except (OSError, ValueError) as exc:
            print(f"Backup failed: {exc}", file=sys.stderr)
            sys.exit(1)
        return

    if args.summary:
        print_summary(hours=max(1, args.hours), host=args.node_name)
        return

    if args.export:
        export_csv_file(args.export, hours=max(1, args.hours), host=args.node_name)
        return

    if args.report:
        disk_crit = 90.0
        try:
            if Path(args.config).exists():
                cfg = load_config(args.config)
                disk_crit = float(cfg.get("disk_critical", 90.0))
        except (OSError, yaml.YAMLError, ValueError):
            pass
        generate_report_file(
            args.report,
            output_path=args.out,
            hours=max(1, args.hours),
            host=args.node_name,
            disk_critical=disk_crit,
        )
        return

    reloader = ConfigReloader(config_path=args.config)
    config = reloader.config

    if args.agent:
        server_url = args.server_url or config.get("server_url")
        if not server_url:
            parser.error("--agent requires --server-url (or server_url in config.yaml).")
        run_agent(
            config,
            server_url=server_url,
            api_token=args.api_token,
            node_name=args.node_name,
            once=args.once,
            config_reloader=reloader,
        )
        return

    if args.once:
        run_once(config)
        return

    run_monitor(
        config,
        web_only=args.web,
        with_web=args.with_web,
        host=args.host,
        port=args.port,
        config_reloader=reloader,
        api_token=args.api_token,
        server_mode=args.server,
    )


if __name__ == "__main__":
    main()
