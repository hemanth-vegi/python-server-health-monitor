"""Python Server Health Monitor v4.0 ("Production Observability Edition").

Real-time observability tool featuring:
- Live rich terminal dashboard (CPU, Memory, multi-drive Disk, I/O rates, Top Processes, HTTP checks)
- Zero-dependency local Web Dashboard & Central Collector (--web, --with-web, or --server)
  with live SSE streaming, multi-host status strip, interactive chart tooltips, sortable processes,
  alert search/filtering, test webhook button, CSV export, and Prometheus /metrics endpoint
- Multi-host Agent mode (--agent --server-url <url>) pushing bearer-authenticated snapshots
- Rolling Z-score anomaly detection on CPU, Memory, and HTTP latency
- Automatic config.yaml hot-reload on mtime change without restarting
- SQLite history tracking (health_history.db) with WAL mode, host column, and 30-day retention
- Asynchronous webhook alerting with consecutive-breach filtering, escalation, anomalies, and retries

Usage:
    python server_health.py                                        # live terminal dashboard
    python server_health.py --web                                  # headless collector + web dashboard
    python server_health.py --server --host 0.0.0.0 --port 8080    # central multi-host collector
    python server_health.py --agent --server-url http://host:8080  # push metrics to central collector
    python server_health.py --with-web                             # terminal + web dashboard together
    python server_health.py --once                                 # run a single check and exit
    python server_health.py --summary --hours 72
    python server_health.py --export metrics.csv --hours 24
"""
import argparse
import logging
import logging.handlers
import os
import socket
import sys
import time
from datetime import datetime
from pathlib import Path

import requests
import yaml
from rich.live import Live

import alerting
import dashboard
import database
import telemetry
import web_dashboard

PROJECT_DIR = Path(__file__).parent
CONFIG_PATH = PROJECT_DIR / "config.yaml"
REPORT_PATH = PROJECT_DIR / "server_health_report.txt"
LOG_PATH = PROJECT_DIR / "server_health.log"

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
    for dict_key in ("alerts", "anomaly", "health_check"):
        if dict_key in data and data[dict_key] is not None and not isinstance(data[dict_key], dict):
            raise ValueError(f"'{dict_key}' must be a mapping.")
    if "health_checks" in data and data["health_checks"] is not None and not isinstance(data["health_checks"], list):
        raise ValueError("'health_checks' must be a list.")
    return data


def load_config(config_path=CONFIG_PATH):
    with open(config_path, "r", encoding="utf-8") as f:
        return _validate_config(yaml.safe_load(f))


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

    def check_and_reload(self):
        """Return (reloaded: bool, config: dict). Keeps previous config on invalid YAML."""
        try:
            current_mtime = self.config_path.stat().st_mtime_ns
        except OSError as exc:
            logger.warning("Cannot stat config file %s: %s; keeping previous config", self.config_path, exc)
            return False, self._config

        if current_mtime == self._mtime_ns:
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


def _apply_hot_reload(new_config, shared_state, manager, detector, dash=None):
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


def collect_snapshot(config, io_tracker, hostname=None):
    sys_info = telemetry.collect_system_info(hostname=hostname)
    metrics = collect_metrics(config)
    endpoints = check_endpoints(config)
    io_rates = io_tracker.sample()
    disks = telemetry.collect_all_disks(config)
    processes = telemetry.collect_top_processes(limit=10)
    return {
        "host": sys_info["hostname"],
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "system": sys_info,
        "metrics": metrics,
        "endpoints": endpoints,
        "io_rates": io_rates,
        "disks": disks,
        "processes": processes,
        "anomalies": [],
    }


def write_report(metrics, endpoints=None, io_rates=None, report_path=REPORT_PATH, host=None):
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


def _persist_snapshot(snapshot, host=None):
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
        net_sent_kbps=io_rates["net_sent_kbps"],
        net_recv_kbps=io_rates["net_recv_kbps"],
        disk_read_kbps=io_rates["disk_read_kbps"],
        disk_write_kbps=io_rates["disk_write_kbps"],
        host=host_name,
    )
    write_report(metrics, snapshot["endpoints"], io_rates=io_rates, host=host_name)


def _process_alerts(metrics, endpoints, manager, dash=None, host=None, anomalies=None, alert_on_anomaly=True):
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
            database.log_alert(m["name"], severity, msg, value=m["usage"], threshold=threshold, host=host_name)
            manager.dispatch(m["name"], m["usage"], threshold, severity=severity, host=host_name)
        elif state == "recovered":
            msg = f"RECOVERED: {m['name']} back to {m['usage']:.1f}%"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="green")
            logger.info("%s%s", host_prefix, msg)
            database.log_alert(m["name"], "RECOVERED", msg, value=m["usage"], threshold=warning, host=host_name)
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
            database.log_alert(ep_key, "CRITICAL", msg, host=host_name)
            manager.dispatch(ep_key, 0.0, 0.0, severity="CRITICAL", custom_message=msg, host=host_name)
        elif state == "recovered":
            msg = f"RECOVERED: {ep['name']} ({ep.get('url', '')}) is back UP ({ep.get('status_code')})"
            if dash is not None:
                dash.add_event(f"{host_prefix}{msg}", style="green")
            logger.info("%s%s", host_prefix, msg)
            database.log_alert(ep_key, "RECOVERED", msg, host=host_name)
            manager.dispatch(ep_key, 100.0, 0.0, severity="RECOVERED", custom_message=msg, host=host_name)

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
    snapshot = collect_snapshot(config, io_tracker)
    _persist_snapshot(snapshot)

    dash = dashboard.Dashboard()
    dash.console.print(
        dash.render(
            snapshot["metrics"],
            endpoints=snapshot["endpoints"],
            io_rates=snapshot["io_rates"],
            disks=snapshot["disks"],
            processes=snapshot["processes"][:5],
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
    current_config = config
    interval = max(0.5, float(current_config.get("interval_seconds", 5)))
    timeout = (current_config.get("alerts") or {}).get("timeout_seconds", 5)

    print(f"Server Health Monitor v4.0 agent '{host_name}' pushing to {ingest_url}")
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

            snapshot = collect_snapshot(current_config, io_tracker, hostname=host_name)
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
    )
    manager.start()

    detector = build_anomaly_detector(current_config)
    io_tracker = telemetry.IOTracker()
    shared_state = web_dashboard.SharedMonitorState(stale_after_seconds=3 * interval)
    dash = None if (web_only or server_mode) else dashboard.Dashboard()

    def _on_ingest_alert(snapshot, ingest_host):
        anom_enabled = (current_config.get("anomaly") or {}).get("alert_on_anomaly", True)
        _process_alerts(
            snapshot.get("metrics") or [],
            snapshot.get("endpoints") or [],
            manager,
            dash=dash,
            host=ingest_host,
            anomalies=snapshot.get("anomalies") or [],
            alert_on_anomaly=anom_enabled,
        )

    httpd = None
    if web_only or with_web or server_mode:
        httpd = web_dashboard.start_background_server(
            shared_state,
            host=host,
            port=port,
            fallback_collector=lambda: collect_snapshot(current_config, io_tracker),
            token_provider=lambda: resolve_api_token(current_config, cli_token=api_token),
            alert_manager=manager,
            anomaly_detector=detector,
            stale_after_seconds=3 * interval,
            alert_callback=_on_ingest_alert,
        )

    if web_only or server_mode:
        mode_label = "central collector & web dashboard" if server_mode else "web dashboard"
        print(f"Server Health Monitor v4.0 {mode_label} running at http://{host}:{port}")
        print(f"Prometheus metrics: http://{host}:{port}/metrics")
        print(f"SSE live stream   : http://{host}:{port}/api/stream")
        if server_mode and not resolve_api_token(current_config, cli_token=api_token):
            print("WARNING: No api_token / HEALTH_API_TOKEN set; POST /api/ingest will return 401 until configured.")
        print(f"Collecting local metrics every {interval}s. Press Ctrl+C to stop.")
        try:
            while True:
                if config_reloader is not None:
                    reloaded, updated = config_reloader.check_and_reload()
                    if reloaded:
                        current_config = updated
                        interval = _apply_hot_reload(current_config, shared_state, manager, detector)

                snapshot = collect_snapshot(current_config, io_tracker, hostname=local_host)
                anomalies = detector.observe_snapshot(snapshot, host=local_host)
                snapshot["anomalies"] = anomalies
                shared_state.update(snapshot, host=local_host)
                _persist_snapshot(snapshot, host=local_host)
                _process_alerts(
                    snapshot["metrics"],
                    snapshot["endpoints"],
                    manager,
                    host=local_host,
                    anomalies=anomalies,
                    alert_on_anomaly=(current_config.get("anomaly") or {}).get("alert_on_anomaly", True),
                )
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\nMonitoring stopped.")
        finally:
            if httpd is not None:
                httpd.shutdown()
                httpd.server_close()
            manager.stop()
            logger.info("Server Health Monitor stopped")
        return

    dash.console.print("===== SYSTEM HEALTH MONITOR v4.0 =====")
    dash.console.print(f"CPU  warn/crit: {current_config['cpu_limit']}% / {current_config.get('cpu_critical', 100)}%")
    dash.console.print(f"MEM  warn/crit: {current_config['memory_limit']}% / {current_config.get('memory_critical', 100)}%")
    dash.console.print(f"DISK warn/crit: {current_config['disk_limit']}% / {current_config.get('disk_critical', 100)}%")
    if with_web:
        dash.console.print(f"Web Dashboard : http://{host}:{port}")
    dash.console.print(f"Interval: {interval}s  |  Config hot-reload enabled  |  Press Ctrl+C to stop.\n")

    try:
        with Live(dash.render([]), console=dash.console, refresh_per_second=4) as live:
            while True:
                if config_reloader is not None:
                    reloaded, updated = config_reloader.check_and_reload()
                    if reloaded:
                        current_config = updated
                        interval = _apply_hot_reload(current_config, shared_state, manager, detector, dash=dash)

                snapshot = collect_snapshot(current_config, io_tracker, hostname=local_host)
                anomalies = detector.observe_snapshot(snapshot, host=local_host)
                snapshot["anomalies"] = anomalies
                shared_state.update(snapshot, host=local_host)
                _persist_snapshot(snapshot, host=local_host)
                _process_alerts(
                    snapshot["metrics"],
                    snapshot["endpoints"],
                    manager,
                    dash=dash,
                    host=local_host,
                    anomalies=anomalies,
                    alert_on_anomaly=(current_config.get("anomaly") or {}).get("alert_on_anomaly", True),
                )

                live.update(
                    dash.render(
                        snapshot["metrics"],
                        endpoints=snapshot["endpoints"],
                        io_rates=snapshot["io_rates"],
                        disks=snapshot["disks"],
                        processes=snapshot["processes"][:5],
                    )
                )
                time.sleep(interval)
    except KeyboardInterrupt:
        dash.console.print("\nMonitoring stopped.")
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        manager.stop()
        logger.info("Server Health Monitor stopped")


def main():
    parser = argparse.ArgumentParser(description="Python Server Health Monitor v4.0")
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
        help="Lookback window in hours for --summary and --export (default: 24)",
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
        help="Hostname override reported in --agent mode (default: local hostname)",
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
    args = parser.parse_args()

    setup_logging(console_output=args.summary or args.once or bool(args.export) or args.agent or args.server)

    if args.summary:
        print_summary(hours=max(1, args.hours), host=args.node_name)
        return

    if args.export:
        export_csv_file(args.export, hours=max(1, args.hours), host=args.node_name)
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
