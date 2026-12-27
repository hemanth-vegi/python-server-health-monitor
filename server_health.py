"""Python Server Health Monitor v3.0.

Real-time observability tool featuring:
- Live rich terminal dashboard (CPU, Memory, multi-drive Disk, I/O rates, Top Processes, HTTP checks)
- Zero-dependency local Web Dashboard (--web or --with-web) with live charts and CSV export
- SQLite history tracking (health_history.db) with WAL mode, alert history, and 30-day retention
- Asynchronous webhook alerting with consecutive-breach filtering, escalation, and retries

Usage:
    python server_health.py                     # live terminal dashboard
    python server_health.py --web               # headless collector + web dashboard (port 8080)
    python server_health.py --with-web          # terminal dashboard + web dashboard together
    python server_health.py --once              # run a single check and exit
    python server_health.py --summary --hours 72
    python server_health.py --export metrics.csv --hours 24
"""
import argparse
import logging
import logging.handlers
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


def load_config(config_path=CONFIG_PATH):
    with open(config_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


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


def collect_snapshot(config, io_tracker):
    metrics = collect_metrics(config)
    endpoints = check_endpoints(config)
    io_rates = io_tracker.sample()
    disks = telemetry.collect_all_disks(config)
    processes = telemetry.collect_top_processes(limit=5)
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "system": telemetry.collect_system_info(),
        "metrics": metrics,
        "endpoints": endpoints,
        "io_rates": io_rates,
        "disks": disks,
        "processes": processes,
    }


def write_report(metrics, endpoints=None, io_rates=None, report_path=REPORT_PATH):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [f"\n[{timestamp}] SYSTEM HEALTH"]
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


def print_summary(hours=24):
    database.init_db()
    summary = database.get_summary(hours=hours)
    if not summary or not summary.get("samples"):
        print(f"No health data recorded in the last {hours} hours.")
        return
    print(f"=== Health Summary (last {hours} hours) ===")
    print(f"Samples taken : {summary['samples']}")
    print(f"CPU    peak / avg : {summary['peak_cpu']:.1f}% / {summary['avg_cpu']:.1f}%")
    print(f"Memory peak / avg : {summary['peak_memory']:.1f}% / {summary['avg_memory']:.1f}%")
    print(f"Disk   peak / avg : {summary['peak_disk']:.1f}% / {summary['avg_disk']:.1f}%")

    recent_alerts = database.get_recent_alerts(hours=hours, limit=10)
    if recent_alerts:
        print(f"\nRecent Alerts ({len(recent_alerts)} shown):")
        for alert in recent_alerts:
            print(f"  [{alert['timestamp']}] [{alert['severity']}] {alert['message']}")


def export_csv_file(output_path, hours=24):
    database.init_db()
    rows = database.get_history(hours=hours, limit=100000)
    csv_text = web_dashboard.build_csv_export(rows)
    target = Path(output_path)
    target.write_text(csv_text, encoding="utf-8")
    print(f"Exported {len(rows)} sample(s) from the last {hours}h to {target.resolve()}")


def _persist_snapshot(snapshot):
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
    )
    write_report(metrics, snapshot["endpoints"], io_rates=io_rates)


def _process_alerts(metrics, endpoints, manager, dash=None):
    for m in metrics:
        severity = dashboard.status_for(m["usage"], m["warning"], m["critical"])
        state = manager.update(m["name"], severity)
        threshold = m["critical"] if severity == "CRITICAL" else m["warning"]
        if state in ("alert", "escalated"):
            prefix = "ESCALATED" if state == "escalated" else "ALERT"
            msg = f"{prefix} [{severity}]: {m['name']} at {m['usage']:.1f}% (limit {threshold}%)"
            style = "bold red" if severity == "CRITICAL" else "yellow"
            if dash is not None:
                dash.add_event(msg, style=style)
            logger.warning(msg)
            database.log_alert(m["name"], severity, msg, value=m["usage"], threshold=threshold)
            manager.dispatch(m["name"], m["usage"], threshold, severity=severity)
        elif state == "recovered":
            msg = f"RECOVERED: {m['name']} back to {m['usage']:.1f}%"
            if dash is not None:
                dash.add_event(msg, style="green")
            logger.info(msg)
            database.log_alert(m["name"], "RECOVERED", msg, value=m["usage"], threshold=m["warning"])
            manager.dispatch(m["name"], m["usage"], m["warning"], severity="RECOVERED")

    for ep in endpoints:
        ep_key = f"HTTP:{ep['name']}"
        ep_severity = "OK" if ep["ok"] else "CRITICAL"
        state = manager.update(ep_key, ep_severity)
        if state in ("alert", "escalated"):
            msg = f"ALERT [CRITICAL]: {ep['name']} ({ep['url']}) is DOWN ({ep.get('error')})"
            if dash is not None:
                dash.add_event(msg, style="bold red")
            logger.warning(msg)
            database.log_alert(ep_key, "CRITICAL", msg)
            manager.dispatch(ep_key, 0.0, 0.0, severity="CRITICAL", custom_message=msg)
        elif state == "recovered":
            msg = f"RECOVERED: {ep['name']} ({ep['url']}) is back UP ({ep['status_code']})"
            if dash is not None:
                dash.add_event(msg, style="green")
            logger.info(msg)
            database.log_alert(ep_key, "RECOVERED", msg)
            manager.dispatch(ep_key, 100.0, 0.0, severity="RECOVERED", custom_message=msg)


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
            processes=snapshot["processes"],
        )
    )


def run_monitor(config, web_only=False, with_web=False, host="127.0.0.1", port=8080):
    database.init_db()
    purged = database.purge_old_records()
    if purged:
        logger.info("Retention: purged %d old record(s)", purged)

    alert_cfg = config.get("alerts", {}) or {}
    manager = alerting.AlertManager(
        webhooks=alert_cfg.get("webhooks", []),
        consecutive_threshold=alert_cfg.get("consecutive_checks", 3),
        timeout=alert_cfg.get("timeout_seconds", 5),
        enabled=alert_cfg.get("enabled", True),
        send_recovery=alert_cfg.get("send_recovery", True),
        max_retries=alert_cfg.get("max_retries", 2),
    )
    manager.start()

    io_tracker = telemetry.IOTracker()
    shared_state = web_dashboard.SharedMonitorState()
    httpd = None
    if web_only or with_web:
        httpd = web_dashboard.start_background_server(
            shared_state,
            host=host,
            port=port,
            fallback_collector=lambda: collect_snapshot(config, io_tracker),
        )

    interval = config["interval_seconds"]
    if web_only:
        print(f"Server Health Monitor v3.0 web dashboard running at http://{host}:{port}")
        print(f"Collecting metrics every {interval}s. Press Ctrl+C to stop.")
        try:
            while True:
                snapshot = collect_snapshot(config, io_tracker)
                shared_state.update(snapshot)
                _persist_snapshot(snapshot)
                _process_alerts(snapshot["metrics"], snapshot["endpoints"], manager)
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

    dash = dashboard.Dashboard()
    dash.console.print("===== SYSTEM HEALTH MONITOR v3.0 =====")
    dash.console.print(f"CPU  warn/crit: {config['cpu_limit']}% / {config.get('cpu_critical', 100)}%")
    dash.console.print(f"MEM  warn/crit: {config['memory_limit']}% / {config.get('memory_critical', 100)}%")
    dash.console.print(f"DISK warn/crit: {config['disk_limit']}% / {config.get('disk_critical', 100)}%")
    if with_web:
        dash.console.print(f"Web Dashboard : http://{host}:{port}")
    dash.console.print(f"Interval: {interval}s  |  Press Ctrl+C to stop.\n")

    try:
        with Live(dash.render([]), console=dash.console, refresh_per_second=4) as live:
            while True:
                snapshot = collect_snapshot(config, io_tracker)
                shared_state.update(snapshot)
                _persist_snapshot(snapshot)
                _process_alerts(snapshot["metrics"], snapshot["endpoints"], manager, dash=dash)

                live.update(
                    dash.render(
                        snapshot["metrics"],
                        endpoints=snapshot["endpoints"],
                        io_rates=snapshot["io_rates"],
                        disks=snapshot["disks"],
                        processes=snapshot["processes"],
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
    parser = argparse.ArgumentParser(description="Python Server Health Monitor v3.0")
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
        help="Collect a single snapshot, save it, display it, and exit",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Run headless collector with the local Web Dashboard",
    )
    parser.add_argument(
        "--with-web",
        action="store_true",
        help="Run both the live terminal dashboard and the local Web Dashboard",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for the Web Dashboard (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port for the Web Dashboard (default: 8080)",
    )
    parser.add_argument(
        "--export",
        metavar="FILE",
        help="Export historical metrics for the last --hours to a CSV file and exit",
    )
    args = parser.parse_args()

    setup_logging(console_output=args.summary or args.once or bool(args.export))

    if args.summary:
        print_summary(hours=max(1, args.hours))
        return

    if args.export:
        export_csv_file(args.export, hours=max(1, args.hours))
        return

    config = load_config()
    if args.once:
        run_once(config)
        return

    run_monitor(
        config,
        web_only=args.web,
        with_web=args.with_web,
        host=args.host,
        port=args.port,
    )


if __name__ == "__main__":
    main()
