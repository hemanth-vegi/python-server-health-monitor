# Python Server Health Monitor (v3.0)

A lightweight, real-time Python system and service observability tool with a `rich` terminal dashboard, a zero-dependency local Web Dashboard, SQLite history tracking, HTTP endpoint monitoring, and asynchronous webhook alerting.

## Features

- **Live Terminal Dashboard (`rich`):** Color-coded CPU, Memory, and Disk bars, real-time Network/Disk I/O throughput, multi-drive status, Top 5 processes, HTTP service checks with latency, and a live event log (with safe ASCII fallback on Windows `cp1252` consoles).
- **Local Web Observability Dashboard:** Zero-dependency HTTP server (`--web` or `--with-web`) serving live KPI cards, interactive HTML5 Canvas history charts (1h / 6h / 24h / 7d), Top Processes, multi-drive storage, service checks, alert history, and one-click CSV export.
- **SQLite History & Retention:** Logs resource + I/O samples and alert incidents to `health_history.db` (WAL mode + timestamp indexes + automatic v2->v3 schema migration) with 30-day retention.
- **HTTP Health Checks:** Monitors one or more HTTP endpoints configured in `config.yaml` and alerts when a service goes down or recovers.
- **Smart Async Alerting:** Fires alerts after `N` consecutive breaches, supports `WARNING -> CRITICAL` escalation, sends recovery notifications, and retries transient webhook failures (Discord, Telegram with `chat_id`, Slack, or generic JSON).

## Quick Start

```bash
pip install -r requirements.txt

# Start the live terminal dashboard
python server_health.py

# Start the Web Dashboard (default: 127.0.0.1:8080)
python server_health.py --web --port 8080

# Run both terminal + web dashboards together
python server_health.py --with-web

# Run a single snapshot and exit
python server_health.py --once

# View 24-hour (or custom) summary + recent alerts
python server_health.py --summary --hours 72

# Export historical metrics to CSV
python server_health.py --export health_24h.csv --hours 24
```

## Running Tests

```bash
pytest -v
```

## Project Structure

```text
Python-Server-Health-Monitor-Work/
├── server_health.py    # CLI entrypoint, orchestration, HTTP checks, CSV export
├── telemetry.py        # Multi-drive disks, Network/Disk I/O rates, Top Processes, host info
├── dashboard.py        # Rich live terminal UI rendering
├── web_dashboard.py    # Zero-dependency local Web UI and JSON/CSV API server
├── database.py         # SQLite persistence (health_checks + alerts tables, migration, retention)
├── alerting.py         # Async webhook AlertManager with escalation and retries
├── config.yaml         # Thresholds, HTTP health checks, and webhook configuration
├── requirements.txt    # Python dependencies
└── tests/
    └── test_monitor.py # Unit & API tests for DB, telemetry, alerting, dashboard, and web UI
```
