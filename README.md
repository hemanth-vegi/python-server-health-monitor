# Python Server Health Monitor (v7.0 — Complete Modular Observability Platform)

A lightweight, real-time Python system observability and incident automation platform with a `rich` terminal dashboard, a modular zero-dependency Web Observability Dashboard & Central Collector (`static/` assets with `ETag`/304 and traversal protection), opt-in custom metric plugins (`plugins.py`), incremental log file watching & regex alerting (`log_watcher.py`), scheduled executive digest reports (`reporting.py`), listening ports & process filtering, sanitized config view & live threshold editor API, OS service generator CLI (`service_install.py`), installable PEP 621 CLI (`server-health`), OpenAPI 3.0 spec (`/api/openapi.json`), synthetic TCP/DNS/TLS certificate probing, pure-Python linear regression capacity forecasting, optional HTTP Basic Auth, operator audit logging, hourly SQLite rollups, safe online WAL backup CLI, multi-host agent ingestion, SSE live streaming, rolling Z-score anomaly detection, incident lifecycle tracking (open/ack/resolve/auto-resolve), endpoint & probe SLA/uptime % / P50 / P95 tracking, alert cooldowns, maintenance silences, severity routing, SMTP email notifications, opt-in safe remediation hooks, executive report exports (`html`/`md`/`json`), Prometheus `/metrics`, `/healthz`, and automatic `config.yaml` hot-reload.

## v7.0 Architecture

```text
  [Remote Host A] --agent-->  POST /api/ingest (Bearer, rate-limited) ──┐
  [Remote Host B] --agent-->  POST /api/ingest (Bearer, rate-limited) ──┼──► [Central Collector (--server)]
  [Local Host]    ------------------------------------------------------┘      ├── Modular Frontend (`static/`: index.html, styles.css, app.js, ETag/304)
                                                                               ├── Custom Metric Plugins (`plugins.py` + `plugins/`, allowlisted, isolated)
                                                                               ├── Log Watcher (`log_watcher.py`: inode/offset tail, regex ring buffer)
                                                                               ├── Synthetic Probes (`probes.py`: TCP, DNS, TLS cert expiry)
                                                                               ├── Listening Ports (`telemetry.collect_listening_ports`, `/api/ports`)
                                                                               ├── SQLite (WAL, 30d retention, `--backup`):
                                                                               │     health_checks, health_checks_hourly (>48h),
                                                                               │     alerts, endpoint_checks, incidents, audit_log
                                                                               ├── Forecasting (`forecasting.py`: Disk ETA, Mem drift, CPU trend)
                                                                               ├── AnomalyDetector (rolling Z-score, 30 samples)
                                                                               ├── AlertManager (cooldowns, silences, routing, webhooks + SMTP)
                                                                               ├── RemediationEngine (opt-in, dry_run default, allowlisted)
                                                                               ├── Scheduled & On-Demand Reporting (HTML / MD / JSON + pruning/notify)
                                                                               ├── Optional HTTP Basic Auth (bypasses /healthz & /api/ingest)
                                                                               ├── Live Threshold Editor (/api/config, /api/config/thresholds)
                                                                               ├── GET /api/openapi.json, GET /healthz & GET /metrics (Prometheus)
                                                                               └── GET /api/stream (SSE + /api/live fallback)
```

## What's New in v7.0

- **Modular Web Frontend (`static/` + `web_dashboard.py`):**
  - Extracted embedded HTML, CSS, and JS into `static/index.html`, `static/styles.css`, and `static/app.js`.
  - Serves `/static/<file>` with explicit MIME types, SHA-256 `ETag` caching (`304 Not Modified` on `If-None-Match`), and strict path-traversal blocking (`403`/`404` on `..`, encoded `%2e%2e`, backslashes, or escapes).
  - Keeps `GET /` serving `static/index.html` and preserves `web_dashboard.DASHBOARD_HTML` via `load_dashboard_html()`.
- **Pluggable Custom Metric Collector (`plugins.py` + `plugins/`):**
  - Opt-in loader gated by `plugins: { enabled: false, allowlist: [] }` in `config.yaml`.
  - Each plugin exposes `collect(config) -> list[dict]` (`name`, `value`, `unit`, optional `warning`/`critical`, `detail`), isolated from exceptions and timeouts via daemon threads.
  - Exposed in `collect_snapshot()`, the **Custom Metrics** Web UI card, Prometheus `/metrics` (`server_health_custom_metric{host="...",name="..."}`), and threshold alerting/incident tracking.
  - Ships disabled example plugin `plugins/example_process_count.py`.
- **Log File Watcher & Regex Pattern Alerting (`log_watcher.py`):**
  - Incrementally tails configured `log_watches:` tracking `(dev, inode, size, byte offset)` so rotation or truncation resets cleanly without re-reading old lines.
  - Stores recent regex matches in a bounded ring buffer (`GET /api/logs?limit=50`), renders the **Log Watcher** panel in the Web UI, and opens/resolves alerts & incidents when match count in `window_seconds` exceeds `threshold_per_window`.
- **Scheduled Executive Digest Reports (`reporting.py`, `server_health.py`):**
  - Optional `scheduled_reports:` config section (`enabled`, `interval_hours`, `format`, `output_dir`, `keep_last`, `notify`) that writes timestamped reports, prunes old files beyond `keep_last`, audits generation, and optionally dispatches a concise digest summary via `AlertManager` (including SMTP email).
- **Listening Ports & Process Filter (`telemetry.py`, `web_dashboard.py`):**
  - Added `collect_listening_ports(limit=25)` using `psutil.net_connections(kind="inet")` (gracefully handling `AccessDenied`/`PermissionError`).
  - Exposed `GET /api/ports`, added a collapsible **Listening Ports** table and a live search box in **Top Processes**.
- **Sanitized Config View & Live Threshold Editor API (`web_dashboard.py`, `server_health.py`):**
  - `GET /api/config` returns active configuration with all secrets (`api_token`, `web_auth.password`, SMTP passwords, and webhook/remediation URLs) strictly redacted.
  - `POST /api/config/thresholds` validates `0 < warning < critical <= 100`, writes `config.yaml` atomically (`fsync` + `os.replace`), triggers immediate hot-reload, and logs a `thresholds_updated` event in `audit_log`.
  - Web UI includes a compact **Thresholds** modal for live adjustments.
- **OS Service Generator CLI (`service_install.py`, `server_health.py`):**
  - `--generate-service {systemd,windows-task}` (with optional `--out <path>`) outputs a ready-to-use Linux `systemd` unit file or Windows Task Scheduler PowerShell registration script pointing to the current Python executable and project directory.
- **Installable CLI Package & OpenAPI 3.0 Spec (`pyproject.toml`, `web_dashboard.py`):**
  - Upgraded `pyproject.toml` with PEP 621 metadata and `[project.scripts]` (`server-health = "server_health:main"`) so `pip install -e .` exposes `server-health` globally.
  - Exposed `GET /api/openapi.json` returning a valid OpenAPI `3.0.3` specification covering all REST endpoints, `/metrics`, and `/healthz`.

## Core Platform Features (v4.0–v6.0)

- **Synthetic TCP, DNS & TLS Certificate Probes (`probes.py`)** integrated into SLA tracking, incident automation, and Prometheus `/metrics`.
- **Capacity Forecasting & Drift Detection (`forecasting.py`)** using pure-Python linear regression for Disk ETA, Memory drift/leak detection, and CPU trend.
- **Optional HTTP Basic Auth & Operator Audit Log** protecting the Web UI & APIs while bypassing `/healthz` and `/api/ingest`.
- **Incident Lifecycle & SLA Tracking**, **Alert Cooldowns**, **Maintenance Silences**, **Severity Routing**, **SMTP Email**, **Opt-In Safe Remediation (`remediation.py`)**, **Hourly SQLite Rollups**, **Safe Online Backup (`--backup`)**, **Multi-Host Agent/Collector**, **SSE Streaming**, **Z-Score Anomaly Detection**, **Rate Limiting (`429`)**, and **Request Limits (`413`)**.

## Quick Start

```bash
pip install -r requirements.txt
# Or install the CLI package in editable mode (zero new dependencies):
pip install -e .

# Live terminal dashboard (or `server-health` after editable install)
python server_health.py

# Headless collector + Web Dashboard (default: 127.0.0.1:8080)
python server_health.py --web --port 8080

# Run both terminal + web dashboards together
python server_health.py --with-web

# Single snapshot and exit
python server_health.py --once

# Summary + recent alerts (optionally filtered by host with --node-name)
python server_health.py --summary --hours 72

# Export historical metrics to CSV
python server_health.py --export health_24h.csv --hours 24

# Generate Executive Health & SLA Report (html | md | json)
python server_health.py --report html --hours 24 --out executive_report.html

# Safe online SQLite backup (WAL-safe while monitoring is running)
python server_health.py --backup backups/health_history_backup.db

# Generate OS service definitions
python server_health.py --generate-service systemd --out server-health.service
python server_health.py --generate-service windows-task --out register_task.ps1
```

## Multi-Host Agent / Collector & Optional Web Auth

1. **Start the Central Collector:**

   ```bash
   # Linux / macOS
   export HEALTH_API_TOKEN="replace-with-strong-random-token"
   export HEALTH_WEB_PASSWORD="replace-with-strong-ui-password"  # when web_auth.enabled: true
   python server_health.py --server --host 0.0.0.0 --port 8080

   # Windows PowerShell
   $env:HEALTH_API_TOKEN = "replace-with-strong-random-token"
   $env:HEALTH_WEB_PASSWORD = "replace-with-strong-ui-password"
   python server_health.py --server --host 0.0.0.0 --port 8080
   ```

   *(Set `HEALTH_SMTP_PASSWORD` as well if using a `type: "email"` alert channel.)*

2. **Start Remote Agents** pointing to the collector:

   ```bash
   export HEALTH_API_TOKEN="replace-with-strong-random-token"
   python server_health.py --agent --server-url http://central-collector:8080
   ```

   Token precedence is `--api-token` > `HEALTH_API_TOKEN` environment variable > `api_token` in `config.yaml`.

## Running Lint, JS Check & Tests

```bash
ruff check .
node --check static/app.js
python -m pytest -v
```

## Project Structure

```text
Python-Server-Health-Monitor-Work/
├── server_health.py    # CLI entrypoint, collector/agent modes, --backup, --report, --generate-service, ConfigReloader
├── web_dashboard.py    # Modular HTTP server, /static/* ETag & traversal guard, v7.0 APIs, OpenAPI 3.0, SSE, /metrics, /healthz
├── static/
│   ├── index.html      # Modular Web UI v7.0 HTML shell
│   ├── styles.css      # Dark/light CSS theme & responsive layout
│   └── app.js          # Live SSE client, charts, filters, plugins, log watcher, ports & threshold modal
├── plugins.py          # Opt-in allowlisted custom metric plugin loader with fault & timeout isolation
├── plugins/
│   └── example_process_count.py  # Disabled example custom metric plugin
├── log_watcher.py      # Incremental local log tailer with inode/truncation reset & regex window alerting
├── service_install.py  # Linux systemd unit & Windows Task Scheduler PowerShell script generator
├── probes.py           # Synthetic TCP, DNS, and TLS certificate expiration probes (stdlib socket/ssl)
├── forecasting.py      # Pure-Python linear regression disk ETA, memory drift, and CPU trend
├── telemetry.py        # Multi-drive disks, I/O rates, Top Processes, listening ports, host info, AnomalyDetector
├── dashboard.py        # Rich live terminal UI rendering (including synthetic probes)
├── database.py         # SQLite persistence (health_checks, hourly rollups, alerts, endpoint_checks, incidents, audit_log, backup_db)
├── alerting.py         # Async AlertManager (cooldowns, silences, severity routing, webhooks + SMTP email, retries)
├── remediation.py      # Opt-in safe remediation engine (disabled & dry_run default, allowlisted diagnostics/webhooks)
├── reporting.py        # Executive Health, SLA & Forecast Report generator + ScheduledReportRunner
├── config.yaml         # Thresholds, plugins, log_watches, scheduled_reports, probes, web_auth, alerts, remediation, rate limits
├── pyproject.toml      # PEP 621 package metadata, server-health script entrypoint, pytest & ruff config
├── Dockerfile          # Container image copying all v7.0 modules, static/, and plugins/
├── requirements.txt    # Python dependencies (zero new dependencies in v7.0)
└── tests/
    └── test_monitor.py # Unit & HTTP integration tests covering v4.0 + v5.0 + v6.0 + v7.0 features
```
