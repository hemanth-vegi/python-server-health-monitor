# Python Server Health Monitor (v4.0 — Production Observability Edition)

A lightweight, real-time Python system and service observability platform with a `rich` terminal dashboard, a zero-dependency Web Observability Dashboard & Central Collector, multi-host agent ingestion, SSE live streaming, rolling Z-score anomaly detection, Prometheus `/metrics`, automatic `config.yaml` hot-reload, SQLite history tracking, and asynchronous webhook alerting.

## v4.0 Architecture

```text
  [Remote Host A] --agent-->  POST /api/ingest (Bearer token)  ──┐
  [Remote Host B] --agent-->  POST /api/ingest (Bearer token)  ──┼──► [Central Collector (--server)]
  [Local Host]    -----------------------------------------------┘      ├── SQLite (WAL, host column, 30d retention)
                                                                        ├── AnomalyDetector (rolling Z-score, 30 samples)
                                                                        ├── AlertManager (async webhooks + retries)
                                                                        ├── GET /api/stream (SSE + /api/live fallback)
                                                                        ├── GET /metrics (Prometheus exposition)
                                                                        └── GET / (Interactive Web UI v4.0)
```

## Features

- **Multi-Host Agent + Central Collector (`--server` / `--agent`):** Remote machines push snapshots to `POST /api/ingest` secured by a bearer token (`api_token` in `config.yaml`, `HEALTH_API_TOKEN` env var, or `--api-token`). The Web UI includes a host selector dropdown (`All Hosts` or individual node) and a live node online/offline status strip (nodes turn `STALE` after `3 * interval_seconds` without a heartbeat).
- **Real-Time Streaming (SSE) + Polling Fallback:** `GET /api/stream` pushes live snapshots immediately to connected browsers using Server-Sent Events and automatically falls back to `/api/live` polling on disconnect, recovering automatically when reconnected.
- **Rolling Z-Score Anomaly Detection:** Detects sudden CPU, Memory, and HTTP latency spikes relative to the previous 30 samples (with `min_std` floors to suppress noise on flat baselines), renders spike badges on KPI cards and chart markers, and optionally dispatches `ANOMALY` alerts through `AlertManager`.
- **Prometheus Metrics Endpoint (`GET /metrics`):** Exports CPU, Memory, per-disk mountpoint usage and capacity, Network/Disk I/O throughput, HTTP endpoint up/down + latency, host online status, and active alert/anomaly counts in Prometheus `text/plain; version=0.0.4` format.
- **Config Hot-Reload:** Watches `config.yaml` mtime inside the monitor/agent loops so threshold, interval, endpoint, anomaly, and webhook changes apply safely without restarting. Invalid YAML is logged cleanly without crashing or overwriting the last good configuration.
- **Interactive Web Dashboard:**
  - Interactive HTML5 Canvas history chart with hover crosshair tooltips (timestamp, CPU, Memory, Disk, and anomaly z-score)
  - Sortable Top Processes table (sort by `CPU %` or `Mem %`)
  - Search and severity filter bar for the Alerts / Anomalies / Recoveries table
  - **Test Webhook** button (`POST /api/test-alert`) returning live delivery status per webhook
  - One-click CSV export (`GET /api/export.csv`) scoped by time range and host
- **Live Terminal Dashboard (`rich`):** Color-coded CPU, Memory, and Disk bars, Network/Disk I/O, multi-drive status, Top 5 processes, HTTP service checks, and event log (with ASCII fallback on Windows `cp1252`).

## Quick Start

```bash
pip install -r requirements.txt

# Live terminal dashboard
python server_health.py

# Headless collector + Web Dashboard (default: 127.0.0.1:8080)
python server_health.py --web --port 8080

# Run both terminal + web dashboards together
python server_health.py --with-web

# Single snapshot and exit
python server_health.py --once

# Summary + recent alerts (optionally filtered by host)
python server_health.py --summary --hours 72

# Export historical metrics to CSV
python server_health.py --export health_24h.csv --hours 24
```

## Multi-Host Agent / Collector Setup

1. **Start the Central Collector** with a bearer token:

   ```bash
   # Linux / macOS
   export HEALTH_API_TOKEN="replace-with-strong-random-token"
   python server_health.py --server --host 0.0.0.0 --port 8080

   # Windows PowerShell
   $env:HEALTH_API_TOKEN = "replace-with-strong-random-token"
   python server_health.py --server --host 0.0.0.0 --port 8080
   ```

   *(Alternatively, set `api_token` in `config.yaml` or pass `--api-token <token>`.)*

2. **Start Remote Agents** pointing to the collector:

   ```bash
   export HEALTH_API_TOKEN="replace-with-strong-random-token"
   python server_health.py --agent --server-url http://central-collector:8080
   ```

   Optional flags:
   - `--node-name web-01` — override the reported hostname
   - `--once` — send a single snapshot and exit
   - `--config /path/to/config.yaml` — use a custom config file

Token precedence is `--api-token` > `HEALTH_API_TOKEN` environment variable > `api_token` in `config.yaml`.

## Prometheus Scrape Configuration

Add the collector to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: "server_health_monitor"
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets: ["central-collector:8080"]
```

Key exported metrics:
- `server_health_host_online{host}`
- `server_health_cpu_usage_percent{host}`
- `server_health_memory_usage_percent{host}`
- `server_health_disk_usage_percent{host,mountpoint,device,fstype}`
- `server_health_disk_used_bytes{host,mountpoint}` / `server_health_disk_total_bytes{host,mountpoint}`
- `server_health_net_sent_kbps{host}` / `server_health_net_recv_kbps{host}`
- `server_health_disk_read_kbps{host}` / `server_health_disk_write_kbps{host}`
- `server_health_endpoint_up{host,name,url}` / `server_health_endpoint_latency_ms{host,name,url}`
- `server_health_active_alerts{host,severity}`

## Running Lint & Tests

```bash
ruff check .
pytest -v
```

## Project Structure

```text
Python-Server-Health-Monitor-Work/
├── server_health.py    # CLI entrypoint, collector/agent modes, ConfigReloader, orchestration
├── telemetry.py        # Multi-drive disks, I/O rates, Top Processes, host info, AnomalyDetector
├── dashboard.py        # Rich live terminal UI rendering
├── web_dashboard.py    # Zero-dependency Web UI, SSE /api/stream, /api/ingest, /metrics, /api/test-alert
├── database.py         # SQLite persistence (host migration, WAL mode, indexes, 30-day retention)
├── alerting.py         # Async webhook AlertManager (escalation, ANOMALY, retries, test delivery)
├── config.yaml         # Thresholds, health checks, webhooks, api_token, and anomaly settings
├── requirements.txt    # Python dependencies
└── tests/
    └── test_monitor.py # Unit & HTTP integration tests covering all v4.0 features
```
