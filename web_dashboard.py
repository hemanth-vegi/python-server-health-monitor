"""Zero-dependency local Web Observability Dashboard & Collector (v7.0).

Serves modular static frontend assets (`static/index.html`, `styles.css`, `app.js`)
with ETag caching and strict path-traversal protection, real-time SSE streaming,
multi-host ingest API, incident lifecycle controls, endpoint & synthetic probe
SLA/uptime tracking, capacity & drift forecasting, custom plugin metrics, log
watcher matches, listening ports, sanitized config & live threshold editor,
maintenance silence windows, operator audit log, optional HTTP Basic Auth,
executive report exports, Prometheus metrics, OpenAPI 3.0 spec, and health probe
using Python's built-in ThreadingHTTPServer (no extra packages or CDN required).

Endpoints:
- GET    /                          -> Live web dashboard HTML (static/index.html, v7.0)
- GET    /static/<file>             -> Modular static assets with ETag/304 & traversal protection
- GET    /healthz                   -> Collector + SQLite readiness/liveness JSON probe (bypasses Basic Auth)
- GET    /api/live?host=...         -> Latest snapshot + live host online/offline status
- GET    /api/hosts                 -> Live node heartbeat statuses & known DB hosts
- GET    /api/history?hours=24      -> Historical samples (hourly rollups when hours > 48) + summary + anomalies
- GET    /api/forecast?hours=24     -> Linear-regression disk ETA, memory drift/leak flag & CPU trend
- GET    /api/alerts?hours=24       -> Recent alert, anomaly & recovery events
- GET    /api/audit?limit=50        -> Recent operator & system audit log entries
- GET    /api/logs?limit=50         -> Recent log watcher regex matches & watch statuses
- GET    /api/ports?limit=25        -> Active listening inet sockets with PID & process name
- GET    /api/config                -> Active configuration with all secrets strictly redacted
- POST   /api/config/thresholds     -> Validate & atomically update warning/critical limits + hot-reload
- GET    /api/slo?hours=24&host=... -> Per-endpoint/probe uptime %, P50/P95 latency & MTTR
- GET    /api/incidents             -> List incidents (filterable by status/hours/host)
- POST   /api/incidents/<id>/ack    -> Acknowledge an incident (optional {"notes": "..."})
- POST   /api/incidents/<id>/resolve-> Resolve an incident (optional {"notes": "..."})
- GET    /api/silences              -> List active maintenance / silence windows
- POST   /api/silences              -> Create a silence window
- DELETE /api/silences/<id>         -> Remove a runtime silence window
- GET    /api/report?format=html|md|json&hours=24&host=... -> Executive Health & SLA Report
- GET    /api/export.csv?hours=24   -> Downloadable CSV of historical samples
- GET    /api/stream?host=...       -> Server-Sent Events (SSE) real-time snapshot stream
- GET    /api/openapi.json          -> OpenAPI 3.0.3 JSON specification
- GET    /metrics                   -> Prometheus text exposition format metrics
- POST   /api/ingest                -> Bearer-authenticated multi-host snapshot ingestion (rate-limited, bypasses Basic Auth)
- POST   /api/test-alert            -> Trigger a test notification across channels (rate-limited)
"""
import base64
import csv
import hashlib
import hmac
import io
import json
import logging
import math
import mimetypes
import os
import re
import threading
import time
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse, urlunparse

import database
import forecasting
import reporting
import telemetry

logger = logging.getLogger("server_health.web")

STATIC_DIR = Path(__file__).parent / "static"
MAX_INGEST_BYTES = 1_048_576  # 1 MiB
SSE_HEARTBEAT_SECONDS = 15.0
DEFAULT_RATE_LIMITS = {
    "ingest": {"max_requests": 120, "window_seconds": 60},
    "test_alert": {"max_requests": 10, "window_seconds": 60},
}

_MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}

_SECRET_KEYS = {
    "api_token",
    "password",
    "smtp_password",
    "secret",
    "token",
    "api_key",
    "auth_token",
    "access_token",
    "client_secret",
}

_INCIDENT_ACTION_RE = re.compile(r"^/api/incidents/(\d+)/(ack|resolve)$")
_SILENCE_DELETE_RE = re.compile(r"^/api/silences/([^/]+)$")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def load_dashboard_html(static_dir=STATIC_DIR):
    """Load `static/index.html` for serving GET / and backward-compatible imports."""
    index_path = Path(static_dir) / "index.html"
    return index_path.read_text(encoding="utf-8")


DASHBOARD_HTML = load_dashboard_html()


def _safe_filename_part(value):
    cleaned = _SAFE_FILENAME_RE.sub("_", str(value or "").strip()).strip("._-")
    return cleaned or "host"


def _mask_url(url_value):
    """Mask webhook/secret URL paths and queries while keeping scheme and host."""
    raw = str(url_value or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return "***"
    if not parsed.scheme or not parsed.netloc:
        return "***"
    host_part = parsed.netloc
    if "@" in host_part:
        host_part = "***@" + host_part.rsplit("@", 1)[1]
    return urlunparse((parsed.scheme, host_part, "/***", "", "", ""))


def _mask_url_userinfo(url_value):
    raw = str(url_value or "").strip()
    if not raw or "@" not in raw:
        return raw
    try:
        parsed = urlparse(raw)
    except ValueError:
        return "***"
    if "@" in parsed.netloc:
        masked_netloc = "***@" + parsed.netloc.rsplit("@", 1)[1]
        return urlunparse((parsed.scheme, masked_netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
    return raw


def _sanitize_value(value, key=None, mask_urls=False):
    lower_key = str(key or "").lower()
    if lower_key in _SECRET_KEYS:
        return "***" if value not in (None, "") else ""
    if mask_urls and lower_key == "url" and isinstance(value, str):
        return _mask_url(value)
    if lower_key == "allowlisted_urls" and isinstance(value, list):
        return [_mask_url(item) if isinstance(item, str) else item for item in value]
    if lower_key == "server_url" and isinstance(value, str):
        return _mask_url_userinfo(value)
    if isinstance(value, dict):
        child_mask_urls = mask_urls or lower_key in ("webhooks", "rules")
        return {k: _sanitize_value(v, key=k, mask_urls=child_mask_urls) for k, v in value.items()}
    if isinstance(value, list):
        child_mask_urls = mask_urls or lower_key in ("webhooks", "rules")
        return [_sanitize_value(item, mask_urls=child_mask_urls) for item in value]
    return value


def sanitize_config(config):
    """Return a deep copy of `config` with all secrets and webhook URLs redacted."""
    if not isinstance(config, dict):
        return {}
    return _sanitize_value(config)


def _etag_for_bytes(data):
    return '"' + hashlib.sha256(data).hexdigest()[:32] + '"'


def _etag_matches(if_none_match_header, current_etag):
    if not if_none_match_header:
        return False
    target = current_etag.strip()
    if target.startswith("W/"):
        target = target[2:].strip()
    for part in str(if_none_match_header).split(","):
        tag = part.strip()
        if not tag:
            continue
        if tag == "*":
            return True
        if tag.startswith("W/"):
            tag = tag[2:].strip()
        if tag == target:
            return True
    return False


def _resolve_static_asset(raw_subpath, static_dir=STATIC_DIR):
    """Safely resolve `/static/<file>` preventing path traversal.

    Returns `(path_or_none, status_code_or_none)`.
    """
    if raw_subpath is None:
        return None, 404

    decoded = raw_subpath
    for _ in range(3):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded

    for candidate_str in (raw_subpath, decoded):
        if "\x00" in candidate_str or "\\" in candidate_str:
            return None, 403
        if candidate_str.startswith("/") or _WINDOWS_DRIVE_RE.match(candidate_str):
            return None, 403
        parts = candidate_str.split("/")
        if ".." in parts:
            return None, 403

    cleaned = decoded.strip("/")
    if not cleaned:
        return None, 404

    root = Path(static_dir).resolve()
    target = (root / cleaned).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return None, 403

    if not target.is_file():
        return None, 404
    return target, None


def _guess_mime_type(file_path):
    ext = Path(file_path).suffix.lower()
    if ext in _MIME_TYPES:
        return _MIME_TYPES[ext]
    guessed, _ = mimetypes.guess_type(str(file_path))
    return guessed or "application/octet-stream"


class RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self, limits=None, clock=None):
        self._lock = threading.Lock()
        self._clock = clock or time.monotonic
        self._hits = {}
        self._checks = 0
        self.limits = {}
        for name, cfg in DEFAULT_RATE_LIMITS.items():
            self.limits[name] = dict(cfg)
        if isinstance(limits, dict):
            for name, cfg in limits.items():
                if isinstance(cfg, dict):
                    self.limits[name] = {
                        "max_requests": int(cfg.get("max_requests", 0)),
                        "window_seconds": float(cfg.get("window_seconds", 60)),
                    }

    def allow(self, bucket, key):
        cfg = self.limits.get(bucket)
        if not cfg:
            return True, 0
        max_req = int(cfg.get("max_requests", 0))
        window = float(cfg.get("window_seconds", 0))
        if max_req <= 0 or window <= 0:
            return True, 0

        now = float(self._clock())
        cutoff = now - window
        full_key = (bucket, str(key or "unknown"))

        with self._lock:
            self._checks += 1
            if self._checks % 256 == 0:
                stale_keys = []
                for k, dq in self._hits.items():
                    k_win = float((self.limits.get(k[0]) or {}).get("window_seconds", window))
                    k_cut = now - k_win
                    while dq and dq[0] <= k_cut:
                        dq.popleft()
                    if not dq:
                        stale_keys.append(k)
                for k in stale_keys:
                    del self._hits[k]

            dq = self._hits.get(full_key)
            if dq is None:
                dq = deque()
                self._hits[full_key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= max_req:
                retry_after = max(1, int(math.ceil((dq[0] + window) - now)))
                return False, retry_after

            dq.append(now)
            return True, 0


def build_openapi_spec():
    """Return a valid OpenAPI 3.0.3 specification covering all REST endpoints."""
    json_ok = {"description": "Successful JSON response", "content": {"application/json": {"schema": {"type": "object"}}}}
    auth_err = {"description": "Unauthorized"}
    bad_req = {"description": "Invalid request payload or parameters"}
    hours_param = {
        "name": "hours",
        "in": "query",
        "required": False,
        "schema": {"type": "integer", "minimum": 1, "maximum": 720, "default": 24},
    }
    host_param = {
        "name": "host",
        "in": "query",
        "required": False,
        "schema": {"type": "string", "default": "all"},
    }
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Python Server Health Monitor API",
            "version": "7.0",
            "description": "Complete Modular Observability Platform REST API for telemetry, SLAs, incidents, plugins, log watching, config editing, and reporting.",
        },
        "servers": [{"url": "/"}],
        "components": {
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer"},
                "BasicAuth": {"type": "http", "scheme": "basic"},
            }
        },
        "paths": {
            "/healthz": {
                "get": {
                    "summary": "Liveness and SQLite readiness probe (bypasses Basic Auth)",
                    "responses": {"200": json_ok, "503": {"description": "Database degraded"}},
                }
            },
            "/metrics": {
                "get": {
                    "summary": "Prometheus text exposition format metrics",
                    "responses": {"200": {"description": "Prometheus metrics", "content": {"text/plain": {"schema": {"type": "string"}}}}},
                }
            },
            "/api/live": {
                "get": {
                    "summary": "Latest live telemetry snapshot and host heartbeat statuses",
                    "parameters": [host_param],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/hosts": {
                "get": {
                    "summary": "Live node heartbeat statuses and known database hosts",
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/history": {
                "get": {
                    "summary": "Historical metric samples (hourly rollups when hours > 48), summary, and anomaly markers",
                    "parameters": [hours_param, host_param],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/alerts": {
                "get": {
                    "summary": "Recent alert, anomaly, and recovery events",
                    "parameters": [hours_param, host_param],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/slo": {
                "get": {
                    "summary": "Per-endpoint and probe uptime %, P50/P95 latency, and incident MTTR",
                    "parameters": [hours_param, host_param],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/incidents": {
                "get": {
                    "summary": "List tracked incidents filtered by status, window, and host",
                    "parameters": [
                        {"name": "status", "in": "query", "schema": {"type": "string", "enum": ["all", "open", "acknowledged", "resolved"]}},
                        hours_param,
                        host_param,
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 200}},
                    ],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/incidents/{id}/ack": {
                "post": {
                    "summary": "Acknowledge an open incident",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"notes": {"type": "string"}}}}}},
                    "responses": {"200": json_ok, "404": {"description": "Incident not found"}, "409": {"description": "Incident already resolved"}},
                }
            },
            "/api/incidents/{id}/resolve": {
                "post": {
                    "summary": "Resolve an incident",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"notes": {"type": "string"}}}}}},
                    "responses": {"200": json_ok, "404": {"description": "Incident not found"}},
                }
            },
            "/api/silences": {
                "get": {
                    "summary": "List active maintenance silence windows",
                    "parameters": [{"name": "include_expired", "in": "query", "schema": {"type": "boolean"}}],
                    "responses": {"200": json_ok, "401": auth_err},
                },
                "post": {
                    "summary": "Create a runtime maintenance silence window",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}},
                    "responses": {"201": json_ok, "400": bad_req},
                },
            },
            "/api/silences/{id}": {
                "delete": {
                    "summary": "Remove a runtime silence window",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": json_ok, "400": bad_req, "404": {"description": "Silence not found"}},
                }
            },
            "/api/forecast": {
                "get": {
                    "summary": "Linear-regression disk exhaustion ETA, memory drift flag, and CPU trend",
                    "parameters": [hours_param, host_param],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/audit": {
                "get": {
                    "summary": "Recent operator and system audit log entries",
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "default": 50}}],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/logs": {
                "get": {
                    "summary": "Recent log watcher regex matches and watch statuses",
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "default": 50, "maximum": 500}}],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/ports": {
                "get": {
                    "summary": "Active listening inet sockets with PID and process name",
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "default": 25, "maximum": 200}}],
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/config": {
                "get": {
                    "summary": "Active configuration with all secrets and webhook URLs redacted",
                    "responses": {"200": json_ok, "401": auth_err},
                }
            },
            "/api/config/thresholds": {
                "post": {
                    "summary": "Validate and atomically update warning/critical thresholds and trigger hot-reload",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "cpu_limit": {"type": "number"},
                                        "cpu_critical": {"type": "number"},
                                        "memory_limit": {"type": "number"},
                                        "memory_critical": {"type": "number"},
                                        "disk_limit": {"type": "number"},
                                        "disk_critical": {"type": "number"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": json_ok, "400": bad_req, "503": {"description": "Threshold updater unavailable"}},
                }
            },
            "/api/report": {
                "get": {
                    "summary": "Downloadable Executive Health & SLA Report (html, md, or json)",
                    "parameters": [
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["html", "md", "json"], "default": "html"}},
                        hours_param,
                        host_param,
                    ],
                    "responses": {"200": {"description": "Generated report"}, "400": bad_req},
                }
            },
            "/api/ingest": {
                "post": {
                    "summary": "Bearer-authenticated multi-host snapshot ingestion (bypasses Basic Auth)",
                    "security": [{"BearerAuth": []}],
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["metrics"]}}}},
                    "responses": {"200": json_ok, "400": bad_req, "401": auth_err, "413": {"description": "Payload too large"}, "429": {"description": "Rate limit exceeded"}},
                }
            },
            "/api/export.csv": {
                "get": {
                    "summary": "Download historical metric samples as CSV",
                    "parameters": [hours_param, host_param],
                    "responses": {"200": {"description": "CSV export", "content": {"text/csv": {"schema": {"type": "string"}}}}},
                }
            },
            "/api/stream": {
                "get": {
                    "summary": "Server-Sent Events (SSE) real-time telemetry snapshot stream",
                    "parameters": [host_param],
                    "responses": {"200": {"description": "SSE event stream", "content": {"text/event-stream": {"schema": {"type": "string"}}}}},
                }
            },
            "/api/test-alert": {
                "post": {
                    "summary": "Send a test notification to all configured webhook and email channels",
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                    "responses": {"200": json_ok, "429": {"description": "Rate limit exceeded"}},
                }
            },
            "/api/openapi.json": {
                "get": {
                    "summary": "OpenAPI 3.0.3 specification document",
                    "responses": {"200": json_ok},
                }
            },
        },
    }


def build_csv_export(rows):
    buf = io.StringIO()
    fieldnames = [
        "timestamp",
        "cpu",
        "memory",
        "disk",
        "net_sent_kbps",
        "net_recv_kbps",
        "disk_read_kbps",
        "disk_write_kbps",
        "host",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: row.get(k, "") for k in fieldnames})
    return buf.getvalue()


def _prom_escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels):
    if not labels:
        return ""
    pairs = [f'{k}="{_prom_escape(v)}"' for k, v in labels.items()]
    return "{" + ",".join(pairs) + "}"


def build_prometheus_metrics(state, alert_manager=None, fallback_collector=None, db_path=None, disk_critical=90.0):
    """Render current multi-host telemetry, probes, custom metrics, forecasts, and alert counts in Prometheus format."""
    snapshots = state.get_all_snapshots()
    if not snapshots and fallback_collector is not None:
        snap = fallback_collector()
        if snap:
            state.update(snap)
            snapshots = state.get_all_snapshots()

    host_statuses = {h["host"]: h for h in state.get_hosts_status()}
    active_counts = alert_manager.get_active_alert_counts() if alert_manager is not None else {}

    lines = []

    def add_metric(name, help_text, samples):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        for labels, val in samples:
            lines.append(f"{name}{_format_labels(labels)} {val}")

    online_samples = []
    cpu_samples = []
    mem_samples = []
    disk_pct_samples = []
    disk_used_samples = []
    disk_total_samples = []
    net_sent_samples = []
    net_recv_samples = []
    disk_read_samples = []
    disk_write_samples = []
    ep_up_samples = []
    ep_lat_samples = []
    probe_up_samples = []
    probe_lat_samples = []
    tls_days_samples = []
    custom_samples = []
    disk_eta_samples = []
    mem_drift_samples = []
    alert_samples = []
    seen_alert_hosts = set()

    for host_name in sorted(snapshots.keys()):
        snap = snapshots[host_name]
        status = host_statuses.get(host_name, {"online": True})
        online_samples.append(({"host": host_name}, 1 if status.get("online", True) else 0))
        seen_alert_hosts.add(host_name)
        host_disk_crit = float(disk_critical)

        for m in snap.get("metrics") or []:
            m_name = m.get("name")
            if m_name == "CPU" and m.get("usage") is not None:
                cpu_samples.append(({"host": host_name}, f"{float(m['usage']):.2f}"))
            elif m_name == "Memory" and m.get("usage") is not None:
                mem_samples.append(({"host": host_name}, f"{float(m['usage']):.2f}"))
            elif m_name == "Disk":
                if m.get("critical") is not None:
                    try:
                        host_disk_crit = float(m["critical"])
                    except (TypeError, ValueError):
                        pass
                if m.get("usage") is not None and not snap.get("disks"):
                    disk_pct_samples.append(
                        ({"host": host_name, "mountpoint": "primary", "device": "primary", "fstype": ""}, f"{float(m['usage']):.2f}")
                    )

        for d in snap.get("disks") or []:
            labels = {
                "host": host_name,
                "mountpoint": d.get("mountpoint", ""),
                "device": d.get("device", ""),
                "fstype": d.get("fstype", ""),
            }
            disk_pct_samples.append((labels, f"{float(d.get('usage', 0.0)):.2f}"))
            if d.get("used_gb") is not None:
                used_bytes = int(float(d["used_gb"]) * (1024 ** 3))
                disk_used_samples.append(({"host": host_name, "mountpoint": d.get("mountpoint", "")}, used_bytes))
            if d.get("total_gb") is not None:
                total_bytes = int(float(d["total_gb"]) * (1024 ** 3))
                disk_total_samples.append(({"host": host_name, "mountpoint": d.get("mountpoint", "")}, total_bytes))

        io_rates = snap.get("io_rates") or {}
        if io_rates:
            net_sent_samples.append(({"host": host_name}, f"{float(io_rates.get('net_sent_kbps', 0.0)):.2f}"))
            net_recv_samples.append(({"host": host_name}, f"{float(io_rates.get('net_recv_kbps', 0.0)):.2f}"))
            disk_read_samples.append(({"host": host_name}, f"{float(io_rates.get('disk_read_kbps', 0.0)):.2f}"))
            disk_write_samples.append(({"host": host_name}, f"{float(io_rates.get('disk_write_kbps', 0.0)):.2f}"))

        for ep in snap.get("endpoints") or []:
            ep_labels = {
                "host": host_name,
                "name": ep.get("name", ""),
                "url": ep.get("url", ""),
            }
            ep_up_samples.append((ep_labels, 1 if ep.get("ok") else 0))
            if ep.get("latency_ms") is not None:
                ep_lat_samples.append((ep_labels, f"{float(ep['latency_ms']):.2f}"))

        for pr in snap.get("probes") or []:
            p_type = str(pr.get("type") or "probe").lower()
            p_target = pr.get("url") or pr.get("target") or ""
            p_labels = {
                "host": host_name,
                "name": pr.get("name", ""),
                "type": p_type,
                "target": p_target,
            }
            probe_up_samples.append((p_labels, 1 if pr.get("ok") else 0))
            if pr.get("latency_ms") is not None:
                probe_lat_samples.append((p_labels, f"{float(pr['latency_ms']):.2f}"))
            if p_type == "tls" and pr.get("days_remaining") is not None:
                tls_labels = {
                    "host": host_name,
                    "name": pr.get("name", ""),
                    "target": p_target,
                }
                tls_days_samples.append((tls_labels, f"{float(pr['days_remaining']):.2f}"))

        for cm in snap.get("custom_metrics") or []:
            if cm.get("name") and cm.get("value") is not None:
                try:
                    c_val = float(cm["value"])
                except (TypeError, ValueError):
                    continue
                if math.isfinite(c_val):
                    custom_samples.append(({"host": host_name, "name": str(cm["name"])}, f"{c_val:.4f}"))

        if db_path is not None:
            fc = forecasting.forecast_from_db(
                hours=24,
                host=host_name,
                db_path=db_path,
                disk_critical=host_disk_crit,
            )
            days_left = (fc.get("disk") or {}).get("days_to_critical")
            if days_left is not None:
                disk_eta_samples.append(({"host": host_name}, f"{float(days_left):.2f}"))
            mem_slope = (fc.get("memory") or {}).get("slope_pct_per_hour")
            if mem_slope is not None:
                mem_drift_samples.append(({"host": host_name}, f"{float(mem_slope):.4f}"))

        anom_count = len(snap.get("anomalies") or [])
        warn_count = active_counts.get((host_name, "WARNING"), 0) + (active_counts.get(("", "WARNING"), 0) if len(snapshots) == 1 else 0)
        crit_count = active_counts.get((host_name, "CRITICAL"), 0) + (active_counts.get(("", "CRITICAL"), 0) if len(snapshots) == 1 else 0)
        alert_samples.append(({"host": host_name, "severity": "WARNING"}, warn_count))
        alert_samples.append(({"host": host_name, "severity": "CRITICAL"}, crit_count))
        alert_samples.append(({"host": host_name, "severity": "ANOMALY"}, anom_count))

    for (host_name, severity), count in sorted(active_counts.items()):
        resolved_host = host_name or database.default_host()
        if resolved_host not in seen_alert_hosts:
            alert_samples.append(({"host": resolved_host, "severity": severity}, count))

    add_metric("server_health_host_online", "Whether a monitored host heartbeat is fresh (1=online, 0=stale).", online_samples)
    add_metric("server_health_cpu_usage_percent", "CPU utilization percentage.", cpu_samples)
    add_metric("server_health_memory_usage_percent", "Memory utilization percentage.", mem_samples)
    add_metric("server_health_disk_usage_percent", "Disk utilization percentage per mountpoint.", disk_pct_samples)
    add_metric("server_health_disk_used_bytes", "Disk space used in bytes per mountpoint.", disk_used_samples)
    add_metric("server_health_disk_total_bytes", "Total disk space in bytes per mountpoint.", disk_total_samples)
    add_metric("server_health_net_sent_kbps", "Network transmit throughput in KB/s.", net_sent_samples)
    add_metric("server_health_net_recv_kbps", "Network receive throughput in KB/s.", net_recv_samples)
    add_metric("server_health_disk_read_kbps", "Disk read throughput in KB/s.", disk_read_samples)
    add_metric("server_health_disk_write_kbps", "Disk write throughput in KB/s.", disk_write_samples)
    add_metric("server_health_endpoint_up", "HTTP health check status (1=up, 0=down).", ep_up_samples)
    add_metric("server_health_endpoint_latency_ms", "HTTP health check latency in milliseconds.", ep_lat_samples)
    add_metric("server_health_probe_up", "Synthetic probe status (1=up, 0=down).", probe_up_samples)
    add_metric("server_health_probe_latency_ms", "Synthetic probe latency in milliseconds.", probe_lat_samples)
    add_metric("server_health_tls_cert_days_remaining", "Days remaining until TLS certificate expiry.", tls_days_samples)
    add_metric("server_health_custom_metric", "Custom metric reported by enabled plugins.", custom_samples)
    add_metric("server_health_disk_days_to_critical", "Projected days until disk reaches critical threshold.", disk_eta_samples)
    add_metric("server_health_memory_drift_pct_per_hour", "Linear-regression memory usage drift rate (%/hour).", mem_drift_samples)
    add_metric("server_health_active_alerts", "Active alert and anomaly count by host and severity.", alert_samples)

    return "\n".join(lines) + "\n"


def format_sse_event(event, data, event_id=None):
    lines = []
    if event:
        lines.append(f"event: {event}")
    if event_id is not None:
        lines.append(f"id: {event_id}")
    payload = data if isinstance(data, str) else json.dumps(data)
    for line in payload.splitlines():
        lines.append(f"data: {line}")
    return "\n".join(lines) + "\n\n"


class SharedMonitorState:
    """Thread-safe multi-host container for live telemetry snapshots & SSE notifications."""

    def __init__(self, stale_after_seconds=15.0):
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._hosts = {}
        self._last_seen = {}
        self._latest_host = None
        self._version = 0
        self._stale_after_seconds = max(1.0, float(stale_after_seconds))

    def set_stale_after(self, seconds):
        with self._cond:
            self._stale_after_seconds = max(1.0, float(seconds))
            self._cond.notify_all()

    @property
    def stale_after_seconds(self):
        with self._lock:
            return self._stale_after_seconds

    def notify_shutdown(self):
        with self._cond:
            self._cond.notify_all()

    def update(self, snapshot, host=None, seen_at=None):
        snap = dict(snapshot or {})
        sys_info = dict(snap.get("system") or {})
        host_name = (
            (host or "").strip()
            or (snap.get("host") or "").strip()
            or (sys_info.get("hostname") or "").strip()
            or database.default_host()
        )
        snap["host"] = host_name
        sys_info.setdefault("hostname", host_name)
        snap["system"] = sys_info
        ts = time.time() if seen_at is None else float(seen_at)

        with self._cond:
            self._hosts[host_name] = snap
            self._last_seen[host_name] = ts
            self._latest_host = host_name
            self._version += 1
            self._cond.notify_all()
        return host_name

    def version(self):
        with self._lock:
            return self._version

    def get(self, host=None):
        with self._lock:
            if host and str(host).strip().lower() not in ("", "all"):
                target = self._hosts.get(str(host).strip())
                return dict(target) if target is not None else {}
            if self._latest_host is None:
                return {}
            return dict(self._hosts[self._latest_host])

    def get_all_snapshots(self):
        with self._lock:
            return {k: dict(v) for k, v in self._hosts.items()}

    def get_hosts_status(self, stale_after_seconds=None, now=None):
        now_ts = time.time() if now is None else float(now)
        with self._lock:
            threshold = self._stale_after_seconds if stale_after_seconds is None else float(stale_after_seconds)
            statuses = []
            for host_name in sorted(self._hosts.keys()):
                last_seen = self._last_seen.get(host_name, 0.0)
                age = max(0.0, now_ts - last_seen)
                is_stale = age > threshold
                sys_info = self._hosts[host_name].get("system") or {}
                statuses.append(
                    {
                        "host": host_name,
                        "online": not is_stale,
                        "stale": is_stale,
                        "last_seen": datetime.fromtimestamp(last_seen).strftime("%Y-%m-%d %H:%M:%S"),
                        "seconds_since_heartbeat": round(age, 1),
                        "stale_after_seconds": threshold,
                        "os": sys_info.get("os", ""),
                        "uptime": sys_info.get("uptime", ""),
                        "cpu_cores": sys_info.get("cpu_cores"),
                    }
                )
            return statuses

    def wait_for_update(self, last_version, timeout=1.0, stop_event=None):
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._version <= last_version:
                if stop_event is not None and stop_event.is_set():
                    return self._version
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self._version
                self._cond.wait(timeout=min(remaining, 0.5))
            return self._version


def _validate_ingest_payload(payload):
    if not isinstance(payload, dict):
        return "Payload must be a JSON object."
    metrics = payload.get("metrics")
    if not isinstance(metrics, list) or not metrics:
        return "'metrics' must be a non-empty list."
    for item in metrics:
        if not isinstance(item, dict) or not item.get("name"):
            return "Each metric entry must be an object with a 'name'."
        try:
            float(item["usage"])
        except (KeyError, TypeError, ValueError):
            return f"Metric '{item.get('name')}' must include numeric 'usage'."
    return None


def _extract_metric(metrics, name):
    for m in metrics:
        if m.get("name") == name:
            return float(m.get("usage", 0.0))
    return 0.0


class _StoppableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_class, state):
        self.stop_event = threading.Event()
        self._state = state
        super().__init__(server_address, handler_class)

    def shutdown(self):
        self.stop_event.set()
        self._state.notify_shutdown()
        super().shutdown()


def create_server(
    state,
    host="127.0.0.1",
    port=8080,
    db_path=database.DB_PATH,
    fallback_collector=None,
    api_token=None,
    token_provider=None,
    alert_manager=None,
    anomaly_detector=None,
    stale_after_seconds=None,
    alert_callback=None,
    max_body_bytes=MAX_INGEST_BYTES,
    rate_limits=None,
    web_auth=None,
    web_auth_provider=None,
    disk_critical=90.0,
    disk_critical_provider=None,
    static_dir=STATIC_DIR,
    log_watcher=None,
    ports_collector=None,
    config_provider=None,
    threshold_updater=None,
    config_reload_callback=None,
):
    if stale_after_seconds is not None:
        state.set_stale_after(stale_after_seconds)

    started_at = time.monotonic()
    body_limit = max(1, int(max_body_bytes))
    rate_limiter = RateLimiter(limits=rate_limits)
    resolved_static_dir = Path(static_dir)
    active_ports_collector = ports_collector or telemetry.collect_listening_ports

    def _expected_token():
        if token_provider is not None:
            return (token_provider() or "").strip()
        if api_token is not None:
            return str(api_token).strip()
        return (os.environ.get("HEALTH_API_TOKEN") or "").strip()

    def _current_web_auth():
        raw = web_auth_provider() if web_auth_provider is not None else (web_auth or {})
        enabled = bool((raw or {}).get("enabled", False))
        username = str((raw or {}).get("username") or "admin").strip() or "admin"
        env_pw = os.environ.get("HEALTH_WEB_PASSWORD")
        if env_pw is not None and env_pw != "":
            password = env_pw
        else:
            password = str((raw or {}).get("password") or "")
        return {"enabled": enabled, "username": username, "password": password}

    def _current_disk_critical():
        if disk_critical_provider is not None:
            try:
                return float(disk_critical_provider())
            except (TypeError, ValueError):
                return 90.0
        return float(disk_critical)

    def _build_live_payload(host_filter):
        snap = state.get(host_filter)
        if not snap and fallback_collector is not None and (not host_filter or host_filter.lower() == "all"):
            snap = fallback_collector()
        payload = dict(snap) if snap else {}
        payload["hosts"] = state.get_hosts_status()
        payload["known_hosts"] = database.get_hosts(db_path=db_path)
        return payload

    class HealthHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002 - silence default stderr logs
            logger.debug("Web %s - %s", self.address_string(), format % args)

        def _client_ip(self):
            return self.client_address[0] if self.client_address else "unknown"

        def _actor(self):
            auth_user = getattr(self, "_auth_user", None)
            if auth_user:
                return str(auth_user)
            return f"operator:{self._client_ip()}"

        def _drain_unread_body(self, max_bytes=65536):
            if getattr(self, "_body_read", False):
                return
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return
            try:
                content_len = int(raw_len)
            except ValueError:
                return
            if content_len <= 0:
                return
            remaining = min(content_len, int(max_bytes))
            self._body_read = True
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)

        def _send(self, body_bytes, content_type, status=200, extra_headers=None, cache_control="no-store"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            self.send_header("Cache-Control", cache_control)
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body_bytes:
                self.wfile.write(body_bytes)

        def _send_json(self, payload, status=200, extra_headers=None):
            self._send(
                json.dumps(payload).encode("utf-8"),
                "application/json; charset=utf-8",
                status=status,
                extra_headers=extra_headers,
            )

        def _serve_static_file(self, file_path):
            data = file_path.read_bytes()
            etag = _etag_for_bytes(data)
            cache_ctrl = "public, max-age=0, must-revalidate"
            if _etag_matches(self.headers.get("If-None-Match"), etag):
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", cache_ctrl)
                self.end_headers()
                return
            self._send(
                data,
                _guess_mime_type(file_path),
                status=200,
                extra_headers={"ETag": etag},
                cache_control=cache_ctrl,
            )

        def _check_basic_auth(self):
            cfg = _current_web_auth()
            if not cfg["enabled"]:
                self._auth_user = None
                return True
            if not cfg["password"]:
                self._drain_unread_body(max_bytes=65536)
                self._send_json(
                    {"error": "Web authentication password is not configured."},
                    status=401,
                    extra_headers={"WWW-Authenticate": 'Basic realm="Server Health Monitor"'},
                )
                return False
            auth_header = self.headers.get("Authorization") or ""
            scheme, _, encoded = auth_header.partition(" ")
            if scheme.lower() != "basic" or not encoded:
                self._drain_unread_body(max_bytes=65536)
                self._send_json(
                    {"error": "Authentication required."},
                    status=401,
                    extra_headers={"WWW-Authenticate": 'Basic realm="Server Health Monitor"'},
                )
                return False
            try:
                decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                self._drain_unread_body(max_bytes=65536)
                self._send_json(
                    {"error": "Invalid Basic authentication header."},
                    status=401,
                    extra_headers={"WWW-Authenticate": 'Basic realm="Server Health Monitor"'},
                )
                return False
            user, sep, password = decoded.partition(":")
            user_ok = hmac.compare_digest(user.encode("utf-8"), cfg["username"].encode("utf-8"))
            pw_ok = hmac.compare_digest(password.encode("utf-8"), cfg["password"].encode("utf-8"))
            if not (sep and user_ok and pw_ok):
                self._drain_unread_body(max_bytes=65536)
                self._send_json(
                    {"error": "Invalid credentials."},
                    status=401,
                    extra_headers={"WWW-Authenticate": 'Basic realm="Server Health Monitor"'},
                )
                return False
            self._auth_user = user
            return True

        def _read_json_body(self):
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            raw_len_header = self.headers.get("Content-Length")
            if "chunked" in te and raw_len_header is None:
                return None, ("Content-Length header is required.", 411)
            raw_len = raw_len_header if raw_len_header is not None else "0"
            try:
                content_len = int(raw_len)
            except ValueError:
                return None, ("Invalid Content-Length header.", 400)
            if content_len < 0:
                return None, ("Invalid Content-Length header.", 400)
            if content_len > body_limit:
                self._drain_unread_body(max_bytes=body_limit + 65536)
                return None, (f"Payload too large (max {body_limit} bytes).", 413)
            if content_len == 0:
                self._body_read = True
                return {}, None
            raw = self.rfile.read(content_len)
            self._body_read = True
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None, ("Invalid JSON body.", 400)
            if not isinstance(parsed, dict):
                return None, ("JSON body must be an object.", 400)
            return parsed, None

        def _check_bearer_auth(self):
            expected = _expected_token()
            if not expected:
                return False, "Ingest API token is not configured."
            auth = self.headers.get("Authorization") or ""
            scheme, _, supplied = auth.partition(" ")
            if scheme.lower() != "bearer" or not supplied:
                return False, "Missing bearer token."
            if not hmac.compare_digest(supplied.strip(), expected):
                return False, "Invalid bearer token."
            return True, None

        def _check_rate_limit(self, bucket):
            allowed, retry_after = rate_limiter.allow(bucket, self._client_ip())
            if not allowed:
                self._drain_unread_body(max_bytes=65536)
                self._send_json(
                    {"error": f"Rate limit exceeded for '{bucket}'. Retry in {retry_after}s."},
                    status=429,
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return False
            return True

        def do_GET(self):  # noqa: N802
            self._body_read = False
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            try:
                hours = max(1, min(720, int(qs.get("hours", ["24"])[0])))
            except ValueError:
                hours = 24
            host_param = (qs.get("host", ["all"])[0] or "all").strip()
            db_host = None if host_param.lower() == "all" else host_param

            if parsed.path == "/healthz":
                db_health = database.check_db_health(db_path=db_path)
                hosts_status = state.get_hosts_status()
                online_count = sum(1 for h in hosts_status if h.get("online"))
                last_age = min((h["seconds_since_heartbeat"] for h in hosts_status), default=None)
                healthy = bool(db_health.get("connected"))
                payload = {
                    "status": "ok" if healthy else "degraded",
                    "version": "7.0",
                    "uptime_seconds": round(max(0.0, time.monotonic() - started_at), 2),
                    "database": db_health,
                    "collector": {
                        "hosts_total": len(hosts_status),
                        "hosts_online": online_count,
                        "stale_after_seconds": state.stale_after_seconds,
                        "last_update_age_seconds": last_age,
                    },
                }
                self._send_json(payload, status=200 if healthy else 503)
                return

            if not self._check_basic_auth():
                return

            if parsed.path in ("/", "/index.html"):
                index_file = resolved_static_dir / "index.html"
                if index_file.is_file():
                    self._serve_static_file(index_file)
                else:
                    self._send(DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return

            if parsed.path.startswith("/static/"):
                raw_subpath = parsed.path[len("/static/"):]
                asset_path, err_status = _resolve_static_asset(raw_subpath, static_dir=resolved_static_dir)
                if err_status is not None:
                    msg = "Forbidden" if err_status == 403 else "Not found"
                    self._send_json({"error": msg}, status=err_status)
                    return
                self._serve_static_file(asset_path)
                return

            if parsed.path == "/api/openapi.json":
                self._send_json(build_openapi_spec())
                return

            if parsed.path == "/api/live":
                self._send_json(_build_live_payload(host_param))
                return

            if parsed.path == "/api/hosts":
                self._send_json(
                    {
                        "hosts": state.get_hosts_status(),
                        "known_hosts": database.get_hosts(db_path=db_path),
                        "stale_after_seconds": state.stale_after_seconds,
                    }
                )
                return

            if parsed.path == "/api/history":
                samples = database.get_history(hours=hours, limit=500, db_path=db_path, host=db_host)
                summary = database.get_summary(hours=hours, db_path=db_path, host=db_host)
                resolution = "hourly" if any(s.get("resolution") == "hourly" for s in samples) else "raw"
                det = anomaly_detector
                anomalies = telemetry.AnomalyDetector.evaluate_series(
                    samples,
                    window_size=det.window_size if det else 30,
                    z_threshold=det.z_threshold if det else 3.0,
                    min_samples=det.min_samples if det else 10,
                    min_std_percent=det.min_std_percent if det else 1.0,
                )
                self._send_json(
                    {
                        "hours": hours,
                        "host": host_param,
                        "resolution": resolution,
                        "summary": summary,
                        "samples": samples,
                        "anomalies": anomalies,
                    }
                )
                return

            if parsed.path == "/api/forecast":
                fc = forecasting.forecast_from_db(
                    hours=hours,
                    host=db_host,
                    db_path=db_path,
                    disk_critical=_current_disk_critical(),
                )
                self._send_json(fc)
                return

            if parsed.path == "/api/audit":
                try:
                    limit = max(1, min(500, int(qs.get("limit", ["50"])[0])))
                except ValueError:
                    limit = 50
                events = database.get_audit_log(limit=limit, db_path=db_path)
                self._send_json({"limit": limit, "count": len(events), "events": events})
                return

            if parsed.path == "/api/logs":
                try:
                    limit = max(1, min(500, int(qs.get("limit", ["50"])[0])))
                except ValueError:
                    limit = 50
                if log_watcher is None:
                    self._send_json({"limit": limit, "count": 0, "events": [], "watches": []})
                    return
                events = log_watcher.get_recent_matches(limit=limit)
                watches = log_watcher.get_status()
                self._send_json({"limit": limit, "count": len(events), "events": events, "watches": watches})
                return

            if parsed.path == "/api/ports":
                try:
                    limit = max(1, min(200, int(qs.get("limit", ["25"])[0])))
                except ValueError:
                    limit = 25
                ports = active_ports_collector(limit=limit)
                self._send_json({"limit": limit, "count": len(ports), "ports": ports})
                return

            if parsed.path == "/api/config":
                raw_cfg = config_provider() if config_provider is not None else {}
                self._send_json(sanitize_config(raw_cfg))
                return

            if parsed.path == "/api/alerts":
                alerts = database.get_recent_alerts(hours=hours, limit=200, db_path=db_path, host=db_host)
                self._send_json({"hours": hours, "host": host_param, "alerts": alerts})
                return

            if parsed.path == "/api/slo":
                slo = database.compute_slo(hours=hours, host=db_host, db_path=db_path)
                self._send_json(slo)
                return

            if parsed.path == "/api/incidents":
                status_param = (qs.get("status", ["all"])[0] or "all").strip().lower()
                raw_hours = qs.get("hours", [None])[0]
                inc_hours = None
                if raw_hours is not None and str(raw_hours).strip() != "":
                    try:
                        inc_hours = max(1, min(720, int(raw_hours)))
                    except ValueError:
                        inc_hours = None
                try:
                    limit = max(1, min(1000, int(qs.get("limit", ["200"])[0])))
                except ValueError:
                    limit = 200
                incidents = database.get_incidents(
                    status=status_param,
                    hours=inc_hours,
                    host=db_host,
                    limit=limit,
                    db_path=db_path,
                )
                counts = {
                    "open": sum(1 for i in incidents if i.get("status") == "open"),
                    "acknowledged": sum(1 for i in incidents if i.get("status") == "acknowledged"),
                    "resolved": sum(1 for i in incidents if i.get("status") == "resolved"),
                }
                self._send_json(
                    {
                        "status": status_param,
                        "host": host_param,
                        "hours": inc_hours,
                        "counts": counts,
                        "incidents": incidents,
                    }
                )
                return

            if parsed.path == "/api/silences":
                include_expired = (qs.get("include_expired", ["0"])[0] or "").lower() in ("1", "true", "yes")
                silences = alert_manager.get_silences(include_expired=include_expired) if alert_manager is not None else []
                self._send_json(
                    {
                        "silences": silences,
                        "active_count": sum(1 for s in silences if s.get("active")),
                    }
                )
                return

            if parsed.path == "/api/report":
                fmt = (qs.get("format", ["html"])[0] or "html").strip().lower()
                try:
                    content, content_type, ext = reporting.generate_report(
                        fmt=fmt,
                        hours=hours,
                        host=db_host,
                        db_path=db_path,
                        anomaly_detector=anomaly_detector,
                        disk_critical=_current_disk_critical(),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                    return
                suffix = f"_{_safe_filename_part(db_host)}" if db_host else ""
                self._send(
                    content.encode("utf-8"),
                    content_type,
                    extra_headers={
                        "Content-Disposition": f'attachment; filename="health_report{suffix}_{hours}h.{ext}"'
                    },
                )
                return

            if parsed.path == "/api/export.csv":
                samples = database.get_history(hours=hours, limit=10000, db_path=db_path, host=db_host)
                csv_text = build_csv_export(samples)
                suffix = f"_{_safe_filename_part(db_host)}" if db_host else ""
                self._send(
                    csv_text.encode("utf-8"),
                    "text/csv; charset=utf-8",
                    extra_headers={"Content-Disposition": f'attachment; filename="health_history{suffix}_{hours}h.csv"'},
                )
                return

            if parsed.path == "/api/stream":
                self._handle_sse(host_param)
                return

            if parsed.path == "/metrics":
                body = build_prometheus_metrics(
                    state,
                    alert_manager=alert_manager,
                    fallback_collector=fallback_collector,
                    db_path=db_path,
                    disk_critical=_current_disk_critical(),
                )
                self._send(body.encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")
                return

            self._send_json({"error": "Not found"}, status=404)

        def _handle_sse(self, host_param):
            stop_event = getattr(self.server, "stop_event", None)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            try:
                version = state.version()
                initial = _build_live_payload(host_param)
                self.wfile.write(format_sse_event("snapshot", initial, event_id=version).encode("utf-8"))
                self.wfile.flush()

                last_ping = time.monotonic()
                while stop_event is None or not stop_event.is_set():
                    new_version = state.wait_for_update(version, timeout=1.0, stop_event=stop_event)
                    if stop_event is not None and stop_event.is_set():
                        break
                    if new_version > version:
                        version = new_version
                        payload = _build_live_payload(host_param)
                        self.wfile.write(format_sse_event("snapshot", payload, event_id=version).encode("utf-8"))
                        self.wfile.flush()
                        last_ping = time.monotonic()
                    elif time.monotonic() - last_ping >= SSE_HEARTBEAT_SECONDS:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        last_ping = time.monotonic()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                logger.debug("SSE client disconnected")

        def do_POST(self):  # noqa: N802
            self._body_read = False
            parsed = urlparse(self.path)

            if parsed.path == "/api/ingest":
                if not self._check_rate_limit("ingest"):
                    return

                ok, err = self._check_bearer_auth()
                if not ok:
                    self._drain_unread_body(max_bytes=65536)
                    self._send_json(
                        {"error": err},
                        status=401,
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return

                payload, body_err = self._read_json_body()
                if body_err is not None:
                    msg, status_code = body_err
                    self._send_json({"error": msg}, status=status_code)
                    return

                val_err = _validate_ingest_payload(payload)
                if val_err is not None:
                    self._send_json({"error": val_err}, status=400)
                    return

                sys_info = dict(payload.get("system") or {})
                host_name = (
                    (payload.get("host") or "").strip()
                    or (sys_info.get("hostname") or "").strip()
                    or "unknown-host"
                )
                sys_info.setdefault("hostname", host_name)
                payload["host"] = host_name
                payload["system"] = sys_info
                payload.setdefault("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                io_rates = payload.setdefault(
                    "io_rates",
                    {"net_sent_kbps": 0.0, "net_recv_kbps": 0.0, "disk_read_kbps": 0.0, "disk_write_kbps": 0.0},
                )

                detected = list(payload.get("anomalies") or [])
                if anomaly_detector is not None:
                    server_hits = anomaly_detector.observe_snapshot(payload, host=host_name)
                    seen_keys = {(a.get("metric"), a.get("timestamp")) for a in detected}
                    for hit in server_hits:
                        if (hit.get("metric"), hit.get("timestamp")) not in seen_keys:
                            detected.append(hit)
                payload["anomalies"] = detected

                metrics = payload["metrics"]
                database.log_health_check(
                    _extract_metric(metrics, "CPU"),
                    _extract_metric(metrics, "Memory"),
                    _extract_metric(metrics, "Disk"),
                    db_path=db_path,
                    net_sent_kbps=float(io_rates.get("net_sent_kbps", 0.0)),
                    net_recv_kbps=float(io_rates.get("net_recv_kbps", 0.0)),
                    disk_read_kbps=float(io_rates.get("disk_read_kbps", 0.0)),
                    disk_write_kbps=float(io_rates.get("disk_write_kbps", 0.0)),
                    host=host_name,
                )
                combined_checks = list(payload.get("endpoints") or []) + list(payload.get("probes") or [])
                database.log_endpoint_checks(
                    combined_checks,
                    db_path=db_path,
                    timestamp=payload.get("timestamp"),
                    host=host_name,
                )

                if alert_callback is not None:
                    alert_callback(payload, host_name)

                state.update(payload, host=host_name)
                self._send_json({"status": "accepted", "host": host_name, "anomalies": detected})
                return

            if not self._check_basic_auth():
                return

            if parsed.path == "/api/config/thresholds":
                payload, body_err = self._read_json_body()
                if body_err is not None:
                    msg, status_code = body_err
                    self._send_json({"error": msg}, status=status_code)
                    return

                if threshold_updater is None:
                    self._send_json({"error": "Threshold editing is not configured."}, status=503)
                    return

                try:
                    updated_thresholds = threshold_updater(payload)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                    return
                except OSError as exc:
                    self._send_json({"error": f"Failed to persist configuration: {exc}"}, status=500)
                    return

                reloaded = False
                if config_reload_callback is not None:
                    reloaded = bool(config_reload_callback())

                detail = ", ".join(f"{k}={v}" for k, v in sorted(updated_thresholds.items()))
                database.log_audit_event(
                    "thresholds_updated",
                    actor=self._actor(),
                    target="config.yaml",
                    detail=detail,
                    db_path=db_path,
                )
                self._send_json({"ok": True, "thresholds": updated_thresholds, "reloaded": reloaded})
                return

            if parsed.path == "/api/test-alert":
                if not self._check_rate_limit("test_alert"):
                    return

                payload, body_err = self._read_json_body()
                if body_err is not None:
                    msg, status_code = body_err
                    self._send_json({"error": msg}, status=status_code)
                    return

                if alert_manager is None:
                    self._send_json(
                        {
                            "ok": False,
                            "configured": False,
                            "message": "Alert manager is not initialized.",
                            "results": [],
                        }
                    )
                    return

                result = alert_manager.send_test_alert(
                    message=payload.get("message"),
                    host=payload.get("host"),
                )
                database.log_audit_event(
                    "test_alert",
                    actor=self._actor(),
                    target=str(payload.get("host") or "all"),
                    detail=str(result.get("message") or ""),
                    db_path=db_path,
                )
                self._send_json(result)
                return

            inc_match = _INCIDENT_ACTION_RE.match(parsed.path)
            if inc_match:
                inc_id = int(inc_match.group(1))
                action = inc_match.group(2)
                payload, body_err = self._read_json_body()
                if body_err is not None:
                    msg, status_code = body_err
                    self._send_json({"error": msg}, status=status_code)
                    return

                notes = payload.get("notes")
                try:
                    if action == "ack":
                        incident = database.acknowledge_incident(inc_id, notes=notes, db_path=db_path)
                    else:
                        incident = database.resolve_incident(inc_id, notes=notes, db_path=db_path)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=409)
                    return

                if incident is None:
                    self._send_json({"error": f"Incident {inc_id} not found."}, status=404)
                    return

                database.log_audit_event(
                    "ack_incident" if action == "ack" else "resolve_incident",
                    actor=self._actor(),
                    target=f"incident:{inc_id}",
                    detail=str(notes or f"host={incident.get('host')} metric={incident.get('metric')}"),
                    db_path=db_path,
                )
                self._send_json({"ok": True, "incident": incident})
                return

            if parsed.path == "/api/silences":
                payload, body_err = self._read_json_body()
                if body_err is not None:
                    msg, status_code = body_err
                    self._send_json({"error": msg}, status=status_code)
                    return

                if alert_manager is None:
                    self._send_json({"error": "Alert manager is not initialized."}, status=503)
                    return

                try:
                    silence = alert_manager.add_silence(
                        ends_at=payload.get("ends_at"),
                        starts_at=payload.get("starts_at"),
                        duration_minutes=payload.get("duration_minutes"),
                        duration_seconds=payload.get("duration_seconds"),
                        host=payload.get("host", "*"),
                        metric=payload.get("metric", "*"),
                        reason=payload.get("reason", "Maintenance window"),
                        source="api",
                    )
                except (TypeError, ValueError) as exc:
                    self._send_json({"error": str(exc)}, status=400)
                    return

                database.log_audit_event(
                    "create_silence",
                    actor=self._actor(),
                    target=f"silence:{silence['id']}",
                    detail=f"host={silence['host']} metric={silence['metric']} reason={silence['reason']}",
                    db_path=db_path,
                )
                self._send_json({"ok": True, "silence": silence}, status=201)
                return

            self._send_json({"error": "Not found"}, status=404)

        def do_DELETE(self):  # noqa: N802
            self._body_read = False
            if not self._check_basic_auth():
                return
            parsed = urlparse(self.path)
            sil_match = _SILENCE_DELETE_RE.match(parsed.path)
            if sil_match:
                if alert_manager is None:
                    self._send_json({"error": "Alert manager is not initialized."}, status=503)
                    return
                silence_id = sil_match.group(1)
                try:
                    removed = alert_manager.remove_silence(silence_id)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                    return
                if removed is None:
                    self._send_json({"error": f"Silence '{silence_id}' not found."}, status=404)
                    return
                database.log_audit_event(
                    "delete_silence",
                    actor=self._actor(),
                    target=f"silence:{silence_id}",
                    detail=f"host={removed.get('host')} metric={removed.get('metric')}",
                    db_path=db_path,
                )
                self._send_json({"ok": True, "deleted": removed})
                return

            self._send_json({"error": "Not found"}, status=404)

    return _StoppableHTTPServer((host, port), HealthHandler, state)


def start_background_server(
    state,
    host="127.0.0.1",
    port=8080,
    db_path=database.DB_PATH,
    fallback_collector=None,
    api_token=None,
    token_provider=None,
    alert_manager=None,
    anomaly_detector=None,
    stale_after_seconds=None,
    alert_callback=None,
    max_body_bytes=MAX_INGEST_BYTES,
    rate_limits=None,
    web_auth=None,
    web_auth_provider=None,
    disk_critical=90.0,
    disk_critical_provider=None,
    static_dir=STATIC_DIR,
    log_watcher=None,
    ports_collector=None,
    config_provider=None,
    threshold_updater=None,
    config_reload_callback=None,
):
    server = create_server(
        state,
        host=host,
        port=port,
        db_path=db_path,
        fallback_collector=fallback_collector,
        api_token=api_token,
        token_provider=token_provider,
        alert_manager=alert_manager,
        anomaly_detector=anomaly_detector,
        stale_after_seconds=stale_after_seconds,
        alert_callback=alert_callback,
        max_body_bytes=max_body_bytes,
        rate_limits=rate_limits,
        web_auth=web_auth,
        web_auth_provider=web_auth_provider,
        disk_critical=disk_critical,
        disk_critical_provider=disk_critical_provider,
        static_dir=static_dir,
        log_watcher=log_watcher,
        ports_collector=ports_collector,
        config_provider=config_provider,
        threshold_updater=threshold_updater,
        config_reload_callback=config_reload_callback,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="web-dashboard")
    thread.start()
    logger.info("Web dashboard listening at http://%s:%d", host, port)
    return server
