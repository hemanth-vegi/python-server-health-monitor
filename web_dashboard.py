"""Zero-dependency local Web Observability Dashboard (v3.0).

Serves an interactive dark-mode web UI and JSON/CSV APIs using Python's
built-in ThreadingHTTPServer (no extra packages or CDN required).

Endpoints:
- GET /                        -> Live web dashboard HTML
- GET /api/live                -> Latest metrics, drives, I/O, processes, endpoints
- GET /api/history?hours=24    -> Historical samples + summary from SQLite
- GET /api/alerts?hours=24     -> Recent alert & recovery events
- GET /api/export.csv?hours=24 -> Downloadable CSV of historical samples
"""
import csv
import io
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import database

logger = logging.getLogger("server_health.web")

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Server Health Monitor v3.0</title>
<style>
  :root {
    --bg: #0b1020; --card: #121a2f; --border: #223055;
    --text: #e6ecff; --muted: #8ea0c8;
    --ok: #22c55e; --warn: #eab308; --crit: #ef4444; --accent: #38bdf8;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 18px; }
  h1 { font-size: 1.35rem; letter-spacing: 0.2px; }
  .meta { color: var(--muted); font-size: 0.85rem; margin-top: 2px; }
  .controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  button, select, a.btn {
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    padding: 7px 12px; border-radius: 8px; font-size: 0.85rem; cursor: pointer; text-decoration: none;
  }
  button:hover, a.btn:hover { border-color: var(--accent); }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi-title { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.6px; }
  .kpi-val { font-size: 1.7rem; font-weight: 700; margin: 6px 0 4px; }
  .kpi-sub { color: var(--muted); font-size: 0.8rem; }
  .bar-bg { height: 7px; background: #1e2945; border-radius: 99px; overflow: hidden; margin-top: 8px; }
  .bar-fill { height: 100%; border-radius: 99px; transition: width 0.3s ease; }
  .ok { color: var(--ok); } .warn { color: var(--warn); } .crit { color: var(--crit); }
  .bg-ok { background: var(--ok); } .bg-warn { background: var(--warn); } .bg-crit { background: var(--crit); }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 14px; margin-bottom: 16px; }
  .card h2 { font-size: 0.95rem; margin-bottom: 10px; color: #c7d6ff; display: flex; justify-content: space-between; align-items: center; }
  canvas { width: 100%; height: 220px; display: block; }
  .legend { display: flex; gap: 14px; font-size: 0.8rem; color: var(--muted); }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 5px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th, td { text-align: left; padding: 7px 6px; border-bottom: 1px solid #1b2644; }
  th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
  .badge { padding: 2px 7px; border-radius: 99px; font-size: 0.72rem; font-weight: 700; }
  .b-ok { background: rgba(34,197,94,0.16); color: var(--ok); }
  .b-warn { background: rgba(234,179,8,0.16); color: var(--warn); }
  .b-crit { background: rgba(239,68,68,0.16); color: var(--crit); }
  .empty { color: var(--muted); font-size: 0.85rem; padding: 8px 0; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Server Health Monitor <span style="color:var(--accent)">v3.0</span></h1>
      <div class="meta" id="sys-meta">Loading host info...</div>
    </div>
    <div class="controls">
      <select id="hours-select">
        <option value="1">Last 1h</option>
        <option value="6">Last 6h</option>
        <option value="24" selected>Last 24h</option>
        <option value="168">Last 7d</option>
      </select>
      <a class="btn" id="csv-link" href="/api/export.csv?hours=24">Export CSV</a>
      <button id="refresh-btn">Refresh</button>
    </div>
  </header>

  <section class="grid-kpi" id="kpi-grid"></section>

  <section class="card" style="margin-bottom: 16px;">
    <h2>
      <span>Resource History</span>
      <span class="legend">
        <span><i class="dot" style="background:#38bdf8"></i>CPU</span>
        <span><i class="dot" style="background:#a855f7"></i>Memory</span>
        <span><i class="dot" style="background:#22c55e"></i>Disk</span>
      </span>
    </h2>
    <canvas id="history-chart"></canvas>
  </section>

  <section class="grid-2">
    <div class="card">
      <h2>Top Processes</h2>
      <div id="proc-container" class="empty">Loading...</div>
    </div>
    <div class="card">
      <h2>Drives &amp; Service Health</h2>
      <div id="drives-container" class="empty">Loading...</div>
      <div id="endpoints-container" style="margin-top: 12px;"></div>
    </div>
  </section>

  <section class="card">
    <h2>Recent Alerts &amp; Recoveries</h2>
    <div id="alerts-container" class="empty">No alerts recorded in this window.</div>
  </section>
</div>

<script>
const hoursSel = document.getElementById('hours-select');
const csvLink = document.getElementById('csv-link');

function sevClass(val, warn, crit) {
  if (val >= crit) return 'crit';
  if (val >= warn) return 'warn';
  return 'ok';
}

function renderKPIs(live) {
  const grid = document.getElementById('kpi-grid');
  const cards = (live.metrics || []).map(m => {
    const sc = sevClass(m.usage, m.warning, m.critical);
    return `<div class="card">
      <div class="kpi-title">${m.name}</div>
      <div class="kpi-val ${sc}">${m.usage.toFixed(1)}%</div>
      <div class="kpi-sub">${m.detail || ''} (warn ${m.warning}% / crit ${m.critical}%)</div>
      <div class="bar-bg"><div class="bar-fill bg-${sc}" style="width:${Math.min(100, m.usage)}%"></div></div>
    </div>`;
  });

  if (live.io_rates) {
    const io = live.io_rates;
    cards.push(`<div class="card">
      <div class="kpi-title">Network &amp; Disk I/O</div>
      <div class="kpi-val" style="font-size:1.15rem;line-height:1.45;">
        Net: &#8593; ${io.net_sent_kbps.toFixed(1)} / &#8595; ${io.net_recv_kbps.toFixed(1)} KB/s<br/>
        Disk: R ${io.disk_read_kbps.toFixed(1)} / W ${io.disk_write_kbps.toFixed(1)} KB/s
      </div>
      <div class="kpi-sub">Updated ${live.timestamp || ''}</div>
    </div>`);
  }
  grid.innerHTML = cards.join('');
}

function renderProcesses(procs) {
  const el = document.getElementById('proc-container');
  if (!procs || !procs.length) { el.innerHTML = '<div class="empty">No process data.</div>'; return; }
  el.innerHTML = `<table><thead><tr><th>PID</th><th>Process</th><th>CPU %</th><th>Mem %</th></tr></thead><tbody>` +
    procs.map(p => `<tr><td>${p.pid}</td><td>${p.name}</td><td>${p.cpu_percent.toFixed(1)}%</td><td>${p.memory_percent.toFixed(1)}%</td></tr>`).join('') +
    `</tbody></table>`;
}

function renderDrivesAndEndpoints(disks, endpoints) {
  const dEl = document.getElementById('drives-container');
  if (disks && disks.length) {
    dEl.innerHTML = `<table><thead><tr><th>Mount</th><th>Used / Total</th><th>Usage</th></tr></thead><tbody>` +
      disks.map(d => {
        const sc = sevClass(d.usage, d.warning, d.critical);
        return `<tr><td>${d.mountpoint} (${d.fstype})</td><td>${d.used_gb} / ${d.total_gb} GB</td><td class="${sc}">${d.usage.toFixed(1)}%</td></tr>`;
      }).join('') + `</tbody></table>`;
  }
  const eEl = document.getElementById('endpoints-container');
  if (endpoints && endpoints.length) {
    eEl.innerHTML = `<table><thead><tr><th>Service</th><th>Latency</th><th>Status</th></tr></thead><tbody>` +
      endpoints.map(ep => {
        const badge = ep.ok ? `<span class="badge b-ok">UP (${ep.status_code})</span>` : `<span class="badge b-crit">DOWN (${ep.error || ep.status_code})</span>`;
        const lat = ep.latency_ms != null ? `${Math.round(ep.latency_ms)} ms` : '-';
        return `<tr><td title="${ep.url}">${ep.name}</td><td>${lat}</td><td>${badge}</td></tr>`;
      }).join('') + `</tbody></table>`;
  } else {
    eEl.innerHTML = '';
  }
}

function renderAlerts(alerts) {
  const el = document.getElementById('alerts-container');
  if (!alerts || !alerts.length) { el.innerHTML = '<div class="empty">No alerts recorded in this window.</div>'; return; }
  el.innerHTML = `<table><thead><tr><th>Time</th><th>Severity</th><th>Metric</th><th>Message</th></tr></thead><tbody>` +
    alerts.map(a => {
      const b = a.severity === 'CRITICAL' ? 'b-crit' : (a.severity === 'WARNING' ? 'b-warn' : 'b-ok');
      return `<tr><td>${a.timestamp}</td><td><span class="badge ${b}">${a.severity}</span></td><td>${a.metric}</td><td>${a.message}</td></tr>`;
    }).join('') + `</tbody></table>`;
}

function drawChart(rows) {
  const canvas = document.getElementById('history-chart');
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  const w = rect.width, h = rect.height;
  ctx.clearRect(0, 0, w, h);

  const pad = { t: 10, r: 12, b: 24, l: 36 };
  const cw = w - pad.l - pad.r, ch = h - pad.t - pad.b;

  ctx.strokeStyle = '#1e2b4d'; ctx.fillStyle = '#8ea0c8'; ctx.font = '11px system-ui';
  [0, 25, 50, 75, 100].forEach(pct => {
    const y = pad.t + ch - (pct / 100) * ch;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke();
    ctx.fillText(pct + '%', 4, y + 4);
  });

  if (!rows || rows.length < 2) {
    ctx.fillText('Waiting for more samples...', pad.l + 12, pad.t + ch / 2);
    return;
  }

  const series = [
    { key: 'cpu', color: '#38bdf8' },
    { key: 'memory', color: '#a855f7' },
    { key: 'disk', color: '#22c55e' },
  ];
  series.forEach(s => {
    ctx.beginPath();
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 2;
    rows.forEach((r, i) => {
      const x = pad.l + (i / (rows.length - 1)) * cw;
      const y = pad.t + ch - (Math.min(100, Math.max(0, r[s.key])) / 100) * ch;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
  });

  ctx.fillStyle = '#8ea0c8';
  ctx.fillText(rows[0].timestamp.slice(5, 16), pad.l, h - 6);
  const lastLbl = rows[rows.length - 1].timestamp.slice(5, 16);
  ctx.fillText(lastLbl, w - pad.r - ctx.measureText(lastLbl).width, h - 6);
}

async function refreshAll() {
  const hours = hoursSel.value;
  csvLink.href = `/api/export.csv?hours=${hours}`;
  try {
    const [liveRes, histRes, alertsRes] = await Promise.all([
      fetch('/api/live'),
      fetch(`/api/history?hours=${hours}`),
      fetch(`/api/alerts?hours=${hours}`)
    ]);
    const live = await liveRes.json();
    const hist = await histRes.json();
    const alerts = await alertsRes.json();

    if (live.system) {
      document.getElementById('sys-meta').textContent =
        `${live.system.hostname} • ${live.system.os} • ${live.system.cpu_cores} cores • Uptime ${live.system.uptime}`;
    }
    renderKPIs(live);
    renderProcesses(live.processes);
    renderDrivesAndEndpoints(live.disks, live.endpoints);
    drawChart(hist.samples || []);
    renderAlerts(alerts.alerts || []);
  } catch (err) {
    console.error('Refresh error:', err);
  }
}

hoursSel.addEventListener('change', refreshAll);
document.getElementById('refresh-btn').addEventListener('click', refreshAll);
refreshAll();
setInterval(refreshAll, 3000);
</script>
</body>
</html>
"""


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
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: row.get(k, "") for k in fieldnames})
    return buf.getvalue()


class SharedMonitorState:
    """Thread-safe container for the most recent live telemetry snapshot."""

    def __init__(self):
        self._lock = threading.Lock()
        self._snapshot = {}

    def update(self, snapshot):
        with self._lock:
            self._snapshot = snapshot

    def get(self):
        with self._lock:
            return dict(self._snapshot)


def create_server(state, host="127.0.0.1", port=8080, db_path=database.DB_PATH, fallback_collector=None):
    class HealthHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002 - silence default stderr logs
            logger.debug("Web %s - %s", self.address_string(), format % args)

        def _send(self, body_bytes, content_type, status=200, extra_headers=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body_bytes)

        def _send_json(self, payload, status=200):
            self._send(json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8", status=status)

        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            try:
                hours = max(1, min(720, int(qs.get("hours", ["24"])[0])))
            except ValueError:
                hours = 24

            if parsed.path in ("/", "/index.html"):
                self._send(DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return

            if parsed.path == "/api/live":
                snap = state.get()
                if not snap and fallback_collector is not None:
                    snap = fallback_collector()
                self._send_json(snap)
                return

            if parsed.path == "/api/history":
                samples = database.get_history(hours=hours, limit=500, db_path=db_path)
                summary = database.get_summary(hours=hours, db_path=db_path)
                self._send_json({"hours": hours, "summary": summary, "samples": samples})
                return

            if parsed.path == "/api/alerts":
                alerts = database.get_recent_alerts(hours=hours, limit=50, db_path=db_path)
                self._send_json({"hours": hours, "alerts": alerts})
                return

            if parsed.path == "/api/export.csv":
                samples = database.get_history(hours=hours, limit=10000, db_path=db_path)
                csv_text = build_csv_export(samples)
                self._send(
                    csv_text.encode("utf-8"),
                    "text/csv; charset=utf-8",
                    extra_headers={"Content-Disposition": f'attachment; filename="health_history_{hours}h.csv"'},
                )
                return

            self._send_json({"error": "Not found"}, status=404)

    return ThreadingHTTPServer((host, port), HealthHandler)


def start_background_server(state, host="127.0.0.1", port=8080, db_path=database.DB_PATH, fallback_collector=None):
    server = create_server(state, host=host, port=port, db_path=db_path, fallback_collector=fallback_collector)
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="web-dashboard")
    thread.start()
    logger.info("Web dashboard listening at http://%s:%d", host, port)
    return server
