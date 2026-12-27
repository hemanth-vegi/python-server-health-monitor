"""Zero-dependency local Web Observability Dashboard & Collector (v4.0).

Serves an interactive dark-mode web UI, real-time SSE stream, multi-host ingest
API, Prometheus metrics endpoint, and JSON/CSV APIs using Python's built-in
ThreadingHTTPServer (no extra packages or CDN required).

Endpoints:
- GET  /                        -> Live web dashboard HTML
- GET  /api/live?host=...       -> Latest snapshot + live host online/offline status
- GET  /api/hosts               -> Live node heartbeat statuses & known DB hosts
- GET  /api/history?hours=24    -> Historical samples + summary + anomaly markers
- GET  /api/alerts?hours=24     -> Recent alert, anomaly & recovery events
- GET  /api/export.csv?hours=24 -> Downloadable CSV of historical samples
- GET  /api/stream?host=...     -> Server-Sent Events (SSE) real-time snapshot stream
- GET  /metrics                 -> Prometheus text exposition format metrics
- POST /api/ingest              -> Bearer-authenticated multi-host snapshot ingestion
- POST /api/test-alert          -> Trigger a test webhook notification and report status
"""
import csv
import hmac
import io
import json
import logging
import os
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import database
import telemetry

logger = logging.getLogger("server_health.web")

MAX_INGEST_BYTES = 1_048_576  # 1 MiB
SSE_HEARTBEAT_SECONDS = 15.0

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Server Health Monitor v4.0</title>
<style>
  :root {
    --bg: #0b1020; --card: #121a2f; --card-alt: #0f172a; --border: #223055;
    --text: #e6ecff; --muted: #8ea0c8;
    --ok: #22c55e; --warn: #eab308; --crit: #ef4444; --anom: #f97316; --accent: #38bdf8;
    --mem: #a855f7;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
  .wrap { max-width: 1260px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 14px; }
  .title-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  h1 { font-size: 1.35rem; letter-spacing: 0.2px; }
  .meta { color: var(--muted); font-size: 0.84rem; margin-top: 3px; }
  .controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  button, select, input[type="search"], a.btn {
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    padding: 7px 11px; border-radius: 8px; font-size: 0.83rem; cursor: pointer; text-decoration: none;
  }
  input[type="search"] { cursor: text; min-width: 220px; }
  button:hover, select:hover, a.btn:hover, input[type="search"]:focus { border-color: var(--accent); outline: none; }
  button:disabled { opacity: 0.6; cursor: wait; }
  .btn-accent { border-color: rgba(56,189,248,0.55); color: #bae6fd; }
  .conn-pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px;
    border-radius: 99px; font-size: 0.74rem; font-weight: 600; border: 1px solid var(--border);
    background: var(--card);
  }
  .conn-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--muted); }
  .conn-sse .conn-dot { background: var(--ok); box-shadow: 0 0 8px rgba(34,197,94,0.65); }
  .conn-poll .conn-dot { background: var(--warn); }
  .conn-err .conn-dot { background: var(--crit); }
  .node-strip { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 14px; align-items: center; }
  .node-strip-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.5px; margin-right: 2px; }
  .node-pill {
    display: inline-flex; align-items: center; gap: 7px; padding: 5px 10px;
    border-radius: 99px; background: var(--card); border: 1px solid var(--border);
    font-size: 0.8rem; cursor: pointer; color: var(--text);
  }
  .node-pill.active { border-color: var(--accent); background: rgba(56,189,248,0.12); }
  .node-dot { width: 8px; height: 8px; border-radius: 50%; }
  .node-dot.online { background: var(--ok); }
  .node-dot.stale { background: var(--crit); }
  .node-age { color: var(--muted); font-size: 0.74rem; }
  .toast {
    display: none; margin-bottom: 14px; padding: 10px 14px; border-radius: 10px;
    font-size: 0.84rem; border: 1px solid var(--border); background: var(--card);
  }
  .toast.show { display: block; }
  .toast.ok { border-color: rgba(34,197,94,0.5); color: #bbf7d0; background: rgba(34,197,94,0.1); }
  .toast.warn { border-color: rgba(234,179,8,0.5); color: #fef08a; background: rgba(234,179,8,0.1); }
  .toast.crit { border-color: rgba(239,68,68,0.5); color: #fecaca; background: rgba(239,68,68,0.1); }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .kpi-title { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.6px; }
  .kpi-val { font-size: 1.7rem; font-weight: 700; margin: 6px 0 4px; }
  .kpi-sub { color: var(--muted); font-size: 0.8rem; }
  .bar-bg { height: 7px; background: #1e2945; border-radius: 99px; overflow: hidden; margin-top: 8px; }
  .bar-fill { height: 100%; border-radius: 99px; transition: width 0.3s ease; }
  .ok { color: var(--ok); } .warn { color: var(--warn); } .crit { color: var(--crit); } .anom { color: var(--anom); }
  .bg-ok { background: var(--ok); } .bg-warn { background: var(--warn); } .bg-crit { background: var(--crit); }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 14px; margin-bottom: 16px; }
  .card h2 { font-size: 0.95rem; margin-bottom: 10px; color: #c7d6ff; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .chart-wrap { position: relative; width: 100%; }
  canvas { width: 100%; height: 240px; display: block; cursor: crosshair; }
  .chart-tooltip {
    position: absolute; pointer-events: none; display: none; z-index: 20;
    background: rgba(11,16,32,0.96); border: 1px solid #355084; border-radius: 9px;
    padding: 9px 11px; font-size: 0.78rem; line-height: 1.5; min-width: 175px;
    box-shadow: 0 10px 28px rgba(0,0,0,0.45);
  }
  .tt-ts { color: #dbeafe; font-weight: 600; margin-bottom: 4px; border-bottom: 1px solid #1e2b4d; padding-bottom: 3px; }
  .tt-row { display: flex; justify-content: space-between; gap: 14px; }
  .tt-anom { margin-top: 5px; color: #fdba74; font-weight: 600; font-size: 0.74rem; }
  .legend { display: flex; gap: 12px; font-size: 0.79rem; color: var(--muted); align-items: center; flex-wrap: wrap; }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 5px; }
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
  .table-scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th, td { text-align: left; padding: 7px 6px; border-bottom: 1px solid #1b2644; vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; user-select: none; white-space: nowrap; }
  th.sortable { cursor: pointer; }
  th.sortable:hover { color: var(--text); }
  th.sortable[aria-sort="ascending"]::after { content: " ▲"; color: var(--accent); }
  th.sortable[aria-sort="descending"]::after { content: " ▼"; color: var(--accent); }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 99px; font-size: 0.71rem; font-weight: 700; white-space: nowrap; }
  .b-ok { background: rgba(34,197,94,0.16); color: var(--ok); }
  .b-warn { background: rgba(234,179,8,0.16); color: var(--warn); }
  .b-crit { background: rgba(239,68,68,0.16); color: var(--crit); }
  .b-anom { background: rgba(249,115,22,0.18); color: #fb923c; border: 1px solid rgba(249,115,22,0.45); }
  .empty { color: var(--muted); font-size: 0.85rem; padding: 8px 0; }
  .muted { color: var(--muted); }
  @media (max-width: 640px) {
    body { padding: 12px; }
    .grid-2 { grid-template-columns: 1fr; }
    input[type="search"] { min-width: 150px; flex: 1; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="title-row">
        <h1>Server Health Monitor <span style="color:var(--accent)">v4.0</span></h1>
        <span id="conn-pill" class="conn-pill"><span class="conn-dot"></span><span id="conn-text">Connecting...</span></span>
      </div>
      <div class="meta" id="sys-meta">Loading host info...</div>
    </div>
    <div class="controls">
      <select id="host-select" aria-label="Select host">
        <option value="all">All Hosts</option>
      </select>
      <select id="hours-select" aria-label="Select time range">
        <option value="1">Last 1h</option>
        <option value="6">Last 6h</option>
        <option value="24" selected>Last 24h</option>
        <option value="168">Last 7d</option>
      </select>
      <button id="test-webhook-btn" class="btn-accent" type="button">Test Webhook</button>
      <a class="btn" id="csv-link" href="/api/export.csv?hours=24">Export CSV</a>
      <button id="refresh-btn" type="button">Refresh</button>
    </div>
  </header>

  <div id="node-strip" class="node-strip"></div>
  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <section class="grid-kpi" id="kpi-grid"></section>

  <section class="card" style="margin-bottom: 16px;">
    <h2>
      <span>Resource History <span id="anomaly-badge-summary"></span></span>
      <span class="legend">
        <span><i class="dot" style="background:#38bdf8"></i>CPU</span>
        <span><i class="dot" style="background:#a855f7"></i>Memory</span>
        <span><i class="dot" style="background:#22c55e"></i>Disk</span>
        <span><i class="dot" style="background:#f97316"></i>Anomaly Spike</span>
      </span>
    </h2>
    <div class="chart-wrap">
      <canvas id="history-chart" aria-label="Resource history chart"></canvas>
      <div id="chart-tooltip" class="chart-tooltip"></div>
    </div>
  </section>

  <section class="grid-2">
    <div class="card">
      <h2>
        <span>Top Processes</span>
        <span class="muted" style="font-size:0.75rem;font-weight:400;">Click CPU% or Mem% to sort</span>
      </h2>
      <div id="proc-container" class="empty">Loading...</div>
    </div>
    <div class="card">
      <h2>Drives &amp; Service Health</h2>
      <div id="drives-container" class="empty">Loading...</div>
      <div id="endpoints-container" style="margin-top: 12px;"></div>
    </div>
  </section>

  <section class="card">
    <h2>
      <span>Recent Alerts, Anomalies &amp; Recoveries</span>
      <span id="alerts-count" class="muted" style="font-size:0.78rem;font-weight:400;"></span>
    </h2>
    <div class="toolbar">
      <input id="alert-search" type="search" placeholder="Search host, metric, or message..." aria-label="Search alerts" />
      <select id="alert-severity" aria-label="Filter alerts by severity">
        <option value="ALL">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="WARNING">WARNING</option>
        <option value="ANOMALY">ANOMALY</option>
        <option value="RECOVERED">RECOVERED</option>
      </select>
    </div>
    <div id="alerts-container" class="empty">No alerts recorded in this window.</div>
  </section>
</div>

<script>
const hostSel = document.getElementById('host-select');
const hoursSel = document.getElementById('hours-select');
const csvLink = document.getElementById('csv-link');
const testWebhookBtn = document.getElementById('test-webhook-btn');
const toastEl = document.getElementById('toast');
const alertSearchEl = document.getElementById('alert-search');
const alertSevEl = document.getElementById('alert-severity');
const chartCanvas = document.getElementById('history-chart');
const chartTooltip = document.getElementById('chart-tooltip');

let selectedHost = 'all';
let eventSource = null;
let pollTimer = null;
let currentProcesses = [];
let procSort = { key: 'memory_percent', dir: 'desc' };
let currentAlerts = [];
let chartState = { rows: [], anomaliesByIndex: new Map(), pad: { t: 14, r: 14, b: 26, l: 40 }, hoverIdx: -1 };
let lastHistorySync = 0;

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

function sevClass(val, warn, crit) {
  if (val >= crit) return 'crit';
  if (val >= warn) return 'warn';
  return 'ok';
}

function setConnStatus(mode, label) {
  const pill = document.getElementById('conn-pill');
  pill.className = 'conn-pill ' + mode;
  document.getElementById('conn-text').textContent = label;
}

function showToast(kind, message) {
  toastEl.className = 'toast show ' + kind;
  toastEl.textContent = message;
}

function formatAge(seconds) {
  const s = Math.max(0, Math.round(seconds || 0));
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  return Math.floor(s / 3600) + 'h ago';
}

function updateHostControls(hostsStatus, knownHosts) {
  const names = new Set(['all']);
  (hostsStatus || []).forEach(h => { if (h.host) names.add(h.host); });
  (knownHosts || []).forEach(n => { if (n) names.add(n); });
  if (selectedHost !== 'all') names.add(selectedHost);

  const sorted = ['all', ...Array.from(names).filter(n => n !== 'all').sort()];
  const existing = Array.from(hostSel.options).map(o => o.value);
  if (sorted.length !== existing.length || sorted.some((v, i) => v !== existing[i])) {
    hostSel.innerHTML = sorted.map(n =>
      `<option value="${esc(n)}">${n === 'all' ? 'All Hosts' : esc(n)}</option>`
    ).join('');
  }
  hostSel.value = selectedHost;

  const strip = document.getElementById('node-strip');
  if (!hostsStatus || !hostsStatus.length) {
    strip.innerHTML = '<span class="node-strip-label">Nodes</span><span class="muted" style="font-size:0.8rem;">Waiting for host heartbeats...</span>';
    return;
  }
  strip.innerHTML = '<span class="node-strip-label">Nodes</span>' + hostsStatus.map(h => {
    const active = selectedHost === h.host ? ' active' : '';
    const dotCls = h.online ? 'online' : 'stale';
    const statusTxt = h.online ? 'ONLINE' : 'STALE';
    return `<button type="button" class="node-pill${active}" data-host="${esc(h.host)}" title="Last seen: ${esc(h.last_seen || '')} (${statusTxt})">
      <span class="node-dot ${dotCls}"></span>
      <span>${esc(h.host)}</span>
      <span class="node-age">${statusTxt} • ${formatAge(h.seconds_since_heartbeat)}</span>
    </button>`;
  }).join('');

  strip.querySelectorAll('.node-pill').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.host;
      selectedHost = selectedHost === target ? 'all' : target;
      hostSel.value = selectedHost;
      onHostChanged();
    });
  });
}

function renderKPIs(live) {
  const grid = document.getElementById('kpi-grid');
  const activeAnomalies = new Map();
  (live.anomalies || []).forEach(a => activeAnomalies.set(a.metric, a));

  const cards = (live.metrics || []).map(m => {
    const sc = sevClass(m.usage, m.warning, m.critical);
    const anom = activeAnomalies.get(m.name);
    const anomBadge = anom ? `<span class="badge b-anom" title="${esc(anom.message)}">SPIKE z=${Number(anom.z_score).toFixed(1)}</span>` : '';
    return `<div class="card">
      <div class="kpi-head"><div class="kpi-title">${esc(m.name)}</div>${anomBadge}</div>
      <div class="kpi-val ${sc}">${Number(m.usage).toFixed(1)}%</div>
      <div class="kpi-sub">${esc(m.detail || '')} (warn ${esc(m.warning)}% / crit ${esc(m.critical)}%)</div>
      <div class="bar-bg"><div class="bar-fill bg-${sc}" style="width:${Math.min(100, Math.max(0, Number(m.usage)))}%"></div></div>
    </div>`;
  });

  if (live.io_rates) {
    const io = live.io_rates;
    cards.push(`<div class="card">
      <div class="kpi-title">Network &amp; Disk I/O</div>
      <div class="kpi-val" style="font-size:1.12rem;line-height:1.45;">
        Net: &#8593; ${Number(io.net_sent_kbps || 0).toFixed(1)} / &#8595; ${Number(io.net_recv_kbps || 0).toFixed(1)} KB/s<br/>
        Disk: R ${Number(io.disk_read_kbps || 0).toFixed(1)} / W ${Number(io.disk_write_kbps || 0).toFixed(1)} KB/s
      </div>
      <div class="kpi-sub">${esc(live.host || '')} • Updated ${esc(live.timestamp || '')}</div>
    </div>`);
  }
  grid.innerHTML = cards.join('') || '<div class="card"><div class="empty">No live metrics available for this selection.</div></div>';
}

function renderProcesses(procs) {
  currentProcesses = Array.isArray(procs) ? [...procs] : [];
  const el = document.getElementById('proc-container');
  if (!currentProcesses.length) {
    el.innerHTML = '<div class="empty">No process data.</div>';
    return;
  }
  const sorted = [...currentProcesses].sort((a, b) => {
    const av = Number(a[procSort.key] || 0);
    const bv = Number(b[procSort.key] || 0);
    return procSort.dir === 'asc' ? av - bv : bv - av;
  });

  const cpuAria = procSort.key === 'cpu_percent' ? (procSort.dir === 'asc' ? 'ascending' : 'descending') : 'none';
  const memAria = procSort.key === 'memory_percent' ? (procSort.dir === 'asc' ? 'ascending' : 'descending') : 'none';

  el.innerHTML = `<div class="table-scroll"><table><thead><tr>
    <th>PID</th>
    <th>Process</th>
    <th class="sortable" data-sort="cpu_percent" aria-sort="${cpuAria}" tabindex="0">CPU %</th>
    <th class="sortable" data-sort="memory_percent" aria-sort="${memAria}" tabindex="0">Mem %</th>
  </tr></thead><tbody>` +
    sorted.map(p => `<tr>
      <td>${esc(p.pid)}</td>
      <td>${esc(p.name)}</td>
      <td>${Number(p.cpu_percent || 0).toFixed(1)}%</td>
      <td>${Number(p.memory_percent || 0).toFixed(1)}%</td>
    </tr>`).join('') +
    `</tbody></table></div>`;

  el.querySelectorAll('th.sortable').forEach(th => {
    const toggle = () => {
      const key = th.dataset.sort;
      if (procSort.key === key) {
        procSort.dir = procSort.dir === 'desc' ? 'asc' : 'desc';
      } else {
        procSort.key = key;
        procSort.dir = 'desc';
      }
      renderProcesses(currentProcesses);
    };
    th.addEventListener('click', toggle);
    th.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
    });
  });
}

function renderDrivesAndEndpoints(disks, endpoints, anomalies) {
  const anomMap = new Map();
  (anomalies || []).forEach(a => anomMap.set(a.metric, a));

  const dEl = document.getElementById('drives-container');
  if (disks && disks.length) {
    dEl.innerHTML = `<div class="table-scroll"><table><thead><tr><th>Mount</th><th>Used / Total</th><th>Usage</th></tr></thead><tbody>` +
      disks.map(d => {
        const sc = sevClass(d.usage, d.warning, d.critical);
        return `<tr><td>${esc(d.mountpoint)} (${esc(d.fstype)})</td><td>${esc(d.used_gb)} / ${esc(d.total_gb)} GB</td><td class="${sc}">${Number(d.usage).toFixed(1)}%</td></tr>`;
      }).join('') + `</tbody></table></div>`;
  } else {
    dEl.innerHTML = '<div class="empty">No drive details reported.</div>';
  }

  const eEl = document.getElementById('endpoints-container');
  if (endpoints && endpoints.length) {
    eEl.innerHTML = `<div class="table-scroll"><table><thead><tr><th>Service</th><th>Latency</th><th>Status</th></tr></thead><tbody>` +
      endpoints.map(ep => {
        const badge = ep.ok ? `<span class="badge b-ok">UP (${esc(ep.status_code)})</span>` : `<span class="badge b-crit">DOWN (${esc(ep.error || ep.status_code)})</span>`;
        const lat = ep.latency_ms != null ? `${Math.round(ep.latency_ms)} ms` : '-';
        const latAnom = anomMap.get('Latency:' + ep.name);
        const latBadge = latAnom ? ` <span class="badge b-anom" title="${esc(latAnom.message)}">z=${Number(latAnom.z_score).toFixed(1)}</span>` : '';
        return `<tr><td title="${esc(ep.url)}">${esc(ep.name)}</td><td>${esc(lat)}${latBadge}</td><td>${badge}</td></tr>`;
      }).join('') + `</tbody></table></div>`;
  } else {
    eEl.innerHTML = '';
  }
}

function renderAlertsTable() {
  const el = document.getElementById('alerts-container');
  const countEl = document.getElementById('alerts-count');
  const query = (alertSearchEl.value || '').trim().toLowerCase();
  const sevFilter = alertSevEl.value || 'ALL';

  const filtered = currentAlerts.filter(a => {
    if (sevFilter !== 'ALL' && String(a.severity || '').toUpperCase() !== sevFilter) return false;
    if (!query) return true;
    const hay = `${a.host || ''} ${a.metric || ''} ${a.severity || ''} ${a.message || ''} ${a.timestamp || ''}`.toLowerCase();
    return hay.includes(query);
  });

  countEl.textContent = `${filtered.length} of ${currentAlerts.length} shown`;

  if (!filtered.length) {
    el.innerHTML = '<div class="empty">No matching alerts in this window.</div>';
    return;
  }

  el.innerHTML = `<div class="table-scroll"><table><thead><tr><th>Time</th><th>Host</th><th>Severity</th><th>Metric</th><th>Message</th></tr></thead><tbody>` +
    filtered.map(a => {
      const sev = String(a.severity || '').toUpperCase();
      const b = sev === 'CRITICAL' ? 'b-crit' : (sev === 'WARNING' ? 'b-warn' : (sev === 'ANOMALY' ? 'b-anom' : 'b-ok'));
      return `<tr>
        <td>${esc(a.timestamp)}</td>
        <td>${esc(a.host || '-')}</td>
        <td><span class="badge ${b}">${esc(sev)}</span></td>
        <td>${esc(a.metric)}</td>
        <td>${esc(a.message)}</td>
      </tr>`;
    }).join('') + `</tbody></table></div>`;
}

function setHistoryData(rows, anomalies) {
  const map = new Map();
  (anomalies || []).forEach(a => {
    const list = map.get(a.index) || [];
    list.push(a);
    map.set(a.index, list);
  });
  chartState.rows = rows || [];
  chartState.anomaliesByIndex = map;

  const badgeEl = document.getElementById('anomaly-badge-summary');
  const count = (anomalies || []).length;
  badgeEl.innerHTML = count > 0
    ? `<span class="badge b-anom" style="margin-left:8px;">${count} spike${count === 1 ? '' : 's'} detected</span>`
    : '';

  drawChart();
}

function drawChart() {
  const rows = chartState.rows;
  const pad = chartState.pad;
  const dpr = window.devicePixelRatio || 1;
  const rect = chartCanvas.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return;

  chartCanvas.width = rect.width * dpr;
  chartCanvas.height = rect.height * dpr;
  const ctx = chartCanvas.getContext('2d');
  ctx.scale(dpr, dpr);
  const w = rect.width, h = rect.height;
  ctx.clearRect(0, 0, w, h);

  const cw = w - pad.l - pad.r, ch = h - pad.t - pad.b;

  ctx.strokeStyle = '#1e2b4d';
  ctx.fillStyle = '#8ea0c8';
  ctx.font = '11px system-ui';
  [0, 25, 50, 75, 100].forEach(pct => {
    const y = pad.t + ch - (pct / 100) * ch;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke();
    ctx.fillText(pct + '%', 4, y + 4);
  });

  if (!rows || rows.length < 2) {
    ctx.fillText('Waiting for more samples...', pad.l + 12, pad.t + ch / 2);
    return;
  }

  const xFor = i => pad.l + (i / (rows.length - 1)) * cw;
  const yFor = val => pad.t + ch - (Math.min(100, Math.max(0, Number(val || 0))) / 100) * ch;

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
      const x = xFor(i);
      const y = yFor(r[s.key]);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
  });

  // Draw anomaly spike markers
  chartState.anomaliesByIndex.forEach((list, idx) => {
    if (idx < 0 || idx >= rows.length) return;
    const x = xFor(idx);
    list.forEach(a => {
      const val = rows[idx][a.series || 'cpu'];
      const y = yFor(val);
      ctx.beginPath();
      ctx.fillStyle = '#f97316';
      ctx.strokeStyle = '#0b1020';
      ctx.lineWidth = 1.5;
      ctx.arc(x, y, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    });
  });

  // Draw hover crosshair and active dots
  const hi = chartState.hoverIdx;
  if (hi >= 0 && hi < rows.length) {
    const hx = xFor(hi);
    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = 'rgba(148,163,184,0.65)';
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(hx, pad.t); ctx.lineTo(hx, pad.t + ch); ctx.stroke();
    ctx.restore();

    series.forEach(s => {
      const hy = yFor(rows[hi][s.key]);
      ctx.beginPath();
      ctx.fillStyle = s.color;
      ctx.strokeStyle = '#0b1020';
      ctx.lineWidth = 1.5;
      ctx.arc(hx, hy, 4, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    });
  }

  ctx.fillStyle = '#8ea0c8';
  ctx.fillText((rows[0].timestamp || '').slice(5, 16), pad.l, h - 6);
  const lastLbl = (rows[rows.length - 1].timestamp || '').slice(5, 16);
  ctx.fillText(lastLbl, w - pad.r - ctx.measureText(lastLbl).width, h - 6);
}

function handleChartPointer(clientX) {
  const rows = chartState.rows;
  if (!rows || rows.length < 2) {
    chartTooltip.style.display = 'none';
    return;
  }
  const rect = chartCanvas.getBoundingClientRect();
  const pad = chartState.pad;
  const cw = rect.width - pad.l - pad.r;
  const relX = clientX - rect.left - pad.l;
  const ratio = Math.max(0, Math.min(1, relX / Math.max(1, cw)));
  const idx = Math.round(ratio * (rows.length - 1));
  if (idx !== chartState.hoverIdx) {
    chartState.hoverIdx = idx;
    drawChart();
  }
  const row = rows[idx];
  const anoms = chartState.anomaliesByIndex.get(idx) || [];
  const hostLine = selectedHost === 'all' && row.host ? ` <span class="muted">(${esc(row.host)})</span>` : '';
  const anomHtml = anoms.map(a =>
    `<div class="tt-anom">&#9888; ${esc(a.metric)} spike (z=${Number(a.z_score).toFixed(2)})</div>`
  ).join('');

  chartTooltip.innerHTML =
    `<div class="tt-ts">${esc(row.timestamp)}${hostLine}</div>` +
    `<div class="tt-row"><span style="color:#38bdf8">CPU</span><strong>${Number(row.cpu).toFixed(1)}%</strong></div>` +
    `<div class="tt-row"><span style="color:#a855f7">Memory</span><strong>${Number(row.memory).toFixed(1)}%</strong></div>` +
    `<div class="tt-row"><span style="color:#22c55e">Disk</span><strong>${Number(row.disk).toFixed(1)}%</strong></div>` +
    anomHtml;
  chartTooltip.style.display = 'block';

  const ttRect = chartTooltip.getBoundingClientRect();
  const pointX = pad.l + (idx / (rows.length - 1)) * cw;
  let left = pointX + 14;
  if (left + ttRect.width > rect.width - 6) {
    left = Math.max(6, pointX - ttRect.width - 14);
  }
  chartTooltip.style.left = left + 'px';
  chartTooltip.style.top = '18px';
}

chartCanvas.addEventListener('mousemove', e => handleChartPointer(e.clientX));
chartCanvas.addEventListener('touchmove', e => {
  if (e.touches && e.touches[0]) handleChartPointer(e.touches[0].clientX);
}, { passive: true });
chartCanvas.addEventListener('mouseleave', () => {
  chartState.hoverIdx = -1;
  chartTooltip.style.display = 'none';
  drawChart();
});
window.addEventListener('resize', drawChart);

function applyLiveSnapshot(live) {
  if (live.system) {
    const scopeTxt = selectedHost === 'all' ? 'All Hosts view' : `Host: ${selectedHost}`;
    document.getElementById('sys-meta').textContent =
      `${live.system.hostname || live.host || ''} • ${live.system.os || ''} • ${live.system.cpu_cores || '?'} cores • Uptime ${live.system.uptime || '-'} • ${scopeTxt}`;
  } else if (selectedHost !== 'all') {
    document.getElementById('sys-meta').textContent = `Host: ${selectedHost} (awaiting heartbeat)`;
  }
  updateHostControls(live.hosts || [], live.known_hosts || []);
  renderKPIs(live);
  renderProcesses(live.processes);
  renderDrivesAndEndpoints(live.disks, live.endpoints, live.anomalies || []);
}

async function fetchHistoryAndAlerts() {
  const hours = hoursSel.value;
  const hostQ = `&host=${encodeURIComponent(selectedHost)}`;
  csvLink.href = `/api/export.csv?hours=${encodeURIComponent(hours)}${hostQ}`;
  try {
    const [histRes, alertsRes] = await Promise.all([
      fetch(`/api/history?hours=${encodeURIComponent(hours)}${hostQ}`),
      fetch(`/api/alerts?hours=${encodeURIComponent(hours)}${hostQ}`)
    ]);
    const hist = await histRes.json();
    const alerts = await alertsRes.json();
    setHistoryData(hist.samples || [], hist.anomalies || []);
    currentAlerts = alerts.alerts || [];
    renderAlertsTable();
    lastHistorySync = Date.now();
  } catch (err) {
    console.error('History/alerts refresh error:', err);
  }
}

async function refreshAll() {
  const hostQ = `?host=${encodeURIComponent(selectedHost)}`;
  try {
    const liveRes = await fetch(`/api/live${hostQ}`);
    const live = await liveRes.json();
    applyLiveSnapshot(live);
  } catch (err) {
    console.error('Live refresh error:', err);
  }
  await fetchHistoryAndAlerts();
}

function stopPollingFallback() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function startPollingFallback() {
  if (pollTimer !== null) return;
  setConnStatus('conn-poll', 'Polling fallback');
  pollTimer = setInterval(refreshAll, 3000);
}

function connectStream() {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  if (typeof EventSource === 'undefined') {
    startPollingFallback();
    return;
  }
  const url = `/api/stream?host=${encodeURIComponent(selectedHost)}`;
  eventSource = new EventSource(url);
  eventSource.onopen = () => {
    stopPollingFallback();
    setConnStatus('conn-sse', 'Live (SSE)');
  };
  eventSource.addEventListener('snapshot', e => {
    try {
      const payload = JSON.parse(e.data);
      applyLiveSnapshot(payload);
      if (Date.now() - lastHistorySync > 2000) {
        fetchHistoryAndAlerts();
      }
    } catch (err) {
      console.error('SSE payload parse error:', err);
    }
  });
  eventSource.onerror = () => {
    startPollingFallback();
  };
}

function onHostChanged() {
  selectedHost = hostSel.value || 'all';
  refreshAll();
  connectStream();
}

hostSel.addEventListener('change', onHostChanged);
hoursSel.addEventListener('change', fetchHistoryAndAlerts);
document.getElementById('refresh-btn').addEventListener('click', refreshAll);
alertSearchEl.addEventListener('input', renderAlertsTable);
alertSevEl.addEventListener('change', renderAlertsTable);

testWebhookBtn.addEventListener('click', async () => {
  testWebhookBtn.disabled = true;
  testWebhookBtn.textContent = 'Sending...';
  try {
    const res = await fetch('/api/test-alert', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: selectedHost === 'all' ? null : selectedHost })
    });
    const data = await res.json();
    if (data.ok) {
      showToast('ok', `Webhook test succeeded: ${data.message}`);
    } else if (data.partial) {
      showToast('warn', `Webhook test partial: ${data.message}`);
    } else {
      const detail = (data.results || []).filter(r => !r.ok).map(r => `${r.name}: ${r.error}`).join('; ');
      showToast(data.configured ? 'crit' : 'warn', `Webhook test failed: ${data.message}${detail ? ' (' + detail + ')' : ''}`);
    }
  } catch (err) {
    showToast('crit', `Webhook test request error: ${err.message}`);
  } finally {
    testWebhookBtn.disabled = false;
    testWebhookBtn.textContent = 'Test Webhook';
  }
});

refreshAll();
connectStream();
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


def build_prometheus_metrics(state, alert_manager=None, fallback_collector=None):
    """Render current multi-host telemetry and alert counts in Prometheus text format."""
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
    alert_samples = []
    seen_alert_hosts = set()

    for host_name in sorted(snapshots.keys()):
        snap = snapshots[host_name]
        status = host_statuses.get(host_name, {"online": True})
        online_samples.append(({"host": host_name}, 1 if status.get("online", True) else 0))
        seen_alert_hosts.add(host_name)

        for m in snap.get("metrics") or []:
            m_name = m.get("name")
            if m_name == "CPU" and m.get("usage") is not None:
                cpu_samples.append(({"host": host_name}, f"{float(m['usage']):.2f}"))
            elif m_name == "Memory" and m.get("usage") is not None:
                mem_samples.append(({"host": host_name}, f"{float(m['usage']):.2f}"))
            elif m_name == "Disk" and m.get("usage") is not None and not snap.get("disks"):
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
):
    if stale_after_seconds is not None:
        state.set_stale_after(stale_after_seconds)

    def _expected_token():
        if token_provider is not None:
            return (token_provider() or "").strip()
        if api_token is not None:
            return str(api_token).strip()
        return (os.environ.get("HEALTH_API_TOKEN") or "").strip()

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

        def _send(self, body_bytes, content_type, status=200, extra_headers=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body_bytes)

        def _send_json(self, payload, status=200, extra_headers=None):
            self._send(
                json.dumps(payload).encode("utf-8"),
                "application/json; charset=utf-8",
                status=status,
                extra_headers=extra_headers,
            )

        def _read_json_body(self):
            raw_len = self.headers.get("Content-Length", "0")
            try:
                content_len = int(raw_len)
            except ValueError:
                return None, ("Invalid Content-Length header.", 400)
            if content_len < 0:
                return None, ("Invalid Content-Length header.", 400)
            if content_len > MAX_INGEST_BYTES:
                return None, ("Payload too large.", 413)
            if content_len == 0:
                return {}, None
            raw = self.rfile.read(content_len)
            try:
                return json.loads(raw.decode("utf-8")), None
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None, ("Invalid JSON body.", 400)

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

        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            try:
                hours = max(1, min(720, int(qs.get("hours", ["24"])[0])))
            except ValueError:
                hours = 24
            host_param = (qs.get("host", ["all"])[0] or "all").strip()
            db_host = None if host_param.lower() == "all" else host_param

            if parsed.path in ("/", "/index.html"):
                self._send(DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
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
                        "summary": summary,
                        "samples": samples,
                        "anomalies": anomalies,
                    }
                )
                return

            if parsed.path == "/api/alerts":
                alerts = database.get_recent_alerts(hours=hours, limit=200, db_path=db_path, host=db_host)
                self._send_json({"hours": hours, "host": host_param, "alerts": alerts})
                return

            if parsed.path == "/api/export.csv":
                samples = database.get_history(hours=hours, limit=10000, db_path=db_path, host=db_host)
                csv_text = build_csv_export(samples)
                suffix = f"_{db_host}" if db_host else ""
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
            parsed = urlparse(self.path)

            if parsed.path == "/api/ingest":
                ok, err = self._check_bearer_auth()
                if not ok:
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

                if alert_callback is not None:
                    alert_callback(payload, host_name)

                state.update(payload, host=host_name)
                self._send_json({"status": "accepted", "host": host_name, "anomalies": detected})
                return

            if parsed.path == "/api/test-alert":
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
                self._send_json(result)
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
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="web-dashboard")
    thread.start()
    logger.info("Web dashboard listening at http://%s:%d", host, port)
    return server
