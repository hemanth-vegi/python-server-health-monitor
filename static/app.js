const hostSel = document.getElementById('host-select');
const hoursSel = document.getElementById('hours-select');
const csvLink = document.getElementById('csv-link');
const reportHtmlLink = document.getElementById('report-html-link');
const reportMdLink = document.getElementById('report-md-link');
const silence15Btn = document.getElementById('silence-15m-btn');
const silence1hBtn = document.getElementById('silence-1h-btn');
const silenceBanner = document.getElementById('silence-banner');
const silenceIndicator = document.getElementById('silence-indicator');
const testWebhookBtn = document.getElementById('test-webhook-btn');
const toastEl = document.getElementById('toast');
const alertSearchEl = document.getElementById('alert-search');
const alertSevEl = document.getElementById('alert-severity');
const incStatusEl = document.getElementById('incident-status-filter');
const incNoteEl = document.getElementById('incident-note-input');
const procSearchEl = document.getElementById('proc-search');
const chartCanvas = document.getElementById('history-chart');
const chartTooltip = document.getElementById('chart-tooltip');
const themeToggleBtn = document.getElementById('theme-toggle-btn');
const chartModeResBtn = document.getElementById('chart-mode-resources');
const chartModeIoBtn = document.getElementById('chart-mode-io');
const chartLegendEl = document.getElementById('chart-legend');
const chartTitleEl = document.getElementById('chart-title');
const auditDetailsEl = document.getElementById('audit-details');
const portsDetailsEl = document.getElementById('ports-details');
const thresholdsBtn = document.getElementById('thresholds-btn');
const thresholdsDialog = document.getElementById('thresholds-dialog');
const thresholdsForm = document.getElementById('thresholds-form');
const thresholdsCloseBtn = document.getElementById('thresholds-close-btn');
const thresholdsCancelBtn = document.getElementById('thresholds-cancel-btn');
const thresholdsSaveBtn = document.getElementById('thresholds-save-btn');
const thresholdsErrorEl = document.getElementById('thresholds-error');

let selectedHost = 'all';
let eventSource = null;
let pollTimer = null;
let currentProcesses = [];
let procSort = { key: 'memory_percent', dir: 'desc' };
let currentAlerts = [];
let currentIncidents = [];
let currentAuditEvents = [];
let chartMode = 'resources';
let chartState = { rows: [], anomaliesByIndex: new Map(), resolution: 'raw', pad: { t: 14, r: 14, b: 26, l: 54 }, hoverIdx: -1 };
let lastHistorySync = 0;

function cssVar(name, fallback) {
  const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return val || fallback;
}

function applyTheme(theme) {
  const normalized = theme === 'light' ? 'light' : 'dark';
  if (normalized === 'light') {
    document.documentElement.setAttribute('data-theme', 'light');
    themeToggleBtn.textContent = 'Dark Mode';
  } else {
    document.documentElement.removeAttribute('data-theme');
    themeToggleBtn.textContent = 'Light Mode';
  }
  try {
    localStorage.setItem('shm_theme', normalized);
  } catch (err) {
    console.debug('Theme persistence unavailable:', err);
  }
  drawChart();
}

function toggleTheme() {
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  applyTheme(isLight ? 'dark' : 'light');
}

function initTheme() {
  let saved = 'dark';
  try {
    saved = localStorage.getItem('shm_theme') || 'dark';
  } catch (err) {
    saved = 'dark';
  }
  applyTheme(saved);
}

function setChartMode(mode) {
  chartMode = mode === 'io' ? 'io' : 'resources';
  chartModeResBtn.classList.toggle('active', chartMode === 'resources');
  chartModeIoBtn.classList.toggle('active', chartMode === 'io');
  if (chartMode === 'io') {
    chartTitleEl.textContent = 'Throughput History (KB/s)';
    chartLegendEl.innerHTML =
      '<span><i class="dot" style="background:#38bdf8"></i>Net Up</span>' +
      '<span><i class="dot" style="background:#22c55e"></i>Net Down</span>' +
      '<span><i class="dot" style="background:#a855f7"></i>Disk Read</span>' +
      '<span><i class="dot" style="background:#f97316"></i>Disk Write</span>';
  } else {
    chartTitleEl.textContent = 'Resource History';
    chartLegendEl.innerHTML =
      '<span><i class="dot" style="background:#38bdf8"></i>CPU</span>' +
      '<span><i class="dot" style="background:#a855f7"></i>Memory</span>' +
      '<span><i class="dot" style="background:#22c55e"></i>Disk</span>' +
      '<span><i class="dot" style="background:#f97316"></i>Anomaly Spike</span>';
  }
  chartState.hoverIdx = -1;
  chartTooltip.style.display = 'none';
  drawChart();
}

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

function uptimeClass(pct) {
  if (pct == null) return '';
  if (pct >= 99.0) return 'ok';
  if (pct >= 95.0) return 'warn';
  return 'crit';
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

function formatRemaining(seconds) {
  const s = Math.max(0, Math.round(seconds || 0));
  if (s < 60) return s + 's';
  const m = Math.floor(s / 60);
  if (m < 60) return m + 'm';
  return Math.floor(m / 60) + 'h ' + (m % 60) + 'm';
}

function updateExportLinks() {
  const hours = encodeURIComponent(hoursSel.value);
  const hostQ = `&host=${encodeURIComponent(selectedHost)}`;
  csvLink.href = `/api/export.csv?hours=${hours}${hostQ}`;
  reportHtmlLink.href = `/api/report?format=html&hours=${hours}${hostQ}`;
  reportMdLink.href = `/api/report?format=md&hours=${hours}${hostQ}`;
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

function renderSlaBar(slo) {
  const sumEl = document.getElementById('sla-summary');
  const pillsEl = document.getElementById('sla-pills');
  if (!slo) {
    sumEl.innerHTML = '<span class="muted">Service SLA data unavailable.</span>';
    pillsEl.innerHTML = '';
    return;
  }
  const upTxt = slo.overall_uptime_percent != null ? `${Number(slo.overall_uptime_percent).toFixed(2)}%` : 'N/A';
  const upCls = uptimeClass(slo.overall_uptime_percent);
  const p50Txt = slo.overall_p50_latency_ms != null ? `${Math.round(slo.overall_p50_latency_ms)} ms` : '-';
  const p95Txt = slo.overall_p95_latency_ms != null ? `${Math.round(slo.overall_p95_latency_ms)} ms` : '-';
  const mttrTxt = slo.mttr_minutes != null ? `${Number(slo.mttr_minutes).toFixed(1)} min` : '-';
  const openCnt = Number(slo.open_incidents || 0);
  const ackCnt = Number(slo.acknowledged_incidents || 0);

  sumEl.innerHTML =
    `<span class="node-strip-label">SLA (${esc(slo.hours)}h)</span>` +
    `<span class="sla-stat"><span class="muted">Uptime</span><strong class="${upCls}">${esc(upTxt)}</strong></span>` +
    `<span class="sla-stat"><span class="muted">P50 / P95</span><strong>${esc(p50Txt)} / ${esc(p95Txt)}</strong></span>` +
    `<span class="sla-stat"><span class="muted">MTTR</span><strong>${esc(mttrTxt)}</strong></span>` +
    `<span class="sla-stat"><span class="muted">Incidents</span><strong class="${openCnt > 0 ? 'crit' : (ackCnt > 0 ? 'warn' : 'ok')}">${openCnt} open / ${ackCnt} ack</strong></span>`;

  const eps = slo.endpoints || [];
  if (!eps.length) {
    pillsEl.innerHTML = '<span class="muted" style="font-size:0.78rem;">No endpoint checks yet</span>';
    return;
  }
  pillsEl.innerHTML = eps.map(ep => {
    const cls = uptimeClass(ep.uptime_percent);
    const pct = ep.uptime_percent != null ? `${Number(ep.uptime_percent).toFixed(2)}%` : 'N/A';
    const p95 = ep.p95_latency_ms != null ? `P95 ${Math.round(ep.p95_latency_ms)}ms` : 'P95 -';
    const hostPrefix = selectedHost === 'all' ? `${ep.host}: ` : '';
    return `<span class="sla-ep ${cls}" title="${esc(ep.url)} (${ep.ok_checks}/${ep.total_checks} ok)">
      <strong>${esc(hostPrefix + ep.name)}</strong> ${esc(pct)} &bull; ${esc(p95)}
    </span>`;
  }).join('');
}

function renderSilences(silences) {
  const active = (silences || []).filter(s => s.active);
  if (!active.length) {
    silenceIndicator.style.display = 'none';
    silenceBanner.className = 'silence-banner';
    silenceBanner.innerHTML = '';
    return;
  }
  silenceIndicator.style.display = 'inline-flex';
  silenceIndicator.textContent = `SILENCED (${active.length})`;
  silenceBanner.className = 'silence-banner show';
  silenceBanner.innerHTML =
    `<div><strong>Outbound alerts silenced:</strong> ` +
    active.map(s =>
      `<span style="margin-right:10px;">[${esc(s.host)} / ${esc(s.metric)}] ${esc(s.reason)} (${formatRemaining(s.remaining_seconds)} left)` +
      (s.source === 'api' ? ` <button type="button" class="btn-sm btn-warn" data-silence-id="${esc(s.id)}">End</button>` : ' <span class="muted">(config)</span>') +
      `</span>`
    ).join('') +
    `</div>`;
  silenceBanner.querySelectorAll('button[data-silence-id]').forEach(btn => {
    btn.addEventListener('click', () => removeSilence(btn.dataset.silenceId));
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

function renderCustomMetrics(metrics) {
  const grid = document.getElementById('custom-metrics-grid');
  const countEl = document.getElementById('custom-metrics-count');
  const items = Array.isArray(metrics) ? metrics : [];
  countEl.textContent = items.length ? `${items.length} metric${items.length === 1 ? '' : 's'}` : 'Disabled or no plugins loaded';
  if (!items.length) {
    grid.innerHTML = '<div class="empty">No plugin custom metrics active. Enable plugins under <code>plugins:</code> in <code>config.yaml</code>.</div>';
    return;
  }
  grid.innerHTML = items.map(m => {
    const status = String(m.status || 'OK').toUpperCase();
    const badgeCls = status === 'CRITICAL' ? 'b-crit' : (status === 'WARNING' ? 'b-warn' : 'b-ok');
    const valCls = status === 'CRITICAL' ? 'crit' : (status === 'WARNING' ? 'warn' : 'ok');
    const unit = m.unit ? ` ${esc(m.unit)}` : '';
    const thrParts = [];
    if (m.warning != null) thrParts.push(`warn ${esc(m.warning)}`);
    if (m.critical != null) thrParts.push(`crit ${esc(m.critical)}`);
    const thrTxt = thrParts.length ? ` (${thrParts.join(' / ')})` : '';
    const sub = [m.plugin ? `plugin:${m.plugin}` : '', m.detail || ''].filter(Boolean).join(' • ');
    return `<div class="custom-item">
      <div class="forecast-label"><span>${esc(m.name)}</span><span class="badge ${badgeCls}">${esc(status)}</span></div>
      <div class="forecast-val ${valCls}">${esc(m.value)}${unit}</div>
      <div class="forecast-sub">${esc(sub || 'Custom metric')}${thrTxt}</div>
    </div>`;
  }).join('');
}

function renderForecast(fc) {
  const grid = document.getElementById('forecast-grid');
  const meta = document.getElementById('forecast-meta');
  if (!fc) {
    meta.textContent = '';
    grid.innerHTML = '<div class="empty">Forecast data unavailable.</div>';
    return;
  }
  const hostTag = fc.selected_host ? ` • ${fc.selected_host}` : (fc.host && fc.host !== 'all' ? ` • ${fc.host}` : '');
  meta.textContent = `${fc.samples || 0} samples over ${Number(fc.window_hours || 0).toFixed(1)}h${hostTag}`;

  if (fc.insufficient_data) {
    grid.innerHTML = '<div class="empty">Collecting more samples for linear-regression forecasting (minimum 5 points over time).</div>';
    return;
  }

  const d = fc.disk || {};
  const m = fc.memory || {};
  const c = fc.cpu || {};

  const diskDays = d.days_to_critical;
  const diskBadgeCls = diskDays != null && diskDays <= 7 ? 'b-crit' : (diskDays != null && diskDays <= 30 ? 'b-warn' : 'b-ok');
  const diskValCls = diskDays != null && diskDays <= 7 ? 'crit' : (diskDays != null && diskDays <= 30 ? 'warn' : 'ok');

  const memBadge = m.drift_detected
    ? '<span class="badge b-crit">LEAK RISK</span>'
    : '<span class="badge b-ok">OK</span>';
  const memCls = m.drift_detected ? 'crit' : (m.trend === 'rising' ? 'warn' : 'ok');

  const cpuArrow = c.trend === 'rising' ? '↑ ' : (c.trend === 'falling' ? '↓ ' : '→ ');
  const cpuBadgeCls = c.trend === 'rising' ? 'b-warn' : (c.trend === 'falling' ? 'b-info' : 'b-ok');
  const cpuValCls = c.trend === 'rising' ? 'warn' : 'ok';

  grid.innerHTML =
    `<div class="forecast-item">` +
      `<div class="forecast-label"><span>Disk Exhaustion ETA</span><span class="badge ${diskBadgeCls}">${esc(d.trend ? d.trend.toUpperCase() : 'STABLE')}</span></div>` +
      `<div class="forecast-val ${diskValCls}">${esc(d.eta || 'Stable')}</div>` +
      `<div class="forecast-sub">Slope ${Number(d.slope_pct_per_day || 0).toFixed(2)}%/day &bull; R&sup2; ${Number(d.r_squared || 0).toFixed(2)} (crit ${Number(d.critical_threshold || 90).toFixed(0)}%)</div>` +
    `</div>` +
    `<div class="forecast-item">` +
      `<div class="forecast-label"><span>Memory Drift</span>${memBadge}</div>` +
      `<div class="forecast-val ${memCls}">${Number(m.slope_pct_per_hour || 0) >= 0 ? '+' : ''}${Number(m.slope_pct_per_hour || 0).toFixed(3)} %/hr</div>` +
      `<div class="forecast-sub">Trend: ${esc(m.trend || 'stable')} &bull; R&sup2; ${Number(m.r_squared || 0).toFixed(2)}</div>` +
    `</div>` +
    `<div class="forecast-item">` +
      `<div class="forecast-label"><span>CPU Trend</span><span class="badge ${cpuBadgeCls}">${esc((c.trend || 'stable').toUpperCase())}</span></div>` +
      `<div class="forecast-val ${cpuValCls}">${cpuArrow}${esc(c.trend || 'stable')}</div>` +
      `<div class="forecast-sub">Slope ${Number(c.slope_pct_per_hour || 0) >= 0 ? '+' : ''}${Number(c.slope_pct_per_hour || 0).toFixed(3)} %/hr &bull; R&sup2; ${Number(c.r_squared || 0).toFixed(2)}</div>` +
    `</div>`;
}

function renderAuditLog(events) {
  currentAuditEvents = Array.isArray(events) ? events : [];
  const countEl = document.getElementById('audit-count');
  const el = document.getElementById('audit-container');
  countEl.textContent = `${currentAuditEvents.length} recent event${currentAuditEvents.length === 1 ? '' : 's'}`;
  if (!currentAuditEvents.length) {
    el.innerHTML = '<div class="empty">No audit events recorded yet.</div>';
    return;
  }
  el.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-labelledby="audit-heading"><table><thead><tr>` +
    `<th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>` +
    currentAuditEvents.map(ev =>
      `<tr>` +
        `<td style="white-space:nowrap;">${esc(ev.timestamp)}</td>` +
        `<td>${esc(ev.actor)}</td>` +
        `<td><span class="badge b-info">${esc(ev.action)}</span></td>` +
        `<td>${esc(ev.target || '-')}</td>` +
        `<td>${esc(ev.detail || '')}</td>` +
      `</tr>`
    ).join('') +
    `</tbody></table></div>`;
}

function renderPorts(data) {
  const countEl = document.getElementById('ports-count');
  const el = document.getElementById('ports-container');
  const ports = (data && Array.isArray(data.ports)) ? data.ports : [];
  countEl.textContent = `${ports.length} listening socket${ports.length === 1 ? '' : 's'}`;
  if (!ports.length) {
    el.innerHTML = '<div class="empty">No listening ports reported (or permission restricted).</div>';
    return;
  }
  el.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-labelledby="ports-heading"><table><thead><tr>` +
    `<th>Proto</th><th>Address</th><th>Port</th><th>PID</th><th>Process</th></tr></thead><tbody>` +
    ports.map(p =>
      `<tr>` +
        `<td><span class="badge b-info">${esc(String(p.proto || '').toUpperCase())}</span></td>` +
        `<td class="mono-cell">${esc(p.address)}</td>` +
        `<td><strong>${esc(p.port)}</strong></td>` +
        `<td>${esc(p.pid ?? '-')}</td>` +
        `<td>${esc(p.process || '-')}</td>` +
      `</tr>`
    ).join('') +
    `</tbody></table></div>`;
}

function renderLogs(data) {
  const countEl = document.getElementById('logs-count');
  const stripEl = document.getElementById('log-watches-strip');
  const el = document.getElementById('logs-container');
  const events = (data && Array.isArray(data.events)) ? data.events : [];
  const watches = (data && Array.isArray(data.watches)) ? data.watches : [];

  countEl.textContent = `${watches.length} watch${watches.length === 1 ? '' : 'es'} • ${events.length} match${events.length === 1 ? '' : 'es'}`;

  stripEl.innerHTML = watches.map(w => {
    const cls = w.alert_active ? 'b-crit' : (w.missing ? 'b-warn' : 'b-ok');
    const st = w.alert_active ? 'ALERT' : (w.missing ? 'MISSING' : 'OK');
    return `<span class="sla-ep" title="${esc(w.path)} • /${esc(w.pattern)}/">
      <span class="badge ${cls}">${st}</span>
      <strong>${esc(w.name)}</strong>
      <span class="muted">${esc(w.window_matches || 0)}/${esc(w.threshold_per_window)} in ${Math.round(w.window_seconds || 0)}s</span>
    </span>`;
  }).join('');

  if (!events.length) {
    el.innerHTML = watches.length
      ? '<div class="empty">Watching configured log files — no pattern matches yet.</div>'
      : '<div class="empty">No log watches configured. Add entries under <code>log_watches:</code> in <code>config.yaml</code>.</div>';
    return;
  }

  el.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-labelledby="logs-heading"><table><thead><tr>` +
    `<th>Time</th><th>Watch</th><th>Severity</th><th>Match</th><th>Line</th></tr></thead><tbody>` +
    events.map(ev => {
      const sev = String(ev.severity || 'WARNING').toUpperCase();
      const cls = sev === 'CRITICAL' ? 'b-crit' : 'b-warn';
      return `<tr>` +
        `<td style="white-space:nowrap;">${esc(ev.timestamp)}</td>` +
        `<td>${esc(ev.watch)}</td>` +
        `<td><span class="badge ${cls}">${esc(sev)}</span></td>` +
        `<td class="mono-cell">${esc(ev.match || '')}</td>` +
        `<td class="mono-cell">${esc(ev.line || '')}</td>` +
      `</tr>`;
    }).join('') +
    `</tbody></table></div>`;
}

function renderIncidentsTable() {
  const el = document.getElementById('incidents-container');
  const countEl = document.getElementById('incidents-count');
  const statusFilter = (incStatusEl.value || 'all').toLowerCase();

  const filtered = currentIncidents.filter(inc => {
    if (statusFilter === 'all') return true;
    return String(inc.status || '').toLowerCase() === statusFilter;
  });

  const openCnt = currentIncidents.filter(i => i.status === 'open').length;
  const ackCnt = currentIncidents.filter(i => i.status === 'acknowledged').length;
  countEl.textContent = `${filtered.length} shown (${openCnt} open, ${ackCnt} ack)`;

  if (!filtered.length) {
    el.innerHTML = '<div class="empty">No incidents matching this filter.</div>';
    return;
  }

  el.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-labelledby="incidents-heading"><table><thead><tr>
    <th>ID</th><th>Status</th><th>Severity</th><th>Host</th><th>Metric</th><th>Opened</th><th>Summary &amp; Notes</th><th>Actions</th>
  </tr></thead><tbody>` +
    filtered.map(inc => {
      const st = String(inc.status || 'open').toLowerCase();
      const sev = String(inc.severity || 'WARNING').toUpperCase();
      const stCls = st === 'open' ? 'b-crit' : (st === 'acknowledged' ? 'b-warn' : 'b-ok');
      const sevCls = sev === 'CRITICAL' ? 'b-crit' : 'b-warn';
      const notesHtml = inc.notes ? `<div class="inc-notes">${esc(inc.notes)}</div>` : '';
      const ackBtn = st === 'open'
        ? `<button type="button" class="btn-sm btn-warn" data-inc-action="ack" data-inc-id="${esc(inc.id)}">Ack</button>`
        : '';
      const resBtn = st !== 'resolved'
        ? `<button type="button" class="btn-sm btn-ok" data-inc-action="resolve" data-inc-id="${esc(inc.id)}">Resolve</button>`
        : `<span class="muted" style="font-size:0.74rem;">${esc(inc.resolved_at || '')}</span>`;
      return `<tr>
        <td>#${esc(inc.id)}</td>
        <td><span class="badge ${stCls}">${esc(st.toUpperCase())}</span></td>
        <td><span class="badge ${sevCls}">${esc(sev)}</span></td>
        <td>${esc(inc.host)}</td>
        <td>${esc(inc.metric)}</td>
        <td style="white-space:nowrap;">${esc(inc.opened_at)}</td>
        <td>${esc(inc.summary)}${notesHtml}</td>
        <td><div class="inc-actions">${ackBtn}${resBtn}</div></td>
      </tr>`;
    }).join('') +
    `</tbody></table></div>`;

  el.querySelectorAll('button[data-inc-action]').forEach(btn => {
    btn.addEventListener('click', () => handleIncidentAction(btn.dataset.incId, btn.dataset.incAction, btn));
  });
}

function renderProcesses(procs) {
  currentProcesses = Array.isArray(procs) ? [...procs] : [];
  const el = document.getElementById('proc-container');
  if (!currentProcesses.length) {
    el.innerHTML = '<div class="empty">No process data.</div>';
    return;
  }
  const query = (procSearchEl ? procSearchEl.value : '').trim().toLowerCase();
  const filtered = query
    ? currentProcesses.filter(p => `${p.name || ''} ${p.pid ?? ''}`.toLowerCase().includes(query))
    : currentProcesses;

  if (!filtered.length) {
    el.innerHTML = '<div class="empty">No processes matching this filter.</div>';
    return;
  }

  const sorted = [...filtered].sort((a, b) => {
    const av = Number(a[procSort.key] || 0);
    const bv = Number(b[procSort.key] || 0);
    return procSort.dir === 'asc' ? av - bv : bv - av;
  });

  const cpuAria = procSort.key === 'cpu_percent' ? (procSort.dir === 'asc' ? 'ascending' : 'descending') : 'none';
  const memAria = procSort.key === 'memory_percent' ? (procSort.dir === 'asc' ? 'ascending' : 'descending') : 'none';

  el.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-labelledby="proc-heading"><table><thead><tr>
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

function renderDrivesAndEndpoints(disks, endpoints, anomalies, probes) {
  const anomMap = new Map();
  (anomalies || []).forEach(a => anomMap.set(a.metric, a));

  const dEl = document.getElementById('drives-container');
  if (disks && disks.length) {
    dEl.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-labelledby="drives-heading"><table><thead><tr><th>Mount</th><th>Used / Total</th><th>Usage</th></tr></thead><tbody>` +
      disks.map(d => {
        const sc = sevClass(d.usage, d.warning, d.critical);
        return `<tr><td>${esc(d.mountpoint)} (${esc(d.fstype)})</td><td>${esc(d.used_gb)} / ${esc(d.total_gb)} GB</td><td class="${sc}">${Number(d.usage).toFixed(1)}%</td></tr>`;
      }).join('') + `</tbody></table></div>`;
  } else {
    dEl.innerHTML = '<div class="empty">No drive details reported.</div>';
  }

  const eEl = document.getElementById('endpoints-container');
  const httpRows = (endpoints || []).map(ep => {
    const badge = ep.ok ? `<span class="badge b-ok">UP (${esc(ep.status_code)})</span>` : `<span class="badge b-crit">DOWN (${esc(ep.error || ep.status_code)})</span>`;
    const lat = ep.latency_ms != null ? `${Math.round(ep.latency_ms)} ms` : '-';
    const latAnom = anomMap.get('Latency:' + ep.name);
    const latBadge = latAnom ? ` <span class="badge b-anom" title="${esc(latAnom.message)}">z=${Number(latAnom.z_score).toFixed(1)}</span>` : '';
    return `<tr><td title="${esc(ep.url)}"><span class="badge b-info">HTTP</span> ${esc(ep.name)}</td><td>${esc(lat)}${latBadge}</td><td>${badge}</td></tr>`;
  });

  const probeRows = (probes || []).map(pr => {
    const pType = String(pr.type || 'probe').toUpperCase();
    const sev = String(pr.severity || (pr.ok ? 'OK' : 'CRITICAL')).toUpperCase();
    const lat = pr.latency_ms != null ? `${Math.round(pr.latency_ms)} ms` : '-';
    let badge = '';
    if (pType === 'TLS') {
      const bCls = sev === 'OK' ? 'b-ok' : (sev === 'WARNING' ? 'b-warn' : 'b-crit');
      if (pr.days_remaining != null) {
        badge = `<span class="badge ${bCls}">${esc(Number(pr.days_remaining).toFixed(1))}d left</span>`;
      } else {
        badge = `<span class="badge b-crit">DOWN (${esc(pr.error || 'failed')})</span>`;
      }
    } else if (pType === 'DNS') {
      badge = pr.ok
        ? `<span class="badge b-ok">UP (${esc(pr.ip_count || 0)} IP)</span>`
        : `<span class="badge b-crit">DOWN (${esc(pr.error || 'failed')})</span>`;
    } else {
      badge = pr.ok
        ? `<span class="badge b-ok">UP</span>`
        : `<span class="badge b-crit">DOWN (${esc(pr.error || 'failed')})</span>`;
    }
    return `<tr><td title="${esc(pr.url || pr.target || '')}"><span class="badge b-info">${esc(pType)}</span> ${esc(pr.name)}</td><td>${esc(lat)}</td><td>${badge}</td></tr>`;
  });

  const allRows = httpRows.concat(probeRows);
  if (allRows.length) {
    eEl.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-label="Service and synthetic probe checks"><table><thead><tr><th>Service / Probe</th><th>Latency</th><th>Status</th></tr></thead><tbody>` +
      allRows.join('') + `</tbody></table></div>`;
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

  el.innerHTML = `<div class="table-scroll" role="region" tabindex="0" aria-labelledby="alerts-heading"><table><thead><tr><th>Time</th><th>Host</th><th>Severity</th><th>Metric</th><th>Message</th></tr></thead><tbody>` +
    filtered.map(a => {
      const sev = String(a.severity || '').toUpperCase();
      const b = sev === 'CRITICAL' ? 'b-crit' : (sev === 'WARNING' ? 'b-warn' : (sev === 'ANOMALY' ? 'b-anom' : 'b-ok'));
      return `<tr>
        <td style="white-space:nowrap;">${esc(a.timestamp)}</td>
        <td>${esc(a.host || '-')}</td>
        <td><span class="badge ${b}">${esc(sev)}</span></td>
        <td>${esc(a.metric)}</td>
        <td>${esc(a.message)}</td>
      </tr>`;
    }).join('') + `</tbody></table></div>`;
}

function setHistoryData(rows, anomalies, resolution) {
  const map = new Map();
  (anomalies || []).forEach(a => {
    const list = map.get(a.index) || [];
    list.push(a);
    map.set(a.index, list);
  });
  chartState.rows = rows || [];
  chartState.anomaliesByIndex = map;
  chartState.resolution = resolution || 'raw';

  const resBadge = document.getElementById('chart-resolution-badge');
  resBadge.innerHTML = chartState.resolution === 'hourly'
    ? '<span class="badge b-info">hourly rollup</span>'
    : '';

  const badgeEl = document.getElementById('anomaly-badge-summary');
  const count = (anomalies || []).length;
  badgeEl.innerHTML = count > 0
    ? `<span class="badge b-anom">${count} spike${count === 1 ? '' : 's'} detected</span>`
    : '';

  drawChart();
}

function getActiveChartSeries() {
  if (chartMode === 'io') {
    return [
      { key: 'net_sent_kbps', label: 'Net Up', color: '#38bdf8', unit: ' KB/s' },
      { key: 'net_recv_kbps', label: 'Net Down', color: '#22c55e', unit: ' KB/s' },
      { key: 'disk_read_kbps', label: 'Disk Read', color: '#a855f7', unit: ' KB/s' },
      { key: 'disk_write_kbps', label: 'Disk Write', color: '#f97316', unit: ' KB/s' },
    ];
  }
  return [
    { key: 'cpu', label: 'CPU', color: '#38bdf8', unit: '%' },
    { key: 'memory', label: 'Memory', color: '#a855f7', unit: '%' },
    { key: 'disk', label: 'Disk', color: '#22c55e', unit: '%' },
  ];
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
  const gridColor = cssVar('--grid', '#1e2b4d');
  const mutedColor = cssVar('--muted', '#8ea0c8');
  const dotStroke = cssVar('--dot-stroke', '#0b1020');
  const crosshairColor = cssVar('--crosshair', 'rgba(148,163,184,0.65)');
  const series = getActiveChartSeries();

  let maxVal = 100;
  if (chartMode === 'io') {
    let rawMax = 0;
    (rows || []).forEach(r => {
      series.forEach(s => {
        const v = Number(r[s.key] || 0);
        if (v > rawMax) rawMax = v;
      });
    });
    maxVal = Math.max(10, Math.ceil((rawMax * 1.15) / 10) * 10);
  }

  ctx.strokeStyle = gridColor;
  ctx.fillStyle = mutedColor;
  ctx.font = '11px system-ui';
  [0, 0.25, 0.5, 0.75, 1].forEach(frac => {
    const val = frac * maxVal;
    const y = pad.t + ch - frac * ch;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke();
    const label = chartMode === 'io' ? `${Math.round(val)}` : `${Math.round(val)}%`;
    ctx.fillText(label, 4, y + 4);
  });

  if (!rows || rows.length < 2) {
    ctx.fillText('Waiting for more samples...', pad.l + 12, pad.t + ch / 2);
    return;
  }

  const xFor = i => pad.l + (i / (rows.length - 1)) * cw;
  const yFor = val => pad.t + ch - (Math.min(maxVal, Math.max(0, Number(val || 0))) / maxVal) * ch;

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

  if (chartMode === 'resources') {
    chartState.anomaliesByIndex.forEach((list, idx) => {
      if (idx < 0 || idx >= rows.length) return;
      const x = xFor(idx);
      list.forEach(a => {
        const val = rows[idx][a.series || 'cpu'];
        const y = yFor(val);
        ctx.beginPath();
        ctx.fillStyle = '#f97316';
        ctx.strokeStyle = dotStroke;
        ctx.lineWidth = 1.5;
        ctx.arc(x, y, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      });
    });
  }

  const hi = chartState.hoverIdx;
  if (hi >= 0 && hi < rows.length) {
    const hx = xFor(hi);
    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = crosshairColor;
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(hx, pad.t); ctx.lineTo(hx, pad.t + ch); ctx.stroke();
    ctx.restore();

    series.forEach(s => {
      const hy = yFor(rows[hi][s.key]);
      ctx.beginPath();
      ctx.fillStyle = s.color;
      ctx.strokeStyle = dotStroke;
      ctx.lineWidth = 1.5;
      ctx.arc(hx, hy, 4, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    });
  }

  ctx.fillStyle = mutedColor;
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
  const hostLine = selectedHost === 'all' && row.host ? ` <span class="muted">(${esc(row.host)})</span>` : '';
  const series = getActiveChartSeries();
  const valueRows = series.map(s =>
    `<div class="tt-row"><span style="color:${s.color}">${esc(s.label)}</span><strong>${Number(row[s.key] || 0).toFixed(1)}${s.unit}</strong></div>`
  ).join('');
  let anomHtml = '';
  if (chartMode === 'resources') {
    const anoms = chartState.anomaliesByIndex.get(idx) || [];
    anomHtml = anoms.map(a =>
      `<div class="tt-anom">&#9888; ${esc(a.metric)} spike (z=${Number(a.z_score).toFixed(2)})</div>`
    ).join('');
  }

  chartTooltip.innerHTML =
    `<div class="tt-ts">${esc(row.timestamp)}${hostLine}</div>` +
    valueRows +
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
  renderCustomMetrics(live.custom_metrics || []);
  renderProcesses(live.processes);
  renderDrivesAndEndpoints(live.disks, live.endpoints, live.anomalies || [], live.probes || []);
}

async function fetchPorts() {
  try {
    const res = await fetch('/api/ports');
    const data = await res.json();
    renderPorts(data);
  } catch (err) {
    console.error('Ports fetch error:', err);
  }
}

async function fetchOperationalData() {
  const hours = encodeURIComponent(hoursSel.value);
  const hostQ = `&host=${encodeURIComponent(selectedHost)}`;
  updateExportLinks();
  try {
    const [histRes, alertsRes, sloRes, incRes, silRes, fcRes, auditRes, logsRes] = await Promise.all([
      fetch(`/api/history?hours=${hours}${hostQ}`),
      fetch(`/api/alerts?hours=${hours}${hostQ}`),
      fetch(`/api/slo?hours=${hours}${hostQ}`),
      fetch(`/api/incidents?hours=${hours}${hostQ}`),
      fetch('/api/silences'),
      fetch(`/api/forecast?hours=${hours}${hostQ}`),
      fetch('/api/audit?limit=50'),
      fetch('/api/logs?limit=50')
    ]);
    const [hist, alerts, slo, incData, silData, fcData, auditData, logsData] = await Promise.all([
      histRes.json(), alertsRes.json(), sloRes.json(), incRes.json(), silRes.json(), fcRes.json(), auditRes.json(), logsRes.json()
    ]);
    setHistoryData(hist.samples || [], hist.anomalies || [], hist.resolution || 'raw');
    currentAlerts = alerts.alerts || [];
    renderAlertsTable();
    renderSlaBar(slo);
    currentIncidents = incData.incidents || [];
    renderIncidentsTable();
    renderSilences(silData.silences || []);
    renderForecast(fcData);
    renderAuditLog(auditData.events || []);
    renderLogs(logsData);
    if (portsDetailsEl && portsDetailsEl.open) {
      await fetchPorts();
    }
    lastHistorySync = Date.now();
  } catch (err) {
    console.error('Operational data refresh error:', err);
  }
}

async function handleIncidentAction(id, action, btn) {
  btn.disabled = true;
  const notes = (incNoteEl.value || '').trim();
  try {
    const res = await fetch(`/api/incidents/${encodeURIComponent(id)}/${encodeURIComponent(action)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(notes ? { notes } : {})
    });
    const data = await res.json();
    if (!res.ok) {
      showToast('crit', `Failed to ${action} incident #${id}: ${data.error || res.statusText}`);
    } else {
      incNoteEl.value = '';
      showToast('ok', `Incident #${id} ${action === 'ack' ? 'acknowledged' : 'resolved'}.`);
      await fetchOperationalData();
    }
  } catch (err) {
    showToast('crit', `Incident action error: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
}

async function createQuickSilence(minutes) {
  const hostTarget = selectedHost === 'all' ? '*' : selectedHost;
  try {
    const res = await fetch('/api/silences', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        host: hostTarget,
        metric: '*',
        duration_minutes: minutes,
        reason: `Quick silence (${minutes}m) from Web UI`
      })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast('crit', `Silence failed: ${data.error || res.statusText}`);
      return;
    }
    showToast('warn', `Outbound alerts silenced for ${minutes}m (scope: ${hostTarget}).`);
    await fetchOperationalData();
  } catch (err) {
    showToast('crit', `Silence request error: ${err.message}`);
  }
}

async function removeSilence(silenceId) {
  try {
    const res = await fetch(`/api/silences/${encodeURIComponent(silenceId)}`, { method: 'DELETE' });
    const data = await res.json();
    if (!res.ok) {
      showToast('crit', `Could not end silence: ${data.error || res.statusText}`);
      return;
    }
    showToast('ok', 'Silence window ended. Outbound alerts resumed.');
    await fetchOperationalData();
  } catch (err) {
    showToast('crit', `End silence error: ${err.message}`);
  }
}

function showThresholdsError(msg) {
  if (!msg) {
    thresholdsErrorEl.textContent = '';
    thresholdsErrorEl.className = 'modal-error';
    return;
  }
  thresholdsErrorEl.textContent = msg;
  thresholdsErrorEl.className = 'modal-error show';
}

async function openThresholdsModal() {
  showThresholdsError('');
  try {
    const res = await fetch('/api/config');
    const cfg = await res.json();
    document.getElementById('thr-cpu-limit').value = cfg.cpu_limit ?? 80;
    document.getElementById('thr-cpu-critical').value = cfg.cpu_critical ?? 90;
    document.getElementById('thr-memory-limit').value = cfg.memory_limit ?? 80;
    document.getElementById('thr-memory-critical').value = cfg.memory_critical ?? 90;
    document.getElementById('thr-disk-limit').value = cfg.disk_limit ?? 80;
    document.getElementById('thr-disk-critical').value = cfg.disk_critical ?? 90;
  } catch (err) {
    showThresholdsError(`Failed to load active config: ${err.message}`);
  }
  if (typeof thresholdsDialog.showModal === 'function') {
    thresholdsDialog.showModal();
  } else {
    thresholdsDialog.setAttribute('open', 'open');
  }
}

function closeThresholdsModal() {
  if (typeof thresholdsDialog.close === 'function') {
    thresholdsDialog.close();
  } else {
    thresholdsDialog.removeAttribute('open');
  }
}

async function submitThresholds(e) {
  e.preventDefault();
  showThresholdsError('');
  const payload = {
    cpu_limit: Number(document.getElementById('thr-cpu-limit').value),
    cpu_critical: Number(document.getElementById('thr-cpu-critical').value),
    memory_limit: Number(document.getElementById('thr-memory-limit').value),
    memory_critical: Number(document.getElementById('thr-memory-critical').value),
    disk_limit: Number(document.getElementById('thr-disk-limit').value),
    disk_critical: Number(document.getElementById('thr-disk-critical').value),
  };
  for (const [label, warn, crit] of [
    ['CPU', payload.cpu_limit, payload.cpu_critical],
    ['Memory', payload.memory_limit, payload.memory_critical],
    ['Disk', payload.disk_limit, payload.disk_critical],
  ]) {
    if (!(warn > 0 && warn < crit && crit <= 100)) {
      showThresholdsError(`${label} thresholds must satisfy 0 < warning < critical <= 100.`);
      return;
    }
  }
  thresholdsSaveBtn.disabled = true;
  try {
    const res = await fetch('/api/config/thresholds', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      showThresholdsError(data.error || `Failed (${res.status})`);
      return;
    }
    closeThresholdsModal();
    showToast('ok', 'Thresholds updated and hot-reloaded.');
    await refreshAll();
  } catch (err) {
    showThresholdsError(`Update error: ${err.message}`);
  } finally {
    thresholdsSaveBtn.disabled = false;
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
  await fetchOperationalData();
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
        fetchOperationalData();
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
hoursSel.addEventListener('change', fetchOperationalData);
document.getElementById('refresh-btn').addEventListener('click', refreshAll);
alertSearchEl.addEventListener('input', renderAlertsTable);
alertSevEl.addEventListener('change', renderAlertsTable);
incStatusEl.addEventListener('change', renderIncidentsTable);
if (procSearchEl) procSearchEl.addEventListener('input', () => renderProcesses(currentProcesses));
silence15Btn.addEventListener('click', () => createQuickSilence(15));
silence1hBtn.addEventListener('click', () => createQuickSilence(60));
themeToggleBtn.addEventListener('click', toggleTheme);
chartModeResBtn.addEventListener('click', () => setChartMode('resources'));
chartModeIoBtn.addEventListener('click', () => setChartMode('io'));
if (thresholdsBtn) thresholdsBtn.addEventListener('click', openThresholdsModal);
if (thresholdsCloseBtn) thresholdsCloseBtn.addEventListener('click', closeThresholdsModal);
if (thresholdsCancelBtn) thresholdsCancelBtn.addEventListener('click', closeThresholdsModal);
if (thresholdsForm) thresholdsForm.addEventListener('submit', submitThresholds);
if (auditDetailsEl) {
  auditDetailsEl.addEventListener('toggle', () => {
    if (auditDetailsEl.open) fetchOperationalData();
  });
}
if (portsDetailsEl) {
  portsDetailsEl.addEventListener('toggle', () => {
    if (portsDetailsEl.open) fetchPorts();
  });
}

document.addEventListener('keydown', e => {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const target = e.target;
  const tag = target && target.tagName ? target.tagName.toUpperCase() : '';
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (target && target.isContentEditable)) {
    return;
  }
  if (thresholdsDialog && thresholdsDialog.open) return;
  if (e.key === 'r' || e.key === 'R') {
    refreshAll();
  } else if (e.key === '/') {
    e.preventDefault();
    alertSearchEl.focus();
  } else if (e.key === 't' || e.key === 'T') {
    toggleTheme();
  }
});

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
    if (!res.ok) {
      showToast('crit', `Test alert rejected: ${data.error || res.statusText}`);
    } else if (data.ok) {
      showToast('ok', `Alert channel test succeeded: ${data.message}`);
    } else if (data.partial) {
      showToast('warn', `Alert channel test partial: ${data.message}`);
    } else {
      const detail = (data.results || []).filter(r => !r.ok).map(r => `${r.name}: ${r.error}`).join('; ');
      showToast(data.configured ? 'crit' : 'warn', `Alert channel test failed: ${data.message}${detail ? ' (' + detail + ')' : ''}`);
    }
  } catch (err) {
    showToast('crit', `Test alert request error: ${err.message}`);
  } finally {
    testWebhookBtn.disabled = false;
    testWebhookBtn.textContent = 'Test Alert';
  }
});

initTheme();
refreshAll();
connectStream();
