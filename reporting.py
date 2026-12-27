"""Executive Health & SLA Report generator and scheduled digest runner (v7.0).

Builds self-contained reports in HTML, Markdown, or JSON covering:
- Host resource summary (samples, peak/avg CPU, memory, disk)
- Capacity & drift forecast (disk exhaustion ETA, memory drift/leak flag, CPU trend)
- Endpoint & probe SLA / uptime % with P50/P95/avg latency (ms)
- Open, acknowledged, and resolved incidents with MTTR
- Rolling Z-score anomaly summary
- Optional `ScheduledReportRunner` to write timestamped digests, prune old files,
  and dispatch short summaries via `AlertManager` (including SMTP email)
"""
import html
import json
import logging
import re
import threading
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import database
import forecasting

logger = logging.getLogger("server_health.reporting")
_REPORT_FILE_RE = re.compile(r"^health_report_\d{8}_\d{6}(?:_\d+)?\.(?:html|md|json)$")


def _fmt_num(val, suffix="", decimals=1):
    if val is None:
        return "N/A"
    return f"{float(val):.{decimals}f}{suffix}"


def _format_duration(opened_at, resolved_at):
    if not opened_at or not resolved_at:
        return "-"
    start_dt = database._parse_ts(opened_at)
    end_dt = database._parse_ts(resolved_at)
    if start_dt is None or end_dt is None:
        return "-"
    seconds = max(0, int(round((end_dt - start_dt).total_seconds())))
    if seconds < 60:
        return f"{seconds}s"
    mins, secs = divmod(seconds, 60)
    if mins < 60:
        return f"{mins}m {secs}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h {mins}m"


def build_report_data(hours=24, host=None, db_path=database.DB_PATH, anomaly_detector=None, disk_critical=90.0):
    """Gather all metrics, SLA stats, incidents, and anomalies for the report window."""
    lookback = max(1, int(hours))
    host_filter = None
    if host is not None and str(host).strip().lower() not in ("", "all"):
        host_filter = str(host).strip()

    overall = database.get_summary(hours=lookback, db_path=db_path, host=host_filter) or {}
    latest_by_host = {row["host"]: row for row in database.get_host_latest(db_path=db_path)}

    if host_filter:
        host_names = [host_filter]
    else:
        host_names = database.get_hosts(db_path=db_path)

    host_summaries = []
    for h_name in host_names:
        hs = database.get_summary(hours=lookback, db_path=db_path, host=h_name) or {}
        if not hs.get("samples") and h_name not in latest_by_host:
            continue
        latest = latest_by_host.get(h_name) or {}
        host_summaries.append(
            {
                "host": h_name,
                "samples": int(hs.get("samples") or 0),
                "peak_cpu": round(float(hs["peak_cpu"]), 2) if hs.get("peak_cpu") is not None else None,
                "avg_cpu": round(float(hs["avg_cpu"]), 2) if hs.get("avg_cpu") is not None else None,
                "peak_memory": round(float(hs["peak_memory"]), 2) if hs.get("peak_memory") is not None else None,
                "avg_memory": round(float(hs["avg_memory"]), 2) if hs.get("avg_memory") is not None else None,
                "peak_disk": round(float(hs["peak_disk"]), 2) if hs.get("peak_disk") is not None else None,
                "avg_disk": round(float(hs["avg_disk"]), 2) if hs.get("avg_disk") is not None else None,
                "latest_timestamp": latest.get("timestamp"),
            }
        )

    slo = database.compute_slo(hours=lookback, host=host_filter, db_path=db_path)
    forecast = forecasting.forecast_from_db(
        hours=lookback,
        host=host_filter,
        db_path=db_path,
        disk_critical=disk_critical,
    )
    incidents = database.get_incidents(
        hours=lookback,
        host=host_filter,
        limit=500,
        db_path=db_path,
        include_active=True,
    )
    alerts = database.get_recent_alerts(hours=lookback, limit=500, db_path=db_path, host=host_filter)
    anomaly_alerts = [a for a in alerts if str(a.get("severity") or "").upper() == "ANOMALY"]

    anom_counter = Counter((a.get("host") or "unknown", a.get("metric") or "metric") for a in anomaly_alerts)
    anomaly_breakdown = [
        {"host": h, "metric": m, "count": c}
        for (h, m), c in anom_counter.most_common()
    ]

    overall_summary = {
        "samples": int(overall.get("samples") or 0),
        "peak_cpu": round(float(overall["peak_cpu"]), 2) if overall.get("peak_cpu") is not None else None,
        "avg_cpu": round(float(overall["avg_cpu"]), 2) if overall.get("avg_cpu") is not None else None,
        "peak_memory": round(float(overall["peak_memory"]), 2) if overall.get("peak_memory") is not None else None,
        "avg_memory": round(float(overall["avg_memory"]), 2) if overall.get("avg_memory") is not None else None,
        "peak_disk": round(float(overall["peak_disk"]), 2) if overall.get("peak_disk") is not None else None,
        "avg_disk": round(float(overall["avg_disk"]), 2) if overall.get("avg_disk") is not None else None,
    }

    return {
        "title": "Executive Health & SLA Report",
        "version": "7.0",
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hours": lookback,
        "host": host_filter or "all",
        "overall_summary": overall_summary,
        "hosts": host_summaries,
        "slo": slo,
        "forecast": forecast,
        "incidents": {
            "open": slo.get("open_incidents", 0),
            "acknowledged": slo.get("acknowledged_incidents", 0),
            "resolved": slo.get("resolved_incidents", 0),
            "mttr_seconds": slo.get("mttr_seconds"),
            "mttr_minutes": slo.get("mttr_minutes"),
            "items": incidents,
        },
        "anomalies": {
            "total": len(anomaly_alerts),
            "breakdown": anomaly_breakdown,
            "recent": anomaly_alerts[:25],
            "detector": (
                {
                    "enabled": anomaly_detector.enabled,
                    "window_size": anomaly_detector.window_size,
                    "z_threshold": anomaly_detector.z_threshold,
                }
                if anomaly_detector is not None
                else None
            ),
        },
    }


def render_report_json(data):
    return json.dumps(data, indent=2) + "\n"


def render_report_markdown(data):
    ov = data["overall_summary"]
    slo = data["slo"]
    inc_block = data["incidents"]
    anom = data["anomalies"]
    scope = "All Hosts" if data["host"] == "all" else data["host"]

    lines = [
        f"# {data['title']}",
        "",
        f"- **Generated:** {data['generated_at']}",
        f"- **Window:** Last {data['hours']} hour(s)",
        f"- **Scope:** {scope}",
        f"- **Edition:** Server Health Monitor v{data['version']}",
        "",
        "## Executive Summary",
        "",
        "| KPI | Value |",
        "| --- | --- |",
        f"| Total Samples | {ov['samples']} |",
        f"| CPU (Peak / Avg) | {_fmt_num(ov['peak_cpu'], '%')} / {_fmt_num(ov['avg_cpu'], '%')} |",
        f"| Memory (Peak / Avg) | {_fmt_num(ov['peak_memory'], '%')} / {_fmt_num(ov['avg_memory'], '%')} |",
        f"| Disk (Peak / Avg) | {_fmt_num(ov['peak_disk'], '%')} / {_fmt_num(ov['avg_disk'], '%')} |",
        f"| Overall Endpoint Uptime | {_fmt_num(slo.get('overall_uptime_percent'), '%', 2)} ({slo.get('ok_checks', 0)}/{slo.get('total_checks', 0)} checks) |",
        f"| Endpoint Latency (P50 / P95) | {_fmt_num(slo.get('overall_p50_latency_ms'), ' ms', 1)} / {_fmt_num(slo.get('overall_p95_latency_ms'), ' ms', 1)} |",
        f"| Active Incidents (Open / Ack) | {inc_block['open']} / {inc_block['acknowledged']} |",
        f"| Resolved Incidents (Window) | {inc_block['resolved']} |",
        f"| MTTR | {_fmt_num(inc_block.get('mttr_minutes'), ' min', 2)} |",
        f"| Anomalies Detected | {anom['total']} |",
        "",
        "## Host Summary",
        "",
    ]

    if data["hosts"]:
        lines.extend(
            [
                "| Host | Samples | CPU Peak / Avg | Memory Peak / Avg | Disk Peak / Avg | Last Seen |",
                "| --- | ---: | --- | --- | --- | --- |",
            ]
        )
        for h in data["hosts"]:
            lines.append(
                f"| {h['host']} | {h['samples']} | "
                f"{_fmt_num(h['peak_cpu'], '%')} / {_fmt_num(h['avg_cpu'], '%')} | "
                f"{_fmt_num(h['peak_memory'], '%')} / {_fmt_num(h['avg_memory'], '%')} | "
                f"{_fmt_num(h['peak_disk'], '%')} / {_fmt_num(h['avg_disk'], '%')} | "
                f"{h.get('latest_timestamp') or '-'} |"
            )
    else:
        lines.append("_No host telemetry recorded in this window._")

    lines.extend(["", "## Capacity & Drift Forecast", ""])
    fc = data.get("forecast") or {}
    if fc and not fc.get("insufficient_data"):
        disk_fc = fc.get("disk") or {}
        mem_fc = fc.get("memory") or {}
        cpu_fc = fc.get("cpu") or {}
        leak_flag = "YES (potential leak)" if mem_fc.get("drift_detected") else "No"
        lines.extend(
            [
                "| Signal | Projection / Rate | Trend | R² Confidence |",
                "| --- | --- | --- | ---: |",
                f"| Disk Exhaustion ETA (crit {disk_fc.get('critical_threshold', 90):.0f}%) | {disk_fc.get('eta', 'Stable')} ({_fmt_num(disk_fc.get('slope_pct_per_day'), '%/day', 2)}) | {disk_fc.get('trend', 'stable')} | {_fmt_num(disk_fc.get('r_squared'), '', 2)} |",
                f"| Memory Drift | {_fmt_num(mem_fc.get('slope_pct_per_hour'), '%/hr', 3)} (leak flag: {leak_flag}) | {mem_fc.get('trend', 'stable')} | {_fmt_num(mem_fc.get('r_squared'), '', 2)} |",
                f"| CPU Trend | {_fmt_num(cpu_fc.get('slope_pct_per_hour'), '%/hr', 3)} | {cpu_fc.get('trend', 'stable')} | {_fmt_num(cpu_fc.get('r_squared'), '', 2)} |",
            ]
        )
    else:
        lines.append("_Insufficient historical samples in this window for linear regression forecasting._")

    lines.extend(["", "## Endpoint SLA & Uptime", ""])
    eps = slo.get("endpoints") or []
    if eps:
        lines.extend(
            [
                "| Host | Endpoint | Checks | Uptime % | P50 Latency | P95 Latency | Last Status |",
                "| --- | --- | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for ep in eps:
            last_status = f"UP ({ep['last_status_code']})" if ep.get("last_ok") else f"DOWN ({ep.get('last_error') or ep.get('last_status_code') or '?'})"
            lines.append(
                f"| {ep['host']} | {ep['name']} (`{ep['url']}`) | "
                f"{ep['ok_checks']}/{ep['total_checks']} | "
                f"{_fmt_num(ep.get('uptime_percent'), '%', 2)} | "
                f"{_fmt_num(ep.get('p50_latency_ms'), ' ms', 1)} | "
                f"{_fmt_num(ep.get('p95_latency_ms'), ' ms', 1)} | "
                f"{last_status} |"
            )
    else:
        lines.append("_No endpoint checks recorded in this window._")

    lines.extend(["", "## Incidents & MTTR", ""])
    inc_items = inc_block.get("items") or []
    if inc_items:
        lines.extend(
            [
                "| ID | Status | Severity | Host | Metric | Opened | Resolved | Duration | Summary |",
                "| ---: | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for inc in inc_items:
            summary_txt = str(inc.get("summary") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {inc['id']} | {inc['status']} | {inc['severity']} | {inc['host']} | "
                f"{inc['metric']} | {inc['opened_at']} | {inc.get('resolved_at') or '-'} | "
                f"{_format_duration(inc.get('opened_at'), inc.get('resolved_at'))} | {summary_txt} |"
            )
    else:
        lines.append("_No incidents recorded in this window._")

    lines.extend(["", "## Anomaly Summary", ""])
    if anom["total"]:
        lines.extend(
            [
                "| Host | Metric | Spike Count |",
                "| --- | --- | ---: |",
            ]
        )
        for row in anom["breakdown"]:
            lines.append(f"| {row['host']} | {row['metric']} | {row['count']} |")
        lines.append("")
        lines.append("### Recent Anomalies")
        lines.append("")
        for a in anom["recent"][:10]:
            lines.append(f"- **[{a['timestamp']}]** `{a.get('host', '-')}` — {a.get('message', '')}")
    else:
        lines.append("_No anomaly spikes detected in this window._")

    lines.append("")
    return "\n".join(lines)


def render_report_html(data):
    esc = html.escape
    ov = data["overall_summary"]
    slo = data["slo"]
    inc_block = data["incidents"]
    anom = data["anomalies"]
    scope = "All Hosts" if data["host"] == "all" else data["host"]

    def kpi_card(label, value, sub=""):
        return (
            f'<div class="kpi"><div class="kpi-label">{esc(label)}</div>'
            f'<div class="kpi-val">{esc(str(value))}</div>'
            f'<div class="kpi-sub">{esc(str(sub))}</div></div>'
        )

    kpis_html = "".join(
        [
            kpi_card("Samples", ov["samples"], f"Last {data['hours']}h"),
            kpi_card("CPU Peak / Avg", f"{_fmt_num(ov['peak_cpu'], '%')} / {_fmt_num(ov['avg_cpu'], '%')}", "Utilization"),
            kpi_card("Memory Peak / Avg", f"{_fmt_num(ov['peak_memory'], '%')} / {_fmt_num(ov['avg_memory'], '%')}", "Utilization"),
            kpi_card("Disk Peak / Avg", f"{_fmt_num(ov['peak_disk'], '%')} / {_fmt_num(ov['avg_disk'], '%')}", "Primary Disk"),
            kpi_card(
                "Endpoint Uptime",
                _fmt_num(slo.get("overall_uptime_percent"), "%", 2),
                f"{slo.get('ok_checks', 0)}/{slo.get('total_checks', 0)} checks ok",
            ),
            kpi_card(
                "P95 Latency",
                _fmt_num(slo.get("overall_p95_latency_ms"), " ms", 1),
                f"P50: {_fmt_num(slo.get('overall_p50_latency_ms'), ' ms', 1)}",
            ),
            kpi_card(
                "Incidents (Open / Ack / Res)",
                f"{inc_block['open']} / {inc_block['acknowledged']} / {inc_block['resolved']}",
                f"MTTR: {_fmt_num(inc_block.get('mttr_minutes'), ' min', 2)}",
            ),
            kpi_card("Anomalies", anom["total"], "Z-score spikes"),
        ]
    )

    if data["hosts"]:
        host_rows = "".join(
            f"<tr><td>{esc(h['host'])}</td><td>{h['samples']}</td>"
            f"<td>{esc(_fmt_num(h['peak_cpu'], '%'))} / {esc(_fmt_num(h['avg_cpu'], '%'))}</td>"
            f"<td>{esc(_fmt_num(h['peak_memory'], '%'))} / {esc(_fmt_num(h['avg_memory'], '%'))}</td>"
            f"<td>{esc(_fmt_num(h['peak_disk'], '%'))} / {esc(_fmt_num(h['avg_disk'], '%'))}</td>"
            f"<td>{esc(h.get('latest_timestamp') or '-')}</td></tr>"
            for h in data["hosts"]
        )
        hosts_html = (
            "<table><thead><tr><th>Host</th><th>Samples</th><th>CPU Peak / Avg</th>"
            "<th>Memory Peak / Avg</th><th>Disk Peak / Avg</th><th>Last Seen</th></tr></thead>"
            f"<tbody>{host_rows}</tbody></table>"
        )
    else:
        hosts_html = '<p class="empty">No host telemetry recorded in this window.</p>'

    fc = data.get("forecast") or {}
    if fc and not fc.get("insufficient_data"):
        disk_fc = fc.get("disk") or {}
        mem_fc = fc.get("memory") or {}
        cpu_fc = fc.get("cpu") or {}
        leak_badge = (
            '<span class="badge crit">LEAK SUSPECTED</span>'
            if mem_fc.get("drift_detected")
            else '<span class="badge ok">NORMAL</span>'
        )
        eta_cls = "crit" if (disk_fc.get("days_to_critical") is not None and disk_fc["days_to_critical"] <= 7) else (
            "warn" if (disk_fc.get("days_to_critical") is not None and disk_fc["days_to_critical"] <= 30) else "ok"
        )
        forecast_html = (
            "<table><thead><tr><th>Signal</th><th>Projection / Rate</th><th>Trend</th><th>R²</th><th>Status</th></tr></thead><tbody>"
            f"<tr><td><strong>Disk Exhaustion ETA</strong> (crit {disk_fc.get('critical_threshold', 90):.0f}%)</td>"
            f"<td>{esc(str(disk_fc.get('eta', 'Stable')))} ({esc(_fmt_num(disk_fc.get('slope_pct_per_day'), '%/day', 2))})</td>"
            f"<td>{esc(str(disk_fc.get('trend', 'stable')))}</td>"
            f"<td>{esc(_fmt_num(disk_fc.get('r_squared'), '', 2))}</td>"
            f"<td><span class='badge {eta_cls}'>{esc(str(disk_fc.get('eta', 'Stable')))}</span></td></tr>"
            f"<tr><td><strong>Memory Drift</strong></td>"
            f"<td>{esc(_fmt_num(mem_fc.get('slope_pct_per_hour'), '%/hr', 3))}</td>"
            f"<td>{esc(str(mem_fc.get('trend', 'stable')))}</td>"
            f"<td>{esc(_fmt_num(mem_fc.get('r_squared'), '', 2))}</td>"
            f"<td>{leak_badge}</td></tr>"
            f"<tr><td><strong>CPU Trend</strong></td>"
            f"<td>{esc(_fmt_num(cpu_fc.get('slope_pct_per_hour'), '%/hr', 3))}</td>"
            f"<td>{esc(str(cpu_fc.get('trend', 'stable')))}</td>"
            f"<td>{esc(_fmt_num(cpu_fc.get('r_squared'), '', 2))}</td>"
            f"<td><span class='badge {'warn' if cpu_fc.get('trend') == 'rising' else 'ok'}'>{esc(str(cpu_fc.get('trend', 'stable')).upper())}</span></td></tr>"
            "</tbody></table>"
        )
    else:
        forecast_html = '<p class="empty">Insufficient historical samples in this window for linear regression forecasting.</p>'

    eps = slo.get("endpoints") or []
    if eps:
        ep_rows = []
        for ep in eps:
            uptime = ep.get("uptime_percent")
            cls = "ok" if (uptime is not None and uptime >= 99.0) else ("warn" if (uptime is not None and uptime >= 95.0) else "crit")
            last_cls = "ok" if ep.get("last_ok") else "crit"
            last_lbl = f"UP ({ep['last_status_code']})" if ep.get("last_ok") else f"DOWN ({ep.get('last_error') or ep.get('last_status_code') or '?'})"
            ep_rows.append(
                f"<tr><td>{esc(ep['host'])}</td>"
                f"<td><strong>{esc(ep['name'])}</strong><div class='sub'>{esc(ep['url'])}</div></td>"
                f"<td>{ep['ok_checks']}/{ep['total_checks']}</td>"
                f"<td><span class='badge {cls}'>{esc(_fmt_num(uptime, '%', 2))}</span></td>"
                f"<td>{esc(_fmt_num(ep.get('p50_latency_ms'), ' ms', 1))}</td>"
                f"<td>{esc(_fmt_num(ep.get('p95_latency_ms'), ' ms', 1))}</td>"
                f"<td><span class='badge {last_cls}'>{esc(last_lbl)}</span></td></tr>"
            )
        eps_html = (
            "<table><thead><tr><th>Host</th><th>Endpoint</th><th>Checks</th><th>Uptime %</th>"
            "<th>P50</th><th>P95</th><th>Last Status</th></tr></thead>"
            f"<tbody>{''.join(ep_rows)}</tbody></table>"
        )
    else:
        eps_html = '<p class="empty">No endpoint checks recorded in this window.</p>'

    inc_items = inc_block.get("items") or []
    if inc_items:
        inc_rows = []
        for inc in inc_items:
            st = str(inc.get("status") or "open").lower()
            sev = str(inc.get("severity") or "WARNING").upper()
            st_cls = "crit" if st == "open" else ("warn" if st == "acknowledged" else "ok")
            sev_cls = "crit" if sev == "CRITICAL" else "warn"
            notes_html = f"<div class='sub'>{esc(inc['notes']).replace(chr(10), '<br/>')}</div>" if inc.get("notes") else ""
            inc_rows.append(
                f"<tr><td>#{inc['id']}</td>"
                f"<td><span class='badge {st_cls}'>{esc(st.upper())}</span></td>"
                f"<td><span class='badge {sev_cls}'>{esc(sev)}</span></td>"
                f"<td>{esc(inc['host'])}</td>"
                f"<td>{esc(inc['metric'])}</td>"
                f"<td>{esc(inc['opened_at'])}</td>"
                f"<td>{esc(inc.get('resolved_at') or '-')}</td>"
                f"<td>{esc(_format_duration(inc.get('opened_at'), inc.get('resolved_at')))}</td>"
                f"<td>{esc(inc.get('summary') or '')}{notes_html}</td></tr>"
            )
        incs_html = (
            "<table><thead><tr><th>ID</th><th>Status</th><th>Severity</th><th>Host</th>"
            "<th>Metric</th><th>Opened</th><th>Resolved</th><th>Duration</th><th>Summary / Notes</th></tr></thead>"
            f"<tbody>{''.join(inc_rows)}</tbody></table>"
        )
    else:
        incs_html = '<p class="empty">No incidents recorded in this window.</p>'

    if anom["total"]:
        breakdown_rows = "".join(
            f"<tr><td>{esc(r['host'])}</td><td>{esc(r['metric'])}</td><td>{r['count']}</td></tr>"
            for r in anom["breakdown"]
        )
        recent_items = "".join(
            f"<li><strong>[{esc(a.get('timestamp', ''))}]</strong> {esc(a.get('host', '-'))}: {esc(a.get('message', ''))}</li>"
            for a in anom["recent"][:10]
        )
        anom_html = (
            "<table><thead><tr><th>Host</th><th>Metric</th><th>Spikes</th></tr></thead>"
            f"<tbody>{breakdown_rows}</tbody></table>"
            f"<ul class='anom-list'>{recent_items}</ul>"
        )
    else:
        anom_html = '<p class="empty">No anomaly spikes detected in this window.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{esc(data['title'])} — {esc(scope)} ({data['hours']}h)</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; line-height: 1.45; }}
  header {{ background: #0f172a; color: #f8fafc; padding: 24px 32px; border-bottom: 4px solid #38bdf8; }}
  header h1 {{ margin: 0 0 6px; font-size: 1.5rem; }}
  header .meta {{ color: #cbd5e1; font-size: 0.9rem; }}
  main {{ max-width: 1120px; margin: 0 auto; padding: 24px 20px 48px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.5px; color: #64748b; font-weight: 600; }}
  .kpi-val {{ font-size: 1.25rem; font-weight: 700; margin: 6px 0 2px; color: #0f172a; }}
  .kpi-sub {{ font-size: 0.8rem; color: #64748b; }}
  section {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; overflow-x: auto; }}
  h2 {{ margin: 0 0 12px; font-size: 1.05rem; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ font-size: 0.75rem; text-transform: uppercase; color: #475569; background: #f1f5f9; }}
  .sub {{ font-size: 0.76rem; color: #64748b; margin-top: 2px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 0.72rem; font-weight: 700; }}
  .badge.ok {{ background: #dcfce7; color: #166534; }}
  .badge.warn {{ background: #fef9c3; color: #854d0e; }}
  .badge.crit {{ background: #fee2e2; color: #991b1b; }}
  .empty {{ color: #64748b; font-size: 0.9rem; margin: 4px 0; }}
  .anom-list {{ margin: 12px 0 0; padding-left: 18px; font-size: 0.85rem; }}
  footer {{ text-align: center; color: #64748b; font-size: 0.78rem; margin-top: 24px; }}
  @media print {{
    body {{ background: #fff; }}
    header {{ background: #fff; color: #0f172a; border-bottom: 2px solid #0f172a; padding: 12px 0; }}
    header .meta {{ color: #475569; }}
    section, .kpi {{ break-inside: avoid; box-shadow: none; }}
  }}
</style>
</head>
<body>
<header>
  <h1>{esc(data['title'])}</h1>
  <div class="meta">Scope: {esc(scope)} &bull; Window: Last {data['hours']} hour(s) &bull; Generated: {esc(data['generated_at'])} &bull; Server Health Monitor v{esc(data['version'])}</div>
</header>
<main>
  <div class="kpi-grid">{kpis_html}</div>
  <section><h2>Host Resource Summary</h2>{hosts_html}</section>
  <section><h2>Capacity &amp; Drift Forecast</h2>{forecast_html}</section>
  <section><h2>Endpoint SLA &amp; Uptime</h2>{eps_html}</section>
  <section><h2>Incidents &amp; MTTR</h2>{incs_html}</section>
  <section><h2>Anomaly Summary</h2>{anom_html}</section>
  <footer>Generated automatically by Python Server Health Monitor v{esc(data['version'])}.</footer>
</main>
</body>
</html>
"""


def generate_report(fmt="html", hours=24, host=None, db_path=database.DB_PATH, anomaly_detector=None, disk_critical=90.0):
    """Generate a report in 'html', 'md', or 'json'.

    Returns `(content_str, content_type, file_extension)`.
    """
    normalized = str(fmt or "html").strip().lower()
    if normalized == "markdown":
        normalized = "md"
    elif normalized == "htm":
        normalized = "html"
    if normalized not in ("html", "md", "json"):
        raise ValueError(f"Unsupported report format '{fmt}'. Expected 'html', 'md', or 'json'.")

    data = build_report_data(
        hours=hours,
        host=host,
        db_path=db_path,
        anomaly_detector=anomaly_detector,
        disk_critical=disk_critical,
    )
    if normalized == "json":
        return render_report_json(data), "application/json; charset=utf-8", "json"
    if normalized == "md":
        return render_report_markdown(data), "text/markdown; charset=utf-8", "md"
    return render_report_html(data), "text/html; charset=utf-8", "html"


def _build_digest_summary(data, output_path):
    ov = data.get("overall_summary") or {}
    slo = data.get("slo") or {}
    inc = data.get("incidents") or {}
    anom = data.get("anomalies") or {}
    return (
        f"Executive Digest ({data.get('hours', 24)}h): "
        f"{ov.get('samples', 0)} samples | "
        f"CPU avg {_fmt_num(ov.get('avg_cpu'), '%')} (peak {_fmt_num(ov.get('peak_cpu'), '%')}) | "
        f"Mem avg {_fmt_num(ov.get('avg_memory'), '%')} | "
        f"Disk avg {_fmt_num(ov.get('avg_disk'), '%')} | "
        f"Uptime {_fmt_num(slo.get('overall_uptime_percent'), '%', 2)} | "
        f"Incidents {inc.get('open', 0)} open / {inc.get('resolved', 0)} resolved | "
        f"Anomalies {anom.get('total', 0)} | "
        f"Saved: {output_path.name}"
    )


class ScheduledReportRunner:
    """Periodically writes timestamped executive reports, prunes old files, and optionally notifies."""

    def __init__(
        self,
        enabled=False,
        interval_hours=24,
        fmt="html",
        output_dir="reports",
        keep_last=14,
        notify=False,
        base_dir=None,
        db_path=database.DB_PATH,
        alert_manager=None,
        anomaly_detector=None,
        disk_critical=90.0,
        clock=None,
    ):
        self._lock = threading.Lock()
        self._clock = clock or time.time
        self.base_dir = Path(base_dir) if base_dir is not None else Path(__file__).parent
        self.db_path = db_path
        self.alert_manager = alert_manager
        self.anomaly_detector = anomaly_detector
        self.disk_critical = float(disk_critical)
        self.enabled = False
        self.interval_hours = 24.0
        self.fmt = "html"
        self.output_dir = self.base_dir / "reports"
        self.keep_last = 14
        self.notify = False
        self._last_run_ts = None
        self.reconfigure(
            enabled=enabled,
            interval_hours=interval_hours,
            fmt=fmt,
            output_dir=output_dir,
            keep_last=keep_last,
            notify=notify,
            disk_critical=disk_critical,
        )

    @classmethod
    def from_config(cls, config, base_dir=None, db_path=database.DB_PATH, alert_manager=None, anomaly_detector=None, clock=None):
        sr_cfg = (config or {}).get("scheduled_reports") or {}
        return cls(
            enabled=sr_cfg.get("enabled", False),
            interval_hours=sr_cfg.get("interval_hours", 24),
            fmt=sr_cfg.get("format", "html"),
            output_dir=sr_cfg.get("output_dir", "reports"),
            keep_last=sr_cfg.get("keep_last", 14),
            notify=sr_cfg.get("notify", False),
            base_dir=base_dir,
            db_path=db_path,
            alert_manager=alert_manager,
            anomaly_detector=anomaly_detector,
            disk_critical=float((config or {}).get("disk_critical", 90.0)),
            clock=clock,
        )

    def _now(self):
        return float(self._clock())

    def reconfigure(
        self,
        enabled=None,
        interval_hours=None,
        fmt=None,
        output_dir=None,
        keep_last=None,
        notify=None,
        disk_critical=None,
    ):
        with self._lock:
            if enabled is not None:
                self.enabled = bool(enabled)
            if interval_hours is not None:
                try:
                    self.interval_hours = max(0.01, float(interval_hours))
                except (TypeError, ValueError):
                    self.interval_hours = 24.0
            if fmt is not None:
                norm = str(fmt).strip().lower()
                if norm == "markdown":
                    norm = "md"
                elif norm == "htm":
                    norm = "html"
                self.fmt = norm if norm in ("html", "md", "json") else "html"
            if output_dir is not None:
                out = Path(str(output_dir).strip() or "reports")
                if not out.is_absolute():
                    out = self.base_dir / out
                self.output_dir = out
            if keep_last is not None:
                try:
                    self.keep_last = max(1, int(keep_last))
                except (TypeError, ValueError):
                    self.keep_last = 14
            if notify is not None:
                self.notify = bool(notify)
            if disk_critical is not None:
                try:
                    self.disk_critical = float(disk_critical)
                except (TypeError, ValueError):
                    pass

    def _seed_last_run_locked(self):
        if self._last_run_ts is not None:
            return
        if not self.output_dir.is_dir():
            return
        existing = [
            p for p in self.output_dir.iterdir()
            if p.is_file() and _REPORT_FILE_RE.match(p.name)
        ]
        if existing:
            newest = max(existing, key=lambda p: p.stat().st_mtime)
            age = self._now() - newest.stat().st_mtime
            if 0 <= age < (self.interval_hours * 3600.0):
                self._last_run_ts = newest.stat().st_mtime

    def _prune_old_reports(self, out_dir, keep_last):
        if keep_last < 1 or not out_dir.is_dir():
            return []
        candidates = [
            p for p in out_dir.iterdir()
            if p.is_file() and _REPORT_FILE_RE.match(p.name)
        ]
        candidates.sort(key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)
        removed = []
        for stale in candidates[keep_last:]:
            try:
                stale.unlink()
                removed.append(stale)
            except OSError as exc:
                logger.warning("Failed to prune old report %s: %s", stale, exc)
        return removed

    def maybe_run(self, force=False, host=None):
        """Generate a report if enabled and due (or `force=True`). Returns result dict or None."""
        now_ts = self._now()
        with self._lock:
            if not self.enabled and not force:
                return None
            self._seed_last_run_locked()
            interval_sec = self.interval_hours * 3600.0
            if not force and self._last_run_ts is not None and (now_ts - self._last_run_ts) < interval_sec:
                return None

            fmt = self.fmt
            out_dir = self.output_dir
            keep_last = self.keep_last
            notify = self.notify
            lookback_hours = max(1, int(round(self.interval_hours)))
            disk_crit = self.disk_critical
            db_path = self.db_path
            alert_mgr = self.alert_manager
            anom_det = self.anomaly_detector
            self._last_run_ts = now_ts

        out_dir.mkdir(parents=True, exist_ok=True)
        data = build_report_data(
            hours=lookback_hours,
            host=host,
            db_path=db_path,
            anomaly_detector=anom_det,
            disk_critical=disk_crit,
        )
        if fmt == "json":
            content, ext = render_report_json(data), "json"
        elif fmt == "md":
            content, ext = render_report_markdown(data), "md"
        else:
            content, ext = render_report_html(data), "html"

        stamp = datetime.fromtimestamp(now_ts).strftime("%Y%m%d_%H%M%S")
        target = out_dir / f"health_report_{stamp}.{ext}"
        counter = 2
        while target.exists():
            target = out_dir / f"health_report_{stamp}_{counter}.{ext}"
            counter += 1
        target.write_text(content, encoding="utf-8")

        removed = self._prune_old_reports(out_dir, keep_last)
        summary = _build_digest_summary(data, target)
        logger.info("Scheduled %s report saved to %s (pruned %d old)", fmt.upper(), target, len(removed))

        try:
            database.log_audit_event(
                "scheduled_report_generated",
                actor="scheduler",
                target=str(target.name),
                detail=f"format={fmt}, pruned={len(removed)}",
                db_path=db_path,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to audit scheduled report generation: %s", exc)

        notified = None
        if notify and alert_mgr is not None:
            notified = alert_mgr.dispatch(
                "ScheduledReport",
                0.0,
                0.0,
                severity="REPORT",
                custom_message=summary,
                host=host or database.default_host(),
            )

        return {
            "path": target,
            "format": fmt,
            "pruned": [str(p) for p in removed],
            "summary": summary,
            "notified": notified,
        }
