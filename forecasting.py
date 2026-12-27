"""Pure-Python capacity forecasting and drift detection (v6.0).

Uses least-squares linear regression over SQLite `health_checks` (or hourly
rollups for windows > 48h) with zero third-party numeric dependencies to compute:
- Disk exhaustion ETA (days until `critical` threshold, or "Stable")
- Memory drift slope (%/hour) with sustained upward drift / potential leak flag
- CPU trend ("rising", "falling", "stable") and per-metric R-squared confidence
"""
import math

import database

DEFAULT_MIN_SAMPLES = 5
DEFAULT_DISK_CRITICAL = 90.0
DEFAULT_MEMORY_DRIFT_PCT_PER_HOUR = 0.25
DEFAULT_MEMORY_DRIFT_MIN_R2 = 0.5
DEFAULT_CPU_TREND_PCT_PER_HOUR = 0.1
DEFAULT_CPU_TREND_MIN_R2 = 0.2
DEFAULT_DISK_TREND_PCT_PER_HOUR = 0.01


def linear_regression(xs, ys):
    """Return `(slope, intercept, r_squared)` via ordinary least squares.

    Returns `(0.0, mean_y, 0.0)` when fewer than 2 points or zero x-variance.
    """
    n = len(xs)
    if n == 0 or n != len(ys):
        return 0.0, 0.0, 0.0
    y_mean = sum(ys) / n
    if n < 2:
        return 0.0, y_mean, 0.0

    x_mean = sum(xs) / n
    sxx = sum((x - x_mean) ** 2 for x in xs)
    if sxx <= 1e-12:
        return 0.0, y_mean, 0.0

    sxy = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys))
    slope = sxy / sxx
    intercept = y_mean - slope * x_mean

    ss_tot = sum((y - y_mean) ** 2 for y in ys)
    if ss_tot <= 1e-12:
        r_squared = 0.0
    else:
        ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
        r_squared = max(0.0, min(1.0, 1.0 - (ss_res / ss_tot)))

    if not (math.isfinite(slope) and math.isfinite(intercept) and math.isfinite(r_squared)):
        return 0.0, y_mean, 0.0
    return slope, intercept, r_squared


def _classify_trend(slope, threshold, r_squared, min_r2=0.2):
    if r_squared < min_r2:
        return "stable"
    if slope > threshold:
        return "rising"
    if slope < -threshold:
        return "falling"
    return "stable"


def _extract_series(rows, metric_key):
    parsed = []
    for row in rows:
        dt = database._parse_ts(row.get("timestamp"))
        val = row.get(metric_key)
        if dt is None or val is None:
            continue
        try:
            fval = float(val)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(fval):
            continue
        parsed.append((dt, fval))
    if not parsed:
        return [], [], 0.0
    parsed.sort(key=lambda item: item[0])
    t0 = parsed[0][0]
    xs = [(dt - t0).total_seconds() / 3600.0 for dt, _ in parsed]
    ys = [val for _, val in parsed]
    span_hours = xs[-1] - xs[0] if len(xs) >= 2 else 0.0
    return xs, ys, max(0.0, span_hours)


def compute_forecast(
    rows,
    disk_critical=DEFAULT_DISK_CRITICAL,
    hours=24,
    host="all",
    min_samples=DEFAULT_MIN_SAMPLES,
    memory_drift_threshold=DEFAULT_MEMORY_DRIFT_PCT_PER_HOUR,
    memory_drift_min_r2=DEFAULT_MEMORY_DRIFT_MIN_R2,
    cpu_trend_threshold=DEFAULT_CPU_TREND_PCT_PER_HOUR,
    cpu_trend_min_r2=DEFAULT_CPU_TREND_MIN_R2,
):
    """Compute disk ETA, memory drift, and CPU trend from chronological history rows."""
    crit_limit = float(disk_critical)
    min_n = max(2, int(min_samples))

    disk_xs, disk_ys, disk_span = _extract_series(rows, "disk")
    mem_xs, mem_ys, mem_span = _extract_series(rows, "memory")
    cpu_xs, cpu_ys, cpu_span = _extract_series(rows, "cpu")

    sample_count = max(len(disk_ys), len(mem_ys), len(cpu_ys))
    window_hours = round(max(disk_span, mem_span, cpu_span), 2)

    # Disk exhaustion ETA
    disk_current = round(disk_ys[-1], 2) if disk_ys else None
    if len(disk_ys) >= min_n and disk_span > 1e-6:
        d_slope, _d_int, d_r2 = linear_regression(disk_xs, disk_ys)
        if disk_current is not None and disk_current >= crit_limit and d_slope > 0:
            days_to_critical = 0.0
            eta_label = "0.0 days"
        elif d_slope > 0 and disk_current is not None:
            hours_left = (crit_limit - disk_current) / d_slope
            days_to_critical = round(max(0.0, hours_left / 24.0), 2)
            eta_label = f"{days_to_critical:.1f} days"
        else:
            days_to_critical = None
            eta_label = "Stable"
        disk_trend = _classify_trend(d_slope, DEFAULT_DISK_TREND_PCT_PER_HOUR, d_r2, min_r2=0.2)
    else:
        d_slope, d_r2 = 0.0, 0.0
        days_to_critical = None
        eta_label = "Stable"
        disk_trend = "stable"

    # Memory drift / leak detection
    mem_current = round(mem_ys[-1], 2) if mem_ys else None
    if len(mem_ys) >= min_n and mem_span > 1e-6:
        m_slope, _m_int, m_r2 = linear_regression(mem_xs, mem_ys)
        drift_detected = bool(m_slope >= float(memory_drift_threshold) and m_r2 >= float(memory_drift_min_r2))
        mem_trend = _classify_trend(m_slope, float(memory_drift_threshold) * 0.4, m_r2, min_r2=0.2)
    else:
        m_slope, m_r2 = 0.0, 0.0
        drift_detected = False
        mem_trend = "stable"

    # CPU trend
    cpu_current = round(cpu_ys[-1], 2) if cpu_ys else None
    if len(cpu_ys) >= min_n and cpu_span > 1e-6:
        c_slope, _c_int, c_r2 = linear_regression(cpu_xs, cpu_ys)
        cpu_trend = _classify_trend(c_slope, float(cpu_trend_threshold), c_r2, min_r2=float(cpu_trend_min_r2))
    else:
        c_slope, c_r2 = 0.0, 0.0
        cpu_trend = "stable"

    insufficient_data = bool(sample_count < min_n or window_hours <= 0.0)

    return {
        "hours": int(hours),
        "host": host or "all",
        "samples": sample_count,
        "window_hours": window_hours,
        "insufficient_data": insufficient_data,
        "disk": {
            "current_percent": disk_current,
            "critical_threshold": crit_limit,
            "slope_pct_per_hour": round(d_slope, 4),
            "slope_pct_per_day": round(d_slope * 24.0, 4),
            "r_squared": round(d_r2, 4),
            "days_to_critical": days_to_critical,
            "eta": eta_label,
            "trend": disk_trend,
        },
        "memory": {
            "current_percent": mem_current,
            "slope_pct_per_hour": round(m_slope, 4),
            "r_squared": round(m_r2, 4),
            "drift_detected": drift_detected,
            "trend": mem_trend,
        },
        "cpu": {
            "current_percent": cpu_current,
            "slope_pct_per_hour": round(c_slope, 4),
            "r_squared": round(c_r2, 4),
            "trend": cpu_trend,
        },
    }


def _pick_most_urgent_forecast(per_host_forecasts, hours):
    """Choose the most urgent host forecast for multi-host top-level summary."""
    if not per_host_forecasts:
        return compute_forecast([], hours=hours, host="all")

    def urgency_key(fc):
        days = fc["disk"]["days_to_critical"]
        has_eta = 0 if days is not None else 1
        eta_val = days if days is not None else float("inf")
        leak_rank = 0 if fc["memory"]["drift_detected"] else 1
        return (has_eta, eta_val, leak_rank, -fc["samples"])

    chosen = min(per_host_forecasts, key=urgency_key)
    summary = {
        "hours": int(hours),
        "host": "all",
        "selected_host": chosen["host"],
        "samples": sum(fc["samples"] for fc in per_host_forecasts),
        "window_hours": max((fc["window_hours"] for fc in per_host_forecasts), default=0.0),
        "insufficient_data": all(fc["insufficient_data"] for fc in per_host_forecasts),
        "disk": dict(chosen["disk"]),
        "memory": dict(chosen["memory"]),
        "cpu": dict(chosen["cpu"]),
        "hosts": per_host_forecasts,
    }
    return summary


def forecast_from_db(
    hours=24,
    host=None,
    db_path=database.DB_PATH,
    disk_critical=DEFAULT_DISK_CRITICAL,
    limit=5000,
    **kwargs,
):
    """Fetch history from SQLite and compute forecast (per-host aware when host='all')."""
    lookback = max(1, int(hours))
    host_filter = None
    if host is not None and str(host).strip().lower() not in ("", "all"):
        host_filter = str(host).strip()

    if host_filter is not None:
        rows = database.get_history(hours=lookback, limit=limit, db_path=db_path, host=host_filter)
        fc = compute_forecast(
            rows,
            disk_critical=disk_critical,
            hours=lookback,
            host=host_filter,
            **kwargs,
        )
        fc["hosts"] = [dict(fc)] if rows else []
        return fc

    all_rows = database.get_history(hours=lookback, limit=limit, db_path=db_path, host=None)
    if not all_rows:
        fc = compute_forecast([], disk_critical=disk_critical, hours=lookback, host="all", **kwargs)
        fc["hosts"] = []
        return fc

    grouped = {}
    for row in all_rows:
        h_name = row.get("host") or database.default_host()
        grouped.setdefault(h_name, []).append(row)

    per_host = [
        compute_forecast(
            grouped[h_name],
            disk_critical=disk_critical,
            hours=lookback,
            host=h_name,
            **kwargs,
        )
        for h_name in sorted(grouped.keys())
    ]

    if len(per_host) == 1:
        single = dict(per_host[0])
        single["host"] = "all"
        single["selected_host"] = per_host[0]["host"]
        single["hosts"] = per_host
        return single

    return _pick_most_urgent_forecast(per_host, hours=lookback)
