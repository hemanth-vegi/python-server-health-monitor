"""Synthetic TCP, DNS, and TLS certificate probes (v6.0).

Uses only Python stdlib (`socket`, `ssl`, `time`, `datetime`) with zero extra
dependencies. Probe results are structured to integrate cleanly with:
- `endpoint_checks` SQLite persistence (for SLA/uptime tracking)
- `_process_alerts()` incident opening/escalation/auto-resolution
- Prometheus `/metrics` (`server_health_probe_up`, `server_health_probe_latency_ms`,
  `server_health_tls_cert_days_remaining`)
- Web Dashboard Services & Probes panel
"""
import logging
import socket
import ssl
import time
from datetime import datetime, timezone

logger = logging.getLogger("server_health.probes")

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_TLS_PORT = 443
DEFAULT_TLS_WARN_DAYS = 30
DEFAULT_TLS_CRITICAL_DAYS = 7


def _normalize_timeout(raw):
    try:
        val = float(raw)
        if val > 0:
            return val
    except (TypeError, ValueError):
        pass
    return DEFAULT_TIMEOUT_SECONDS


def run_tcp_probe(name, host, port, timeout_seconds=DEFAULT_TIMEOUT_SECONDS):
    """Connect to host:port over TCP and measure handshake latency in ms."""
    target_host = str(host or "").strip()
    target_port = int(port)
    timeout = _normalize_timeout(timeout_seconds)
    url = f"tcp://{target_host}:{target_port}"
    start = time.perf_counter()
    try:
        with socket.create_connection((target_host, target_port), timeout=timeout):
            latency_ms = (time.perf_counter() - start) * 1000.0
        return {
            "name": name,
            "type": "tcp",
            "host": target_host,
            "port": target_port,
            "url": url,
            "target": f"{target_host}:{target_port}",
            "ok": True,
            "status_code": None,
            "latency_ms": round(latency_ms, 2),
            "error": None,
            "severity": "OK",
        }
    except OSError as exc:
        latency_ms = (time.perf_counter() - start) * 1000.0
        return {
            "name": name,
            "type": "tcp",
            "host": target_host,
            "port": target_port,
            "url": url,
            "target": f"{target_host}:{target_port}",
            "ok": False,
            "status_code": None,
            "latency_ms": round(latency_ms, 2),
            "error": exc.__class__.__name__,
            "severity": "CRITICAL",
        }


def run_dns_probe(name, hostname, timeout_seconds=DEFAULT_TIMEOUT_SECONDS):
    """Resolve hostname via socket.getaddrinfo and record latency (ms) and IP count."""
    target_host = str(hostname or "").strip()
    _ = _normalize_timeout(timeout_seconds)
    url = f"dns://{target_host}"
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(target_host, None, type=socket.SOCK_STREAM)
        latency_ms = (time.perf_counter() - start) * 1000.0
        ips = []
        seen = set()
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                ip = str(sockaddr[0])
                if ip not in seen:
                    seen.add(ip)
                    ips.append(ip)
        ok = len(ips) > 0
        return {
            "name": name,
            "type": "dns",
            "host": target_host,
            "port": None,
            "url": url,
            "target": target_host,
            "ok": ok,
            "status_code": None,
            "latency_ms": round(latency_ms, 2),
            "ip_count": len(ips),
            "resolved_ips": ips,
            "error": None if ok else "NoRecords",
            "severity": "OK" if ok else "CRITICAL",
        }
    except OSError as exc:
        latency_ms = (time.perf_counter() - start) * 1000.0
        return {
            "name": name,
            "type": "dns",
            "host": target_host,
            "port": None,
            "url": url,
            "target": target_host,
            "ok": False,
            "status_code": None,
            "latency_ms": round(latency_ms, 2),
            "ip_count": 0,
            "resolved_ips": [],
            "error": exc.__class__.__name__,
            "severity": "CRITICAL",
        }


def run_tls_probe(
    name,
    host,
    port=DEFAULT_TLS_PORT,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    warn_days=DEFAULT_TLS_WARN_DAYS,
    critical_days=DEFAULT_TLS_CRITICAL_DAYS,
    server_name=None,
    now=None,
):
    """Perform a TLS handshake, inspect certificate expiry, and classify severity."""
    target_host = str(host or "").strip()
    target_port = int(port or DEFAULT_TLS_PORT)
    sni = str(server_name or target_host).strip()
    timeout = _normalize_timeout(timeout_seconds)
    warn_d = float(warn_days)
    crit_d = float(critical_days)
    url = f"tls://{target_host}:{target_port}"
    now_dt = now if isinstance(now, datetime) else datetime.now(timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)

    start = time.perf_counter()
    try:
        context = ssl.create_default_context()
        with socket.create_connection((target_host, target_port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=sni) as ssock:
                cert = ssock.getpeercert() or {}
        latency_ms = (time.perf_counter() - start) * 1000.0

        not_after_raw = cert.get("notAfter")
        if not not_after_raw:
            return {
                "name": name,
                "type": "tls",
                "host": target_host,
                "port": target_port,
                "url": url,
                "target": f"{target_host}:{target_port}",
                "ok": False,
                "status_code": None,
                "latency_ms": round(latency_ms, 2),
                "days_remaining": None,
                "not_after": None,
                "warn_days": warn_d,
                "critical_days": crit_d,
                "error": "MissingCertExpiry",
                "severity": "CRITICAL",
            }

        expiry_epoch = ssl.cert_time_to_seconds(not_after_raw)
        expiry_dt = datetime.fromtimestamp(expiry_epoch, tz=timezone.utc)
        days_remaining = round((expiry_dt - now_dt).total_seconds() / 86400.0, 1)

        if days_remaining < crit_d:
            severity = "CRITICAL"
            ok = False
            error = (
                f"TLS cert expired ({days_remaining:.1f}d)"
                if days_remaining < 0
                else f"TLS cert expires in {days_remaining:.1f}d"
            )
        elif days_remaining < warn_d:
            severity = "WARNING"
            ok = True
            error = f"TLS cert expires in {days_remaining:.1f}d"
        else:
            severity = "OK"
            ok = True
            error = None

        return {
            "name": name,
            "type": "tls",
            "host": target_host,
            "port": target_port,
            "url": url,
            "target": f"{target_host}:{target_port}",
            "ok": ok,
            "status_code": None,
            "latency_ms": round(latency_ms, 2),
            "days_remaining": days_remaining,
            "not_after": expiry_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "warn_days": warn_d,
            "critical_days": crit_d,
            "error": error,
            "severity": severity,
        }
    except (OSError, ssl.SSLError, ValueError) as exc:
        latency_ms = (time.perf_counter() - start) * 1000.0
        return {
            "name": name,
            "type": "tls",
            "host": target_host,
            "port": target_port,
            "url": url,
            "target": f"{target_host}:{target_port}",
            "ok": False,
            "status_code": None,
            "latency_ms": round(latency_ms, 2),
            "days_remaining": None,
            "not_after": None,
            "warn_days": warn_d,
            "critical_days": crit_d,
            "error": exc.__class__.__name__,
            "severity": "CRITICAL",
        }


def run_probe(probe_cfg, idx=1):
    """Execute a single probe definition dict from config.yaml."""
    p_type = str(probe_cfg.get("type") or "").strip().lower()
    name = str(probe_cfg.get("name") or f"{p_type.upper() or 'Probe'} {idx}").strip()
    host = str(probe_cfg.get("host") or probe_cfg.get("hostname") or "").strip()
    timeout = probe_cfg.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)

    if not host:
        logger.warning("Skipping probe '%s': missing 'host'/'hostname'", name)
        return None

    if p_type == "tcp":
        port = probe_cfg.get("port")
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            logger.warning("Skipping TCP probe '%s': invalid port %r", name, port)
            return None
        if not (1 <= port_int <= 65535):
            logger.warning("Skipping TCP probe '%s': port %d out of range", name, port_int)
            return None
        return run_tcp_probe(name, host, port_int, timeout_seconds=timeout)

    if p_type == "dns":
        return run_dns_probe(name, host, timeout_seconds=timeout)

    if p_type == "tls":
        port = probe_cfg.get("port", DEFAULT_TLS_PORT)
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            logger.warning("Skipping TLS probe '%s': invalid port %r", name, port)
            return None
        if not (1 <= port_int <= 65535):
            logger.warning("Skipping TLS probe '%s': port %d out of range", name, port_int)
            return None
        warn_days = probe_cfg.get("warn_days", DEFAULT_TLS_WARN_DAYS)
        critical_days = probe_cfg.get("critical_days", DEFAULT_TLS_CRITICAL_DAYS)
        server_name = probe_cfg.get("server_name")
        return run_tls_probe(
            name,
            host,
            port=port_int,
            timeout_seconds=timeout,
            warn_days=warn_days,
            critical_days=critical_days,
            server_name=server_name,
        )

    logger.warning("Skipping probe '%s': unsupported type '%s'", name, p_type)
    return None


def run_probes(config):
    """Run all enabled synthetic probes defined under `probes:` in config."""
    results = []
    for idx, item in enumerate((config or {}).get("probes") or [], start=1):
        if not isinstance(item, dict) or not item.get("enabled", True):
            continue
        res = run_probe(item, idx=idx)
        if res is not None:
            results.append(res)
    return results
