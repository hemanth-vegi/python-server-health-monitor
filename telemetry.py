"""Extended system telemetry & Z-score anomaly detection (v7.0).

Provides:
- collect_system_info()     : hostname, OS, CPU count, uptime, boot time
- collect_core_metrics()    : CPU, Memory, and primary Disk usage
- collect_all_disks()       : per-mountpoint disk usage
- collect_top_processes()   : top processes sorted by memory/CPU
- collect_listening_ports() : active listening network sockets with PID/process
- IOTracker                 : Network and Disk throughput rates (KB/s)
- AnomalyDetector           : rolling Z-score spike detector (default last 30 samples)
"""
import math
import platform
import socket
import sys
import threading
import time
from collections import deque
from datetime import datetime

import psutil


def _primary_disk_path():
    return "C:\\" if sys.platform == "win32" else "/"


def _bytes_to_gb(num_bytes):
    return round(num_bytes / (1024 ** 3), 2)


def collect_system_info(hostname=None):
    boot_ts = psutil.boot_time()
    uptime_seconds = max(0, int(time.time() - boot_ts))
    days, rem = divmod(uptime_seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")

    return {
        "hostname": (hostname or "").strip() or socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu_cores": psutil.cpu_count(logical=True) or 1,
        "uptime": " ".join(parts),
        "boot_time": datetime.fromtimestamp(boot_ts).strftime("%Y-%m-%d %H:%M:%S"),
    }


def collect_core_metrics(config):
    cpu = psutil.cpu_percent(interval=1)
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage(_primary_disk_path())
    return [
        {
            "name": "CPU",
            "usage": cpu,
            "warning": config["cpu_limit"],
            "critical": config.get("cpu_critical", 100),
            "detail": f"{psutil.cpu_count(logical=True) or 1} cores",
        },
        {
            "name": "Memory",
            "usage": vm.percent,
            "warning": config["memory_limit"],
            "critical": config.get("memory_critical", 100),
            "detail": f"{_bytes_to_gb(vm.used):.1f} / {_bytes_to_gb(vm.total):.1f} GB",
        },
        {
            "name": "Disk",
            "usage": disk.percent,
            "warning": config["disk_limit"],
            "critical": config.get("disk_critical", 100),
            "detail": f"{_bytes_to_gb(disk.used):.1f} / {_bytes_to_gb(disk.total):.1f} GB",
        },
    ]


def collect_all_disks(config):
    warning = config["disk_limit"]
    critical = config.get("disk_critical", 100)
    disks = []
    seen = set()
    for part in psutil.disk_partitions(all=False):
        if part.mountpoint in seen:
            continue
        if "cdrom" in (part.opts or "").lower() or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        seen.add(part.mountpoint)
        disks.append(
            {
                "device": part.device,
                "mountpoint": part.mountpoint,
                "fstype": part.fstype,
                "usage": usage.percent,
                "used_gb": _bytes_to_gb(usage.used),
                "total_gb": _bytes_to_gb(usage.total),
                "warning": warning,
                "critical": critical,
            }
        )
    return disks


def collect_top_processes(limit=5):
    procs = []
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            info = proc.info
            pid = info.get("pid")
            name = info.get("name") or "unknown"
            if pid == 0 or name.lower() == "system idle process":
                continue
            procs.append(
                {
                    "pid": pid,
                    "name": name,
                    "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                    "memory_percent": round(float(info.get("memory_percent") or 0.0), 1),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    procs.sort(key=lambda p: (p["memory_percent"], p["cpu_percent"]), reverse=True)
    return procs[:limit]


def collect_listening_ports(limit=25):
    """Return active listening inet sockets with proto, address, port, pid, and process."""
    capped = max(1, min(200, int(limit)))
    entries = []
    seen = set()
    proc_name_cache = {}
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError):
        return []

    for conn in connections:
        try:
            if getattr(conn, "status", None) != psutil.CONN_LISTEN:
                continue
            laddr = getattr(conn, "laddr", None)
            if not laddr or not hasattr(laddr, "port"):
                continue
            is_v6 = getattr(conn, "family", None) == socket.AF_INET6
            is_udp = getattr(conn, "type", None) == socket.SOCK_DGRAM
            proto = ("udp6" if is_v6 else "udp") if is_udp else ("tcp6" if is_v6 else "tcp")
            address = str(laddr.ip)
            port = int(laddr.port)
            pid = conn.pid
            key = (proto, address, port, pid)
            if key in seen:
                continue
            seen.add(key)

            proc_name = ""
            if pid:
                if pid in proc_name_cache:
                    proc_name = proc_name_cache[pid]
                else:
                    try:
                        proc_name = psutil.Process(pid).name() or ""
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, PermissionError, OSError):
                        proc_name = ""
                    proc_name_cache[pid] = proc_name

            entries.append(
                {
                    "proto": proto,
                    "address": address,
                    "port": port,
                    "pid": pid,
                    "process": proc_name or "-",
                }
            )
        except (psutil.AccessDenied, PermissionError, OSError):
            continue

    entries.sort(key=lambda item: (item["port"], item["proto"], item["address"]))
    return entries[:capped]


class IOTracker:
    """Computes Network and Disk throughput rates (KB/s) between consecutive samples."""

    def __init__(self):
        self._last_ts = None
        self._last_net = None
        self._last_disk = None

    def sample(self):
        now = time.monotonic()
        net = psutil.net_io_counters()
        disk = psutil.disk_io_counters()

        rates = {
            "net_sent_kbps": 0.0,
            "net_recv_kbps": 0.0,
            "disk_read_kbps": 0.0,
            "disk_write_kbps": 0.0,
        }

        if self._last_ts is not None:
            dt = max(now - self._last_ts, 0.001)
            if net is not None and self._last_net is not None:
                rates["net_sent_kbps"] = round(max(0, net.bytes_sent - self._last_net.bytes_sent) / 1024.0 / dt, 1)
                rates["net_recv_kbps"] = round(max(0, net.bytes_recv - self._last_net.bytes_recv) / 1024.0 / dt, 1)
            if disk is not None and self._last_disk is not None:
                rates["disk_read_kbps"] = round(max(0, disk.read_bytes - self._last_disk.read_bytes) / 1024.0 / dt, 1)
                rates["disk_write_kbps"] = round(max(0, disk.write_bytes - self._last_disk.write_bytes) / 1024.0 / dt, 1)

        self._last_ts = now
        self._last_net = net
        self._last_disk = disk
        return rates


def _compute_stats(values):
    n = len(values)
    mean = sum(values) / n
    variance = sum((v - mean) ** 2 for v in values) / n
    return mean, math.sqrt(variance)


class AnomalyDetector:
    """Rolling Z-score spike detector across CPU, Memory, and HTTP latency metrics.

    Compares each incoming observation against the prior `window_size` samples
    (default 30) for the same `(host, metric)`. A floor `min_std` prevents
    false positives when the baseline is completely flat.
    """

    def __init__(
        self,
        window_size=30,
        z_threshold=3.0,
        min_samples=10,
        min_std_percent=1.0,
        min_std_latency_ms=5.0,
        enabled=True,
    ):
        self._lock = threading.Lock()
        self.window_size = max(5, int(window_size))
        self.z_threshold = float(z_threshold)
        self.min_samples = max(3, int(min_samples))
        self.min_std_percent = max(0.1, float(min_std_percent))
        self.min_std_latency_ms = max(1.0, float(min_std_latency_ms))
        self.enabled = bool(enabled)
        self._windows = {}

    def reconfigure(
        self,
        window_size=None,
        z_threshold=None,
        min_samples=None,
        min_std_percent=None,
        min_std_latency_ms=None,
        enabled=None,
    ):
        with self._lock:
            if window_size is not None:
                new_size = max(5, int(window_size))
                if new_size != self.window_size:
                    self.window_size = new_size
                    self._windows = {k: deque(v, maxlen=new_size) for k, v in self._windows.items()}
            if z_threshold is not None:
                self.z_threshold = float(z_threshold)
            if min_samples is not None:
                self.min_samples = max(3, int(min_samples))
            if min_std_percent is not None:
                self.min_std_percent = max(0.1, float(min_std_percent))
            if min_std_latency_ms is not None:
                self.min_std_latency_ms = max(1.0, float(min_std_latency_ms))
            if enabled is not None:
                self.enabled = bool(enabled)

    def observe(self, host, metric, value, timestamp=None, unit="%", min_std=None):
        """Record a sample and return an anomaly dict if it spikes, else None."""
        val = float(value)
        if not math.isfinite(val):
            return None
        host_name = (host or "").strip() or socket.gethostname() or "localhost"
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        key = (host_name, metric)

        with self._lock:
            buf = self._windows.get(key)
            if buf is None:
                buf = deque(maxlen=self.window_size)
                self._windows[key] = buf

            anomaly = None
            if self.enabled and len(buf) >= self.min_samples:
                mean, std = _compute_stats(buf)
                floor = min_std
                if floor is None:
                    floor = self.min_std_latency_ms if unit == "ms" else self.min_std_percent
                effective_std = max(std, floor)
                z_score = (val - mean) / effective_std
                if z_score >= self.z_threshold:
                    anomaly = {
                        "host": host_name,
                        "metric": metric,
                        "value": round(val, 2),
                        "mean": round(mean, 2),
                        "std": round(std, 2),
                        "z_score": round(z_score, 2),
                        "threshold": self.z_threshold,
                        "timestamp": ts,
                        "unit": unit,
                        "message": (
                            f"ANOMALY: {metric} spiked to {val:.1f}{unit} "
                            f"(baseline {mean:.1f}{unit}, z={z_score:.2f})"
                        ),
                    }

            buf.append(val)
            return anomaly

    def observe_snapshot(self, snapshot, host=None):
        """Evaluate CPU, Memory, and HTTP endpoint latencies in a snapshot."""
        host_name = (
            (host or "").strip()
            or (snapshot.get("host") or "").strip()
            or ((snapshot.get("system") or {}).get("hostname") or "").strip()
            or socket.gethostname()
            or "localhost"
        )
        ts = snapshot.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        anomalies = []

        for m in snapshot.get("metrics") or []:
            name = m.get("name")
            if name in ("CPU", "Memory") and m.get("usage") is not None:
                hit = self.observe(host_name, name, m["usage"], timestamp=ts, unit="%")
                if hit is not None:
                    anomalies.append(hit)

        for ep in snapshot.get("endpoints") or []:
            lat = ep.get("latency_ms")
            if ep.get("ok") and lat is not None:
                metric_name = f"Latency:{ep.get('name', 'service')}"
                hit = self.observe(host_name, metric_name, lat, timestamp=ts, unit="ms")
                if hit is not None:
                    anomalies.append(hit)

        return anomalies

    @staticmethod
    def evaluate_series(
        rows,
        window_size=30,
        z_threshold=3.0,
        min_samples=10,
        min_std_percent=1.0,
        metrics=("cpu", "memory"),
    ):
        """Detect spike markers on chronological history rows for chart annotations."""
        detector = AnomalyDetector(
            window_size=window_size,
            z_threshold=z_threshold,
            min_samples=min_samples,
            min_std_percent=min_std_percent,
            enabled=True,
        )
        markers = []
        for idx, row in enumerate(rows):
            row_host = row.get("host") or "default"
            ts = row.get("timestamp", "")
            for metric_key in metrics:
                val = row.get(metric_key)
                if val is None:
                    continue
                label = "CPU" if metric_key == "cpu" else ("Memory" if metric_key == "memory" else metric_key.title())
                hit = detector.observe(row_host, label, val, timestamp=ts, unit="%")
                if hit is not None:
                    hit["index"] = idx
                    hit["series"] = metric_key
                    markers.append(hit)
        return markers
