"""Extended system telemetry: multi-drive disks, Network/Disk I/O rates, and top processes (v3.0)."""
import platform
import socket
import sys
import time
from datetime import datetime

import psutil


def _primary_disk_path():
    return "C:\\" if sys.platform == "win32" else "/"


def _bytes_to_gb(num_bytes):
    return round(num_bytes / (1024 ** 3), 2)


def collect_system_info():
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
        "hostname": socket.gethostname(),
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
