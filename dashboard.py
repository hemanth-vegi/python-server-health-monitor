"""Live terminal dashboard rendering using rich (v4.0).

Color coding:
- green  -> usage below the YAML warning threshold (normal)
- yellow -> usage at/above warning threshold (approaching breach)
- red    -> usage at/above critical threshold (breached)
"""
import time
from collections import deque

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

BAR_WIDTH = 30


def color_for(usage, warning, critical):
    if usage >= critical:
        return "red"
    if usage >= warning:
        return "yellow"
    return "green"


def status_for(usage, warning, critical):
    if usage >= critical:
        return "CRITICAL"
    if usage >= warning:
        return "WARNING"
    return "OK"


def _supports_unicode_bar(console):
    encoding = getattr(console, "encoding", None) or "utf-8"
    try:
        "\u2588\u2591".encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def _bar(usage, width=BAR_WIDTH, unicode_blocks=True):
    filled = int(round(max(0.0, min(100.0, usage)) / 100.0 * width))
    fill_char = "\u2588" if unicode_blocks else "#"
    empty_char = "\u2591" if unicode_blocks else "-"
    return fill_char * filled + empty_char * (width - filled)


class Dashboard:
    def __init__(self, max_events=8, console=None):
        self.console = console or Console()
        self._events = deque(maxlen=max_events)
        self._unicode_bar = _supports_unicode_bar(self.console)

    def add_event(self, message, style=None):
        ts = time.strftime("%H:%M:%S")
        if style:
            self._events.append(f"[dim]{ts}[/dim] [{style}]{message}[/{style}]")
        else:
            self._events.append(f"[dim]{ts}[/dim] {message}")

    def render(self, metrics, endpoints=None, io_rates=None, disks=None, processes=None, probes=None):
        table = Table(expand=True, show_header=True, header_style="bold cyan")
        table.add_column("Metric", style="bold")
        table.add_column("Usage", justify="right")
        table.add_column("Bar")
        table.add_column("Detail", style="dim")
        table.add_column("Status")

        for m in metrics:
            color = color_for(m["usage"], m["warning"], m["critical"])
            table.add_row(
                m["name"],
                f"{m['usage']:.1f}%",
                Text(_bar(m["usage"], unicode_blocks=self._unicode_bar), style=color),
                m.get("detail", ""),
                Text(status_for(m["usage"], m["warning"], m["critical"]), style=color),
            )

        panels = [Panel(table, title="System Metrics", border_style="cyan")]

        if io_rates or (disks and len(disks) > 1):
            parts = []
            if io_rates:
                parts.append(
                    f"[bold cyan]Net:[/bold cyan] UP {io_rates['net_sent_kbps']:.1f} KB/s | "
                    f"DOWN {io_rates['net_recv_kbps']:.1f} KB/s    "
                    f"[bold cyan]Disk I/O:[/bold cyan] R {io_rates['disk_read_kbps']:.1f} KB/s | "
                    f"W {io_rates['disk_write_kbps']:.1f} KB/s"
                )
            if disks and len(disks) > 1:
                drive_bits = []
                for d in disks:
                    c = color_for(d["usage"], d["warning"], d["critical"])
                    drive_bits.append(f"[{c}]{d['mountpoint']} {d['usage']:.0f}%[/{c}] ({d['used_gb']:.0f}/{d['total_gb']:.0f}GB)")
                parts.append("[bold cyan]Drives:[/bold cyan] " + "  |  ".join(drive_bits))
            panels.append(Panel(Text.from_markup("\n".join(parts)), title="I/O & Storage", border_style="green"))

        if processes:
            proc_table = Table(expand=True, show_header=True, header_style="bold cyan")
            proc_table.add_column("PID", justify="right", style="dim")
            proc_table.add_column("Process", style="bold")
            proc_table.add_column("CPU %", justify="right")
            proc_table.add_column("Mem %", justify="right")
            for p in processes:
                proc_table.add_row(
                    str(p["pid"]),
                    p["name"],
                    f"{p['cpu_percent']:.1f}%",
                    f"{p['memory_percent']:.1f}%",
                )
            panels.append(Panel(proc_table, title="Top Processes", border_style="yellow"))

        if endpoints or probes:
            ep_table = Table(expand=True, show_header=True, header_style="bold cyan")
            ep_table.add_column("Service", style="bold")
            ep_table.add_column("URL")
            ep_table.add_column("Latency", justify="right")
            ep_table.add_column("Status")

            for ep in endpoints or []:
                ok = ep["ok"]
                color = "green" if ok else "red"
                latency = f"{ep['latency_ms']:.0f} ms" if ep.get("latency_ms") is not None else "-"
                status_label = f"UP ({ep['status_code']})" if ok else f"DOWN ({ep.get('error') or ep.get('status_code')})"
                ep_table.add_row(
                    ep["name"],
                    ep["url"],
                    latency,
                    Text(status_label, style=color),
                )
            for pr in probes or []:
                p_type = str(pr.get("type") or "probe").upper()
                sev = str(pr.get("severity") or ("OK" if pr.get("ok") else "CRITICAL")).upper()
                color = "green" if sev == "OK" else ("yellow" if sev == "WARNING" else "red")
                latency = f"{pr['latency_ms']:.0f} ms" if pr.get("latency_ms") is not None else "-"
                if p_type == "TLS" and pr.get("days_remaining") is not None:
                    status_label = f"{sev} ({pr['days_remaining']:.1f}d left)"
                elif p_type == "DNS" and pr.get("ok"):
                    status_label = f"UP ({pr.get('ip_count', 0)} IP)"
                else:
                    status_label = "UP" if pr.get("ok") else f"DOWN ({pr.get('error') or 'failed'})"
                ep_table.add_row(
                    f"[{p_type}] {pr['name']}",
                    pr.get("url") or pr.get("target") or "",
                    latency,
                    Text(status_label, style=color),
                )
            panels.append(Panel(ep_table, title="Service Health Checks", border_style="blue"))

        if self._events:
            log_text = Text.from_markup("\n".join(self._events))
        else:
            log_text = Text("No events yet.", style="dim")

        panels.append(Panel(log_text, title="Event Log", border_style="magenta"))
        return Group(*panels)
