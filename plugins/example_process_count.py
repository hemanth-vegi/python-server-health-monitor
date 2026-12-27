"""Example custom metric plugin (disabled by default).

To enable in `config.yaml`:

    plugins:
      enabled: true
      allowlist:
        - "example_process_count"
"""
import psutil


def collect(config):
    """Return total active OS process count as a custom metric."""
    _ = config
    count = len(psutil.pids())
    return [
        {
            "name": "process_count",
            "value": count,
            "unit": "procs",
            "warning": 400,
            "critical": 600,
            "detail": "Total active OS processes",
        }
    ]
