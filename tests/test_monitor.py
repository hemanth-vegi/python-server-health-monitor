import http.client
import json
import threading
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import requests
from rich.console import Console

import alerting
import dashboard
import database
import server_health
import telemetry
import web_dashboard


def test_database_summary_history_alerts_and_retention(tmp_path):
    db_file = tmp_path / "test_health.db"
    database.init_db(db_path=db_file)

    now = datetime.now()
    old = now - timedelta(days=45)

    database.log_health_check(20.0, 40.0, 50.0, db_path=db_file, timestamp=old)
    database.log_health_check(
        30.0, 60.0, 70.0, db_path=db_file, timestamp=now - timedelta(hours=1), net_sent_kbps=12.5
    )
    database.log_health_check(
        50.0, 80.0, 72.0, db_path=db_file, timestamp=now, net_recv_kbps=44.0
    )

    database.log_alert("CPU", "WARNING", "CPU high", value=85.0, threshold=80.0, db_path=db_file, timestamp=now)
    database.log_alert("CPU", "CRITICAL", "Old alert", value=95.0, threshold=90.0, db_path=db_file, timestamp=old)

    purged = database.purge_old_records(days=30, db_path=db_file)
    assert purged == 2

    summary = database.get_summary(hours=24, db_path=db_file)
    assert summary["samples"] == 2
    assert summary["peak_cpu"] == 50.0
    assert summary["avg_cpu"] == 40.0
    assert summary["peak_memory"] == 80.0

    history = database.get_history(hours=24, db_path=db_file)
    assert len(history) == 2
    assert history[0]["cpu"] == 30.0
    assert history[0]["net_sent_kbps"] == 12.5
    assert history[1]["net_recv_kbps"] == 44.0

    recent_alerts = database.get_recent_alerts(hours=24, db_path=db_file)
    assert len(recent_alerts) == 1
    assert recent_alerts[0]["metric"] == "CPU"
    assert recent_alerts[0]["severity"] == "WARNING"


def test_alert_manager_streaks_escalation_and_recovery():
    mgr = alerting.AlertManager(consecutive_threshold=2)

    assert mgr.update("CPU", "WARNING") is None
    assert mgr.update("CPU", "WARNING") == "alert"
    assert mgr.update("CPU", "WARNING") is None
    assert mgr.update("CPU", "CRITICAL") == "escalated"
    assert mgr.update("CPU", "CRITICAL") is None
    assert mgr.update("CPU", "OK") == "recovered"
    assert mgr.update("CPU", "OK") is None


def test_alert_manager_payload_formats():
    assert alerting.AlertManager._build_payload({"type": "discord"}, "hi") == {"content": "hi"}
    assert alerting.AlertManager._build_payload({"type": "slack"}, "hi") == {"text": "hi"}
    assert alerting.AlertManager._build_payload(
        {"type": "telegram", "chat_id": "12345"}, "hi"
    ) == {"text": "hi", "chat_id": "12345"}
    assert alerting.AlertManager._build_payload({"type": "generic"}, "hi") == {
        "text": "hi",
        "message": "hi",
    }


def test_dashboard_renders_markup_io_processes_and_endpoints():
    console = Console(record=True, width=110)
    dash = dashboard.Dashboard(console=console)
    dash.add_event("ALERT: CPU high", style="bold red")

    metrics = [
        {"name": "CPU", "usage": 85.0, "warning": 80, "critical": 90, "detail": "8 cores"},
        {"name": "Memory", "usage": 45.0, "warning": 80, "critical": 90, "detail": "7.2 / 16.0 GB"},
    ]
    endpoints = [
        {
            "name": "Local Proxy",
            "url": "http://127.0.0.1:8765/v1/models",
            "ok": True,
            "status_code": 200,
            "latency_ms": 12.4,
            "error": None,
        }
    ]
    io_rates = {"net_sent_kbps": 10.0, "net_recv_kbps": 25.0, "disk_read_kbps": 5.0, "disk_write_kbps": 8.0}
    processes = [{"pid": 1234, "name": "python.exe", "cpu_percent": 12.5, "memory_percent": 4.2}]

    console.print(
        dash.render(metrics, endpoints=endpoints, io_rates=io_rates, processes=processes)
    )
    output = console.export_text()

    assert "[dim]" not in output
    assert "ALERT: CPU high" in output
    assert "Service Health Checks" in output
    assert "UP (200)" in output
    assert "Top Processes" in output
    assert "python.exe" in output
    assert "I/O & Storage" in output


def test_check_endpoints_up_and_down():
    cfg = {
        "health_check": {
            "enabled": True,
            "name": "Local Proxy",
            "url": "http://127.0.0.1:8765/v1/models",
            "timeout_seconds": 2,
        }
    }

    ok_resp = MagicMock(status_code=200)
    with patch("server_health.requests.get", return_value=ok_resp):
        results = server_health.check_endpoints(cfg)
    assert len(results) == 1
    assert results[0]["ok"] is True
    assert results[0]["status_code"] == 200

    with patch("server_health.requests.get", side_effect=requests.ConnectionError("refused")):
        results = server_health.check_endpoints(cfg)
    assert len(results) == 1
    assert results[0]["ok"] is False
    assert results[0]["error"] == "ConnectionError"


def test_telemetry_top_processes_and_io_tracker():
    procs = telemetry.collect_top_processes(limit=3)
    assert len(procs) <= 3
    if procs:
        assert {"pid", "name", "cpu_percent", "memory_percent"} <= set(procs[0].keys())

    tracker = telemetry.IOTracker()
    first = tracker.sample()
    assert first["net_sent_kbps"] == 0.0
    second = tracker.sample()
    assert second["net_recv_kbps"] >= 0.0


def test_web_dashboard_api_endpoints(tmp_path):
    db_file = tmp_path / "web_test.db"
    database.init_db(db_path=db_file)
    database.log_health_check(33.0, 55.0, 61.0, db_path=db_file)
    database.log_alert("Memory", "WARNING", "Mem high", value=82.0, threshold=80.0, db_path=db_file)

    state = web_dashboard.SharedMonitorState()
    state.update({"timestamp": "2026-12-27 23:00:00", "metrics": [{"name": "CPU", "usage": 33.0, "warning": 80, "critical": 90}]})

    server = web_dashboard.create_server(state, host="127.0.0.1", port=0, db_path=db_file)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/live")
        live_data = json.loads(conn.getresponse().read().decode("utf-8"))
        assert live_data["metrics"][0]["usage"] == 33.0

        conn.request("GET", "/api/history?hours=24")
        hist_data = json.loads(conn.getresponse().read().decode("utf-8"))
        assert hist_data["summary"]["samples"] == 1

        conn.request("GET", "/api/export.csv?hours=24")
        csv_body = conn.getresponse().read().decode("utf-8")
        assert "timestamp,cpu,memory,disk" in csv_body
        assert "33.0" in csv_body
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
