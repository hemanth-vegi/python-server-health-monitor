import base64
import http.client
import json
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests
from rich.console import Console

import alerting
import dashboard
import database
import forecasting
import log_watcher
import plugins
import probes
import remediation
import reporting
import server_health
import service_install
import telemetry
import web_dashboard


def _read_sse_event(resp):
    """Read a single SSE event block (lines ending with a blank line)."""
    event = None
    event_id = None
    data_lines = []
    while True:
        raw = resp.readline()
        if not raw:
            break
        line = raw.decode("utf-8").rstrip("\r\n")
        if line == "":
            if event is not None or data_lines:
                return event, event_id, "\n".join(data_lines)
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event = line.split(":", 1)[1].strip()
        elif line.startswith("id:"):
            event_id = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].lstrip())
    return event, event_id, "\n".join(data_lines)


def _start_test_server(state, db_path, **kwargs):
    server = web_dashboard.create_server(state, host="127.0.0.1", port=0, db_path=db_path, **kwargs)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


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


def test_database_multihost_migration_and_filtering(tmp_path):
    db_file = tmp_path / "legacy_v2.db"
    # Create legacy v2 schema without IO columns or host column
    with database.get_connection(db_file) as conn:
        conn.execute(
            """
            CREATE TABLE health_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                cpu REAL NOT NULL,
                memory REAL NOT NULL,
                disk REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                metric TEXT NOT NULL,
                severity TEXT NOT NULL,
                value REAL,
                threshold REAL,
                message TEXT NOT NULL
            )
            """
        )
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "INSERT INTO health_checks (timestamp, cpu, memory, disk) VALUES (?, 15.0, 25.0, 35.0)",
            (ts,),
        )
        conn.execute(
            "INSERT INTO alerts (timestamp, metric, severity, value, threshold, message) VALUES (?, 'CPU', 'WARNING', 81.0, 80.0, 'legacy alert')",
            (ts,),
        )
        conn.commit()

    database.init_db(db_path=db_file)
    local_host = database.default_host()

    history_legacy = database.get_history(hours=24, db_path=db_file)
    assert len(history_legacy) == 1
    assert history_legacy[0]["host"] == local_host

    alerts_legacy = database.get_recent_alerts(hours=24, db_path=db_file)
    assert len(alerts_legacy) == 1
    assert alerts_legacy[0]["host"] == local_host

    database.log_health_check(55.0, 65.0, 75.0, db_path=db_file, host="node-a")
    database.log_health_check(90.0, 70.0, 40.0, db_path=db_file, host="node-b")
    database.log_alert("CPU", "CRITICAL", "node-b hot", value=90.0, threshold=85.0, db_path=db_file, host="node-b")

    hosts = database.get_hosts(db_path=db_file)
    assert {"node-a", "node-b", local_host} <= set(hosts)

    assert database.get_summary(hours=24, db_path=db_file, host="node-a")["peak_cpu"] == 55.0
    assert database.get_summary(hours=24, db_path=db_file, host="node-b")["peak_cpu"] == 90.0
    assert len(database.get_recent_alerts(hours=24, db_path=db_file, host="node-a")) == 0
    assert len(database.get_recent_alerts(hours=24, db_path=db_file, host="node-b")) == 1

    latest = {row["host"]: row for row in database.get_host_latest(db_path=db_file)}
    assert latest["node-a"]["cpu"] == 55.0
    assert latest["node-b"]["cpu"] == 90.0


def test_alert_manager_streaks_escalation_and_recovery():
    mgr = alerting.AlertManager(consecutive_threshold=2)

    assert mgr.update("CPU", "WARNING") is None
    assert mgr.update("CPU", "WARNING") == "alert"
    assert mgr.update("CPU", "WARNING") is None
    assert mgr.update("CPU", "CRITICAL") == "escalated"
    assert mgr.update("CPU", "CRITICAL") is None
    assert mgr.update("CPU", "OK") == "recovered"
    assert mgr.update("CPU", "OK") is None


def test_alert_manager_host_isolation_and_reconfigure():
    mgr = alerting.AlertManager(consecutive_threshold=2, webhooks=[])
    assert mgr.update("CPU", "WARNING", host="node-a") is None
    assert mgr.update("CPU", "WARNING", host="node-b") is None
    assert mgr.update("CPU", "WARNING", host="node-a") == "alert"
    assert mgr.get_active_alert_counts() == {("node-a", "WARNING"): 1}

    mgr.reconfigure(
        webhooks=[{"name": "ops", "type": "slack", "url": "https://example.invalid/hook"}],
        consecutive_threshold=1,
        enabled=True,
    )
    assert len(mgr.webhooks) == 1
    assert mgr.consecutive_threshold == 1

    ok_resp = MagicMock(status_code=200)
    ok_resp.raise_for_status.return_value = None
    with patch("alerting.requests.post", return_value=ok_resp) as post_mock:
        result = mgr.send_test_alert(host="node-a")
    assert result["ok"] is True
    assert result["configured"] is True
    assert result["results"][0]["status_code"] == 200
    assert post_mock.called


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


def test_anomaly_detector_zscore_spikes_and_flat_baseline():
    det = telemetry.AnomalyDetector(window_size=30, z_threshold=3.0, min_samples=10, min_std_percent=1.0)

    # Steady CPU baseline with small variance -> no anomaly
    for i in range(30):
        val = 20.0 + (i % 3) * 0.5
        assert det.observe("node-1", "CPU", val) is None

    # Sudden spike -> flagged
    spike = det.observe("node-1", "CPU", 75.0)
    assert spike is not None
    assert spike["metric"] == "CPU"
    assert spike["host"] == "node-1"
    assert spike["z_score"] >= 3.0

    # Flat zero-variance baseline -> tiny jitter should NOT trigger false positive
    for _ in range(30):
        assert det.observe("node-1", "Memory", 40.0) is None
    assert det.observe("node-1", "Memory", 40.5) is None
    assert det.observe("node-1", "Memory", 60.0) is not None

    # HTTP latency spike detection via observe_snapshot
    for i in range(15):
        snap = {
            "host": "node-1",
            "timestamp": f"2026-12-27 23:00:{i:02d}",
            "metrics": [{"name": "CPU", "usage": 21.0}, {"name": "Memory", "usage": 41.0}],
            "endpoints": [{"name": "API", "ok": True, "latency_ms": 15.0 + (i % 2)}],
        }
        assert det.observe_snapshot(snap) == []

    spike_snap = {
        "host": "node-1",
        "timestamp": "2026-12-27 23:00:59",
        "metrics": [{"name": "CPU", "usage": 21.0}, {"name": "Memory", "usage": 41.0}],
        "endpoints": [{"name": "API", "ok": True, "latency_ms": 220.0}],
    }
    hits = det.observe_snapshot(spike_snap)
    assert len(hits) == 1
    assert hits[0]["metric"] == "Latency:API"
    assert hits[0]["unit"] == "ms"

    # evaluate_series markers for history chart
    rows = [{"timestamp": f"2026-12-27 23:{i:02d}:00", "host": "node-1", "cpu": 20.0, "memory": 30.0} for i in range(25)]
    rows.append({"timestamp": "2026-12-27 23:25:00", "host": "node-1", "cpu": 88.0, "memory": 30.0})
    markers = telemetry.AnomalyDetector.evaluate_series(rows, window_size=30, z_threshold=3.0, min_samples=10)
    assert any(m["index"] == 25 and m["series"] == "cpu" for m in markers)


def test_agent_helpers_and_push_snapshot():
    assert server_health.normalize_ingest_url("http://collector:8080") == "http://collector:8080/api/ingest"
    assert server_health.normalize_ingest_url("http://collector:8080/") == "http://collector:8080/api/ingest"
    assert server_health.normalize_ingest_url("http://collector:8080/api/ingest") == "http://collector:8080/api/ingest"

    ok_resp = MagicMock(status_code=200, text='{"status":"accepted"}')
    snapshot = {"host": "edge-1", "metrics": [{"name": "CPU", "usage": 12.0}]}
    with patch("server_health.requests.post", return_value=ok_resp) as post_mock:
        ok, detail = server_health.push_snapshot("http://collector:8080", snapshot, api_token="my-secret")
    assert ok is True
    assert detail == 200
    assert post_mock.call_args.kwargs["headers"]["Authorization"] == "Bearer my-secret"
    assert post_mock.call_args.args[0] == "http://collector:8080/api/ingest"


def test_config_hot_reload_valid_and_invalid_yaml(tmp_path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "cpu_limit: 80\nmemory_limit: 80\ndisk_limit: 80\ninterval_seconds: 5\n",
        encoding="utf-8",
    )
    reloader = server_health.ConfigReloader(config_path=cfg_file)
    assert reloader.config["cpu_limit"] == 80
    assert reloader.check_and_reload()[0] is False

    # Valid update with bumped mtime
    base_ns = cfg_file.stat().st_mtime_ns
    cfg_file.write_text(
        "cpu_limit: 70\nmemory_limit: 75\ndisk_limit: 80\ninterval_seconds: 2\n",
        encoding="utf-8",
    )
    os.utime(cfg_file, ns=(base_ns + 1_000_000_000, base_ns + 1_000_000_000))
    reloaded, cfg = reloader.check_and_reload()
    assert reloaded is True
    assert cfg["cpu_limit"] == 70
    assert cfg["interval_seconds"] == 2

    # Invalid YAML syntax -> must NOT crash, keeps previous config
    cfg_file.write_text("cpu_limit: [unclosed\n", encoding="utf-8")
    os.utime(cfg_file, ns=(base_ns + 2_000_000_000, base_ns + 2_000_000_000))
    reloaded, cfg = reloader.check_and_reload()
    assert reloaded is False
    assert cfg["cpu_limit"] == 70

    # Non-mapping YAML -> rejected safely
    cfg_file.write_text("- not\n- a\n- dict\n", encoding="utf-8")
    os.utime(cfg_file, ns=(base_ns + 3_000_000_000, base_ns + 3_000_000_000))
    reloaded, cfg = reloader.check_and_reload()
    assert reloaded is False
    assert cfg["cpu_limit"] == 70

    # Subsequent valid fix reloads again
    cfg_file.write_text(
        "cpu_limit: 65\nmemory_limit: 75\ndisk_limit: 80\ninterval_seconds: 3\n",
        encoding="utf-8",
    )
    os.utime(cfg_file, ns=(base_ns + 4_000_000_000, base_ns + 4_000_000_000))
    reloaded, cfg = reloader.check_and_reload()
    assert reloaded is True
    assert cfg["cpu_limit"] == 65


def test_web_dashboard_api_endpoints(tmp_path):
    db_file = tmp_path / "web_test.db"
    database.init_db(db_path=db_file)
    database.log_health_check(33.0, 55.0, 61.0, db_path=db_file)
    database.log_alert("Memory", "WARNING", "Mem high", value=82.0, threshold=80.0, db_path=db_file)

    state = web_dashboard.SharedMonitorState()
    state.update({"timestamp": "2026-12-27 23:00:00", "metrics": [{"name": "CPU", "usage": 33.0, "warning": 80, "critical": 90}]})

    server, port = _start_test_server(state, db_file)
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

        conn.request("POST", "/api/test-alert", body=b"{}", headers={"Content-Type": "application/json"})
        test_alert_data = json.loads(conn.getresponse().read().decode("utf-8"))
        assert test_alert_data["ok"] is False
        assert test_alert_data["configured"] is False
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_multihost_ingest_auth_and_stale_detection(tmp_path):
    db_file = tmp_path / "ingest.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState(stale_after_seconds=15)

    server, port = _start_test_server(state, db_file, api_token="top-secret-token")
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        sample_payload = {
            "host": "web-01",
            "timestamp": "2026-12-27 23:40:00",
            "system": {"hostname": "web-01", "os": "Linux 6.6", "cpu_cores": 4, "uptime": "3d 2h"},
            "metrics": [
                {"name": "CPU", "usage": 42.5, "warning": 80, "critical": 90},
                {"name": "Memory", "usage": 58.0, "warning": 80, "critical": 90},
                {"name": "Disk", "usage": 61.0, "warning": 80, "critical": 90},
            ],
            "io_rates": {"net_sent_kbps": 11.2, "net_recv_kbps": 22.4, "disk_read_kbps": 3.1, "disk_write_kbps": 6.4},
            "disks": [{"device": "/dev/sda1", "mountpoint": "/", "fstype": "ext4", "usage": 61.0, "used_gb": 61.0, "total_gb": 100.0}],
            "endpoints": [{"name": "API", "url": "http://web-01/health", "ok": True, "status_code": 200, "latency_ms": 18.0}],
        }
        body = json.dumps(sample_payload).encode("utf-8")

        # Missing token -> 401
        conn.request("POST", "/api/ingest", body=body, headers={"Content-Type": "application/json"})
        assert conn.getresponse().status == 401
        conn.close()

        # Wrong token -> 401
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/ingest",
            body=body,
            headers={"Content-Type": "application/json", "Authorization": "Bearer wrong-token"},
        )
        assert conn.getresponse().status == 401
        conn.close()

        # Valid token, invalid payload -> 400
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/ingest",
            body=b'{"host":"web-01"}',
            headers={"Content-Type": "application/json", "Authorization": "Bearer top-secret-token"},
        )
        assert conn.getresponse().status == 400
        conn.close()

        # Valid token + payload -> 200
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/ingest",
            body=body,
            headers={"Content-Type": "application/json", "Authorization": "Bearer top-secret-token"},
        )
        resp = conn.getresponse()
        assert resp.status == 200
        ingest_ack = json.loads(resp.read().decode("utf-8"))
        assert ingest_ack["status"] == "accepted"
        assert ingest_ack["host"] == "web-01"

        # Mark a second node stale (60s > 15s = 3 * 5s)
        state.update(
            {"host": "old-node", "metrics": [{"name": "CPU", "usage": 10.0, "warning": 80, "critical": 90}]},
            seen_at=time.time() - 60,
        )

        conn.request("GET", "/api/hosts")
        hosts_resp = json.loads(conn.getresponse().read().decode("utf-8"))
        by_host = {h["host"]: h for h in hosts_resp["hosts"]}
        assert by_host["web-01"]["online"] is True
        assert by_host["web-01"]["stale"] is False
        assert by_host["old-node"]["online"] is False
        assert by_host["old-node"]["stale"] is True

        conn.request("GET", "/api/history?hours=24&host=web-01")
        hist = json.loads(conn.getresponse().read().decode("utf-8"))
        assert hist["summary"]["samples"] == 1
        assert hist["samples"][0]["host"] == "web-01"
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_ingest_rejected_when_token_unconfigured(tmp_path, monkeypatch):
    monkeypatch.delenv("HEALTH_API_TOKEN", raising=False)
    db_file = tmp_path / "notoken.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(state, db_file, api_token="")
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/ingest",
            body=json.dumps({"metrics": [{"name": "CPU", "usage": 10.0}]}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer anything"},
        )
        assert conn.getresponse().status == 401
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_sse_stream_framing(tmp_path):
    db_file = tmp_path / "sse.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    state.update(
        {
            "host": "sse-node",
            "timestamp": "2026-12-27 23:45:00",
            "metrics": [{"name": "CPU", "usage": 19.0, "warning": 80, "critical": 90}],
        }
    )

    server, port = _start_test_server(state, db_file)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/stream?host=sse-node")
        resp = conn.getresponse()
        assert resp.status == 200
        assert resp.getheader("Content-Type").startswith("text/event-stream")

        ev1, id1, data1 = _read_sse_event(resp)
        assert ev1 == "snapshot"
        assert id1 == "1"
        parsed1 = json.loads(data1)
        assert parsed1["host"] == "sse-node"
        assert parsed1["metrics"][0]["usage"] == 19.0
        assert "hosts" in parsed1

        def push_update():
            time.sleep(0.1)
            state.update(
                {
                    "host": "sse-node",
                    "timestamp": "2026-12-27 23:45:05",
                    "metrics": [{"name": "CPU", "usage": 44.0, "warning": 80, "critical": 90}],
                }
            )

        updater = threading.Thread(target=push_update, daemon=True)
        updater.start()
        ev2, id2, data2 = _read_sse_event(resp)
        updater.join(timeout=2)
        assert ev2 == "snapshot"
        assert id2 == "2"
        assert json.loads(data2)["metrics"][0]["usage"] == 44.0
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_prometheus_metrics_output(tmp_path):
    db_file = tmp_path / "prom.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState(stale_after_seconds=30)
    mgr = alerting.AlertManager(consecutive_threshold=1)
    mgr.update("CPU", "WARNING", host="web-01")

    state.update(
        {
            "host": "web-01",
            "metrics": [
                {"name": "CPU", "usage": 48.5, "warning": 80, "critical": 90},
                {"name": "Memory", "usage": 62.2, "warning": 80, "critical": 90},
            ],
            "io_rates": {"net_sent_kbps": 5.5, "net_recv_kbps": 14.0, "disk_read_kbps": 2.0, "disk_write_kbps": 7.5},
            "disks": [
                {"device": "/dev/sda1", "mountpoint": "/", "fstype": "ext4", "usage": 52.0, "used_gb": 52.0, "total_gb": 100.0},
                {"device": "/dev/sdb1", "mountpoint": "/data", "fstype": "ext4", "usage": 31.0, "used_gb": 155.0, "total_gb": 500.0},
            ],
            "endpoints": [
                {"name": "API", "url": "http://web-01/health", "ok": True, "status_code": 200, "latency_ms": 23.4},
                {"name": "Worker", "url": "http://web-01/worker", "ok": False, "status_code": None, "latency_ms": 500.0},
            ],
            "anomalies": [{"metric": "CPU", "z_score": 3.5}],
        }
    )

    server, port = _start_test_server(state, db_file, alert_manager=mgr)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        assert resp.status == 200
        assert "text/plain" in resp.getheader("Content-Type")
        body = resp.read().decode("utf-8")
        conn.close()

        assert "# HELP server_health_cpu_usage_percent" in body
        assert "# TYPE server_health_cpu_usage_percent gauge" in body
        assert 'server_health_cpu_usage_percent{host="web-01"} 48.50' in body
        assert 'server_health_memory_usage_percent{host="web-01"} 62.20' in body
        assert 'mountpoint="/data"' in body
        assert 'server_health_net_sent_kbps{host="web-01"} 5.50' in body
        assert 'server_health_disk_write_kbps{host="web-01"} 7.50' in body
        assert 'server_health_endpoint_up{host="web-01",name="API",url="http://web-01/health"} 1' in body
        assert 'server_health_endpoint_up{host="web-01",name="Worker",url="http://web-01/worker"} 0' in body
        assert 'server_health_endpoint_latency_ms{host="web-01",name="API",url="http://web-01/health"} 23.40' in body
        assert 'server_health_active_alerts{host="web-01",severity="WARNING"} 1' in body
        assert 'server_health_active_alerts{host="web-01",severity="ANOMALY"} 1' in body
    finally:
        server.shutdown()
        server.server_close()


def test_test_alert_endpoint_delivers_webhook(tmp_path):
    db_file = tmp_path / "webhook.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    mgr = alerting.AlertManager(
        webhooks=[{"name": "primary", "type": "discord", "url": "https://example.invalid/webhook"}],
    )
    server, port = _start_test_server(state, db_file, alert_manager=mgr)
    try:
        ok_resp = MagicMock(status_code=204)
        ok_resp.raise_for_status.return_value = None
        with patch("alerting.requests.post", return_value=ok_resp):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/test-alert",
                body=json.dumps({"host": "web-01"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            data = json.loads(conn.getresponse().read().decode("utf-8"))
            conn.close()
        assert data["ok"] is True
        assert data["configured"] is True
        assert data["results"][0]["name"] == "primary"
        assert data["results"][0]["status_code"] == 204
    finally:
        server.shutdown()
        server.server_close()


def test_endpoint_checks_slo_migration_and_retention(tmp_path):
    db_file = tmp_path / "v5_slo.db"
    # Start from a legacy v2 schema with no endpoint_checks or incidents tables
    with database.get_connection(db_file) as conn:
        conn.execute(
            """
            CREATE TABLE health_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                cpu REAL NOT NULL,
                memory REAL NOT NULL,
                disk REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                metric TEXT NOT NULL,
                severity TEXT NOT NULL,
                value REAL,
                threshold REAL,
                message TEXT NOT NULL
            )
            """
        )
        conn.commit()

    database.init_db(db_path=db_file)

    now = datetime.now()
    old = now - timedelta(days=45)

    # 10 checks for node-a/API: 9 ok, 1 down -> 90.0% uptime
    # Latencies: [10, 20, 30, 40, 50, 60, 70, 80, 90, 100] -> P50=55.0, P95=95.5
    for idx in range(10):
        database.log_endpoint_check(
            "API",
            "http://node-a/health",
            ok=(idx != 9),
            status_code=200 if idx != 9 else 503,
            latency_ms=(idx + 1) * 10.0,
            error=None if idx != 9 else "HTTP 503",
            db_path=db_file,
            timestamp=now - timedelta(minutes=10 - idx),
            host="node-a",
        )
    # Old check to verify retention purge
    database.log_endpoint_check(
        "API", "http://node-a/health", ok=True, status_code=200, latency_ms=12.0, db_path=db_file, timestamp=old, host="node-a"
    )
    # Another host check to verify host scoping
    database.log_endpoint_check(
        "Auth", "http://node-b/auth", ok=True, status_code=200, latency_ms=25.0, db_path=db_file, timestamp=now, host="node-b"
    )

    # Incidents: one old resolved (purged), one recent resolved (MTTR=120s), one old open (kept!)
    old_inc, _ = database.open_or_escalate_incident(
        "node-a", "CPU", "WARNING", "Old resolved", db_path=db_file, timestamp=old - timedelta(hours=1)
    )
    database.resolve_incident(old_inc["id"], db_path=db_file, timestamp=old)

    recent_inc, _ = database.open_or_escalate_incident(
        "node-a", "Memory", "CRITICAL", "Recent outage", db_path=db_file, timestamp=now - timedelta(seconds=120)
    )
    database.resolve_incident(recent_inc["id"], db_path=db_file, timestamp=now)

    active_inc, _ = database.open_or_escalate_incident(
        "node-a", "Disk", "CRITICAL", "Still open", db_path=db_file, timestamp=old
    )

    purged = database.purge_old_records(days=30, db_path=db_file)
    assert purged == 2  # 1 old endpoint_check + 1 old resolved incident (open incident preserved!)

    slo_a = database.compute_slo(hours=24, host="node-a", db_path=db_file)
    assert slo_a["total_checks"] == 10
    assert slo_a["overall_uptime_percent"] == 90.0
    assert slo_a["overall_p50_latency_ms"] == 55.0
    assert slo_a["overall_p95_latency_ms"] == 95.5
    assert slo_a["mttr_seconds"] == 120.0
    assert slo_a["mttr_minutes"] == 2.0
    assert slo_a["open_incidents"] == 1
    assert slo_a["resolved_incidents"] == 1
    assert len(slo_a["endpoints"]) == 1
    assert slo_a["endpoints"][0]["name"] == "API"
    assert database.get_incident(active_inc["id"], db_path=db_file)["status"] == "open"


def test_incident_lifecycle_and_process_alerts_integration(tmp_path):
    db_file = tmp_path / "incidents.db"
    database.init_db(db_path=db_file)
    mgr = alerting.AlertManager(consecutive_threshold=2, webhooks=[])

    # 1st WARNING check -> below streak threshold, no incident
    server_health._process_alerts(
        [{"name": "CPU", "usage": 85.0, "warning": 80, "critical": 90}],
        [],
        mgr,
        host="srv-1",
        db_path=db_file,
    )
    assert database.get_incidents(db_path=db_file) == []

    # 2nd WARNING check -> alert fires, opens WARNING incident
    server_health._process_alerts(
        [{"name": "CPU", "usage": 86.0, "warning": 80, "critical": 90}],
        [],
        mgr,
        host="srv-1",
        db_path=db_file,
    )
    incs = database.get_incidents(db_path=db_file)
    assert len(incs) == 1
    assert incs[0]["status"] == "open"
    assert incs[0]["severity"] == "WARNING"
    inc_id = incs[0]["id"]

    # Acknowledge manually with note
    acked = database.acknowledge_incident(inc_id, notes="Investigating spike", db_path=db_file)
    assert acked["status"] == "acknowledged"
    assert "Investigating spike" in acked["notes"]

    # Escalate WARNING -> CRITICAL updates same incident (no duplicate!)
    server_health._process_alerts(
        [{"name": "CPU", "usage": 95.0, "warning": 80, "critical": 90}],
        [],
        mgr,
        host="srv-1",
        db_path=db_file,
    )
    incs = database.get_incidents(db_path=db_file)
    assert len(incs) == 1
    assert incs[0]["id"] == inc_id
    assert incs[0]["severity"] == "CRITICAL"
    assert "Escalated from WARNING to CRITICAL" in incs[0]["notes"]

    # Anomaly does NOT create a stuck-open incident
    server_health._process_alerts(
        [],
        [],
        mgr,
        host="srv-1",
        anomalies=[{"metric": "Latency:API", "value": 400.0, "threshold": 3.0, "message": "ANOMALY: latency spike"}],
        db_path=db_file,
    )
    assert len(database.get_incidents(db_path=db_file)) == 1
    assert any(a["severity"] == "ANOMALY" for a in database.get_recent_alerts(hours=1, db_path=db_file))

    # Recovery auto-resolves incident
    server_health._process_alerts(
        [{"name": "CPU", "usage": 30.0, "warning": 80, "critical": 90}],
        [],
        mgr,
        host="srv-1",
        db_path=db_file,
    )
    resolved = database.get_incident(inc_id, db_path=db_file)
    assert resolved["status"] == "resolved"
    assert resolved["resolved_at"] is not None
    assert "Auto-resolved on RECOVERED" in resolved["notes"]

    # Cannot acknowledge an already-resolved incident
    try:
        database.acknowledge_incident(inc_id, db_path=db_file)
        assert False, "Expected ValueError when acknowledging a resolved incident"
    except ValueError:
        pass

    # Persist snapshot stores endpoint checks in DB
    snap = {
        "host": "srv-1",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metrics": [
            {"name": "CPU", "usage": 25.0, "warning": 80, "critical": 90},
            {"name": "Memory", "usage": 40.0, "warning": 80, "critical": 90},
            {"name": "Disk", "usage": 50.0, "warning": 80, "critical": 90},
        ],
        "io_rates": {"net_sent_kbps": 1.0, "net_recv_kbps": 2.0, "disk_read_kbps": 3.0, "disk_write_kbps": 4.0},
        "endpoints": [{"name": "API", "url": "http://srv-1/ok", "ok": True, "status_code": 200, "latency_ms": 18.2}],
    }
    with patch("server_health.write_report"):
        server_health._persist_snapshot(snap, host="srv-1", db_path=db_file)
    checks = database.get_endpoint_checks(hours=1, db_path=db_file, host="srv-1")
    assert len(checks) == 1
    assert checks[0]["name"] == "API"
    assert checks[0]["ok"] is True


def test_alert_cooldowns_and_escalation_bypass():
    now_box = [1000.0]
    mgr = alerting.AlertManager(
        webhooks=[{"name": "hook", "type": "slack", "url": "https://example.invalid/hook"}],
        consecutive_threshold=1,
        cooldown_seconds=60,
        clock=lambda: now_box[0],
    )
    mgr.start()
    try:
        ok_resp = MagicMock(status_code=200)
        ok_resp.raise_for_status.return_value = None
        with patch("alerting.requests.post", return_value=ok_resp) as post_mock:
            assert mgr.dispatch("CPU", 85.0, 80.0, severity="WARNING", host="node-a") == "dispatched"
            now_box[0] = 1010.0
            # Flapping WARNING within cooldown is suppressed
            assert mgr.dispatch("CPU", 86.0, 80.0, severity="WARNING", host="node-a") == "suppressed_cooldown"
            # Different host is unaffected by node-a's cooldown
            assert mgr.dispatch("CPU", 86.0, 80.0, severity="WARNING", host="node-b") == "dispatched"
            # Escalation to CRITICAL bypasses prior WARNING cooldown
            now_box[0] = 1015.0
            assert mgr.dispatch("CPU", 95.0, 90.0, severity="CRITICAL", host="node-a") == "dispatched"
            # Repeated CRITICAL within cooldown is suppressed
            now_box[0] = 1030.0
            assert mgr.dispatch("CPU", 96.0, 90.0, severity="CRITICAL", host="node-a") == "suppressed_cooldown"
            # After cooldown expires (>= 60s since 1015.0), dispatches again
            now_box[0] = 1080.0
            assert mgr.dispatch("CPU", 97.0, 90.0, severity="CRITICAL", host="node-a") == "dispatched"
            time.sleep(0.15)
            assert post_mock.call_count == 4
    finally:
        mgr.stop()


def test_alert_silences_and_severity_routing(tmp_path):
    db_file = tmp_path / "silences.db"
    database.init_db(db_path=db_file)
    now_box = [2000.0]

    mgr = alerting.AlertManager(
        webhooks=[
            {"name": "crit-only", "type": "slack", "url": "https://example.invalid/crit", "severities": ["CRITICAL", "ANOMALY"]},
            {"name": "all-sev", "type": "discord", "url": "https://example.invalid/all"},
        ],
        consecutive_threshold=1,
        silences=[
            {"id": "cfg-maint", "host": "db-*", "metric": "HTTP:*", "starts_at": 1990.0, "ends_at": 2600.0, "reason": "DB upgrade"}
        ],
        clock=lambda: now_box[0],
    )
    mgr.start()
    try:
        # Config-defined silence matches wildcard host + metric
        assert mgr.is_silenced(host="db-01", metric="HTTP:Primary") is not None
        assert mgr.is_silenced(host="web-01", metric="HTTP:Primary") is None
        try:
            mgr.remove_silence("cfg-maint")
            assert False, "Expected ValueError deleting config silence"
        except ValueError:
            pass

        # Runtime API silence suppresses outbound webhook while _process_alerts still logs locally
        api_sil = mgr.add_silence(duration_minutes=15, host="web-01", metric="CPU", reason="Load test")
        ok_resp = MagicMock(status_code=200)
        ok_resp.raise_for_status.return_value = None
        with patch("alerting.requests.post", return_value=ok_resp) as post_mock:
            server_health._process_alerts(
                [{"name": "CPU", "usage": 95.0, "warning": 80, "critical": 90}],
                [],
                mgr,
                host="web-01",
                db_path=db_file,
            )
            time.sleep(0.1)
            assert post_mock.call_count == 0

        # Still logged locally and opened incident!
        assert len(database.get_recent_alerts(hours=1, db_path=db_file, host="web-01")) == 1
        assert len(database.get_incidents(db_path=db_file, host="web-01")) == 1

        # Remove silence -> verify severity routing
        assert mgr.remove_silence(api_sil["id"]) is not None
        sent_urls = []

        def fake_post(url, json=None, timeout=5):
            sent_urls.append(url)
            r = MagicMock(status_code=200)
            r.raise_for_status.return_value = None
            return r

        with patch("alerting.requests.post", side_effect=fake_post):
            # WARNING only goes to all-sev
            assert mgr.dispatch("Memory", 85.0, 80.0, severity="WARNING", host="web-01") == "dispatched"
            time.sleep(0.15)
            assert sent_urls == ["https://example.invalid/all"]

            # CRITICAL goes to both crit-only and all-sev
            sent_urls.clear()
            assert mgr.dispatch("Memory", 95.0, 90.0, severity="CRITICAL", host="web-01") == "dispatched"
            time.sleep(0.15)
            assert set(sent_urls) == {"https://example.invalid/crit", "https://example.invalid/all"}

            # ANOMALY goes to both
            sent_urls.clear()
            assert mgr.dispatch("CPU", 99.0, 3.0, severity="ANOMALY", host="web-01") == "dispatched"
            time.sleep(0.15)
            assert set(sent_urls) == {"https://example.invalid/crit", "https://example.invalid/all"}
    finally:
        mgr.stop()


def test_smtp_email_channel_starttls_and_ssl(monkeypatch):
    monkeypatch.setenv("HEALTH_SMTP_PASSWORD", "env-smtp-secret")
    email_starttls = {
        "name": "ops-mail",
        "type": "email",
        "smtp_host": "smtp.example.com",
        "smtp_port": 587,
        "starttls": True,
        "use_ssl": False,
        "username": "bot@example.com",
        "password": "config-fallback-password",
        "from_addr": "bot@example.com",
        "to": ["oncall@example.com", "sre@example.com"],
        "severities": ["CRITICAL"],
    }
    mgr = alerting.AlertManager(webhooks=[email_starttls])
    assert len(mgr.webhooks) == 1

    smtp_instance = MagicMock()
    smtp_ctx = MagicMock()
    smtp_ctx.__enter__.return_value = smtp_instance
    smtp_ctx.__exit__.return_value = False

    with patch("alerting.smtplib.SMTP", return_value=smtp_ctx) as smtp_cls:
        res = mgr.send_test_alert(host="prod-1")

    assert res["ok"] is True
    assert res["results"][0]["type"] == "email"
    assert "env-smtp-secret" not in json.dumps(res)
    smtp_cls.assert_called_once_with("smtp.example.com", 587, timeout=5)
    assert smtp_instance.starttls.called
    smtp_instance.login.assert_called_once_with("bot@example.com", "env-smtp-secret")
    sent_msg = smtp_instance.send_message.call_args.args[0]
    assert sent_msg["From"] == "bot@example.com"
    assert "oncall@example.com" in sent_msg["To"]
    assert "sre@example.com" in sent_msg["To"]
    assert "[prod-1]" in sent_msg["Subject"]

    # SSL mode on port 465
    email_ssl = dict(email_starttls, use_ssl=True, smtp_port=465, starttls=False)
    ssl_instance = MagicMock()
    ssl_ctx = MagicMock()
    ssl_ctx.__enter__.return_value = ssl_instance
    ssl_ctx.__exit__.return_value = False
    with patch("alerting.smtplib.SMTP_SSL", return_value=ssl_ctx) as smtp_ssl_cls:
        alerting.AlertManager._send_email(email_ssl, "Body text", subject="SSL Alert", timeout=4)
    assert smtp_ssl_cls.call_args.args == ("smtp.example.com", 465)
    assert ssl_instance.send_message.called


def test_remediation_engine_dry_run_actions_and_cooldown(tmp_path):
    db_file = tmp_path / "rem.db"
    database.init_db(db_path=db_file)
    now_box = [5000.0]

    # Defaults: disabled and dry_run=True
    default_eng = remediation.RemediationEngine.from_config({}, db_path=db_file)
    assert default_eng.enabled is False
    assert default_eng.dry_run is True

    inc_warn, _ = database.open_or_escalate_incident("srv-1", "CPU", "WARNING", "CPU warn", db_path=db_file)
    inc_crit, _ = database.open_or_escalate_incident("srv-1", "Memory", "CRITICAL", "Mem crit", db_path=db_file)

    # Rejects non-allowlisted diagnostic and unlisted webhook URL
    eng_dry = remediation.RemediationEngine(
        enabled=True,
        dry_run=True,
        allowlisted_urls=["https://hooks.example.com/ok"],
        rules=[
            {"name": "bad-diag", "type": "diagnostic", "action": "exec_shell", "metric": "*"},
            {"name": "bad-url", "type": "webhook", "url": "https://evil.example.com/hook", "metric": "*"},
            {"name": "diag-mem", "type": "diagnostic", "action": "memory_snapshot", "metric": "Memory", "cooldown_seconds": 120},
            {"name": "hook-mem", "type": "webhook", "url": "https://hooks.example.com/ok", "metric": "Memory", "cooldown_seconds": 120},
        ],
        db_path=db_file,
        clock=lambda: now_box[0],
    )
    assert [r["name"] for r in eng_dry.rules] == ["diag-mem", "hook-mem"]

    # WARNING incident does not trigger remediation
    assert eng_dry.trigger_for_incident(inc_warn, incident_action="opened", wait=True) == []

    # CRITICAL dry_run records notes without calling HTTP
    with patch("remediation.requests.post") as post_mock:
        out = eng_dry.trigger_for_incident(inc_crit, incident_action="opened", wait=True)
        assert len(out) == 2
        assert all(o["dry_run"] is True for o in out)
        assert not post_mock.called

    notes = database.get_incident(inc_crit["id"], db_path=db_file)["notes"]
    assert "dry_run" in notes
    assert "diag-mem" in notes
    assert "hook-mem" in notes

    # Cooldown skips immediate re-trigger
    out_cd = eng_dry.trigger_for_incident(inc_crit, incident_action="opened", wait=True)
    assert all(o["status"] == "skipped_cooldown" for o in out_cd)

    # Live execution (dry_run=False) after cooldown passes
    eng_dry.reconfigure(dry_run=False)
    now_box[0] = 5200.0
    ok_resp = MagicMock(status_code=202, text="accepted")
    ok_resp.raise_for_status.return_value = None
    with patch("remediation.requests.post", return_value=ok_resp) as post_mock:
        eng_dry.trigger_for_incident(inc_crit, incident_action="escalated", value=96.0, threshold=90.0, wait=True)
        assert post_mock.called
        assert post_mock.call_args.args[0] == "https://hooks.example.com/ok"

    final_notes = database.get_incident(inc_crit["id"], db_path=db_file)["notes"]
    assert "succeeded (diagnostic:memory_snapshot)" in final_notes
    assert "succeeded (webhook HTTP 202)" in final_notes


def test_executive_report_generation_and_cli(tmp_path):
    db_file = tmp_path / "report.db"
    database.init_db(db_path=db_file)
    now = datetime.now()

    database.log_health_check(35.0, 50.0, 60.0, db_path=db_file, timestamp=now - timedelta(minutes=10), host="app-1")
    database.log_health_check(75.0, 70.0, 62.0, db_path=db_file, timestamp=now, host="app-1")
    database.log_endpoint_check(
        "WebAPI", "http://app-1/health", True, status_code=200, latency_ms=20.0, db_path=db_file, timestamp=now, host="app-1"
    )
    database.log_endpoint_check(
        "WebAPI", "http://app-1/health", False, status_code=500, latency_ms=120.0, error="HTTP 500", db_path=db_file, timestamp=now, host="app-1"
    )
    inc, _ = database.open_or_escalate_incident(
        "app-1", "CPU", "CRITICAL", "CPU <script>alert(1)</script>", db_path=db_file, timestamp=now - timedelta(seconds=60)
    )
    database.resolve_incident(inc["id"], notes="Scaled out", db_path=db_file, timestamp=now)
    database.log_alert("CPU", "ANOMALY", "ANOMALY: CPU spiked", value=75.0, threshold=3.0, db_path=db_file, timestamp=now, host="app-1")

    html_out, html_ct, html_ext = reporting.generate_report("html", hours=24, db_path=db_file)
    assert html_ct.startswith("text/html")
    assert html_ext == "html"
    assert "Executive Health &amp; SLA Report" in html_out or "Executive Health & SLA Report" in html_out
    assert "50.00%" in html_out
    assert "app-1" in html_out
    assert "<script>alert(1)</script>" not in html_out  # HTML escaped!

    md_out, md_ct, md_ext = reporting.generate_report("md", hours=24, db_path=db_file)
    assert md_ct.startswith("text/markdown")
    assert md_ext == "md"
    assert "## Endpoint SLA & Uptime" in md_out
    assert "50.00%" in md_out
    assert "WebAPI" in md_out

    json_out, json_ct, json_ext = reporting.generate_report("json", hours=24, db_path=db_file)
    assert json_ct.startswith("application/json")
    assert json_ext == "json"
    parsed = json.loads(json_out)
    assert parsed["overall_summary"]["peak_cpu"] == 75.0
    assert parsed["slo"]["overall_uptime_percent"] == 50.0
    assert parsed["incidents"]["resolved"] == 1
    assert parsed["anomalies"]["total"] == 1

    try:
        reporting.generate_report("pdf", hours=24, db_path=db_file)
        assert False, "Expected ValueError for unsupported format"
    except ValueError:
        pass

    out_file = tmp_path / "exec_report.md"
    server_health.generate_report_file("md", output_path=out_file, hours=24, db_path=db_file)
    assert out_file.exists()
    assert "## Executive Summary" in out_file.read_text(encoding="utf-8")


def test_web_v5_incidents_slo_silences_and_report_api(tmp_path):
    db_file = tmp_path / "web_v5.db"
    database.init_db(db_path=db_file)
    mgr = alerting.AlertManager(
        webhooks=[],
        silences=[{"id": "cfg-1", "host": "*", "metric": "Disk", "duration_minutes": 60, "reason": "Cfg window"}],
    )
    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(state, db_file, alert_manager=mgr, api_token="tok-v5")
    try:
        # Ingest snapshot containing endpoint checks -> persisted to endpoint_checks!
        payload = {
            "host": "edge-01",
            "metrics": [
                {"name": "CPU", "usage": 50.0, "warning": 80, "critical": 90},
                {"name": "Memory", "usage": 55.0, "warning": 80, "critical": 90},
                {"name": "Disk", "usage": 40.0, "warning": 80, "critical": 90},
            ],
            "endpoints": [{"name": "Gateway", "url": "http://edge-01/gw", "ok": True, "status_code": 200, "latency_ms": 31.5}],
        }
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/ingest",
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer tok-v5"},
        )
        assert conn.getresponse().status == 200

        conn.request("GET", "/api/slo?hours=24&host=edge-01")
        slo = json.loads(conn.getresponse().read().decode("utf-8"))
        assert slo["overall_uptime_percent"] == 100.0
        assert slo["endpoints"][0]["name"] == "Gateway"
        assert slo["endpoints"][0]["p95_latency_ms"] == 31.5

        # Incident lifecycle API
        inc, _ = database.open_or_escalate_incident("edge-01", "CPU", "CRITICAL", "Spike", db_path=db_file)
        conn.request("GET", "/api/incidents?status=open&host=edge-01")
        inc_list = json.loads(conn.getresponse().read().decode("utf-8"))
        assert len(inc_list["incidents"]) == 1
        assert inc_list["counts"]["open"] == 1

        conn.request(
            "POST",
            f"/api/incidents/{inc['id']}/ack",
            body=json.dumps({"notes": "On it"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        ack_resp = json.loads(conn.getresponse().read().decode("utf-8"))
        assert ack_resp["ok"] is True
        assert ack_resp["incident"]["status"] == "acknowledged"
        assert "On it" in ack_resp["incident"]["notes"]

        conn.request(
            "POST",
            f"/api/incidents/{inc['id']}/resolve",
            body=json.dumps({"notes": "Mitigated"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        res_resp = json.loads(conn.getresponse().read().decode("utf-8"))
        assert res_resp["ok"] is True
        assert res_resp["incident"]["status"] == "resolved"

        # Acking resolved incident -> 409; missing incident -> 404
        conn.request("POST", f"/api/incidents/{inc['id']}/ack", body=b"{}", headers={"Content-Type": "application/json"})
        assert conn.getresponse().status == 409
        conn.request("POST", "/api/incidents/99999/ack", body=b"{}", headers={"Content-Type": "application/json"})
        assert conn.getresponse().status == 404

        # Silences API
        conn.request(
            "POST",
            "/api/silences",
            body=json.dumps({"host": "edge-01", "metric": "*", "duration_minutes": 15, "reason": "Deploy"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        create_resp = conn.getresponse()
        assert create_resp.status == 201
        created_id = json.loads(create_resp.read().decode("utf-8"))["silence"]["id"]

        conn.request("GET", "/api/silences")
        sil_data = json.loads(conn.getresponse().read().decode("utf-8"))
        assert sil_data["active_count"] == 2

        conn.request("DELETE", "/api/silences/cfg-1")
        assert conn.getresponse().status == 400
        conn.request("DELETE", "/api/silences/does-not-exist")
        assert conn.getresponse().status == 404
        conn.request("DELETE", f"/api/silences/{created_id}")
        assert conn.getresponse().status == 200

        # Report API (html, md, json, invalid)
        for fmt, expected_ct in (("html", "text/html"), ("md", "text/markdown"), ("json", "application/json")):
            conn.request("GET", f"/api/report?format={fmt}&hours=24&host=edge-01")
            r = conn.getresponse()
            assert r.status == 200
            assert expected_ct in r.getheader("Content-Type")
            r.read()
        conn.request("GET", "/api/report?format=xml&hours=24")
        assert conn.getresponse().status == 400
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_web_v5_healthz_body_limit_and_rate_limiting(tmp_path):
    db_file = tmp_path / "hardening.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState(stale_after_seconds=30)
    state.update({"host": "h1", "metrics": [{"name": "CPU", "usage": 10.0, "warning": 80, "critical": 90}]})
    mgr = alerting.AlertManager(webhooks=[])

    server, port = _start_test_server(
        state,
        db_file,
        alert_manager=mgr,
        api_token="tok-hard",
        rate_limits={
            "ingest": {"max_requests": 2, "window_seconds": 60},
            "test_alert": {"max_requests": 2, "window_seconds": 60},
        },
    )
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/healthz")
        hz = conn.getresponse()
        assert hz.status == 200
        hz_data = json.loads(hz.read().decode("utf-8"))
        assert hz_data["status"] == "ok"
        assert hz_data["version"] == "7.0"
        assert hz_data["database"]["connected"] is True
        assert hz_data["collector"]["hosts_online"] == 1

        # Degraded DB -> 503
        with patch("web_dashboard.database.check_db_health", return_value={"connected": False, "error": "disk full"}):
            conn.request("GET", "/healthz")
            hz_bad = conn.getresponse()
            assert hz_bad.status == 503
            assert json.loads(hz_bad.read().decode("utf-8"))["status"] == "degraded"

        # 1 MB + 1 byte request body rejected with 413 on POST endpoints
        oversized = b"{" + (b" " * (web_dashboard.MAX_INGEST_BYTES)) + b"}"
        for path in ("/api/silences", "/api/incidents/1/ack"):
            conn.request("POST", path, body=oversized, headers={"Content-Type": "application/json"})
            assert conn.getresponse().status == 413

        # Rate limiting on /api/test-alert (3rd request -> 429)
        for expected_status in (200, 200, 429):
            conn.request("POST", "/api/test-alert", body=b"{}", headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            assert r.status == expected_status
            if expected_status == 429:
                assert int(r.getheader("Retry-After")) >= 1
            r.read()

        # Rate limiting on /api/ingest (3rd request -> 429)
        ingest_body = json.dumps({"host": "h1", "metrics": [{"name": "CPU", "usage": 12.0}]}).encode("utf-8")
        for expected_status in (200, 200, 429):
            conn.request(
                "POST",
                "/api/ingest",
                body=ingest_body,
                headers={"Content-Type": "application/json", "Authorization": "Bearer tok-hard"},
            )
            r = conn.getresponse()
            assert r.status == expected_status
            if expected_status == 429:
                assert int(r.getheader("Retry-After")) >= 1
            r.read()
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_embedded_js_syntax_and_v5_ui_elements(tmp_path):
    project_root = Path(__file__).resolve().parent.parent
    html = web_dashboard.DASHBOARD_HTML
    css = (project_root / "static" / "styles.css").read_text(encoding="utf-8")
    js = (project_root / "static" / "app.js").read_text(encoding="utf-8")
    combined = html + "\n" + css + "\n" + js

    assert "v7.0" in html
    assert "/static/styles.css" in html
    assert "/static/app.js" in html
    for marker in (
        "incidents-heading",
        "sla-bar",
        "silence-15m-btn",
        "silence-1h-btn",
        "report-html-link",
        "report-md-link",
        "forecast-card",
        "chart-mode-resources",
        "chart-mode-io",
        "theme-toggle-btn",
        "audit-details",
        "custom-metrics-card",
        "log-watcher-card",
        "ports-details",
        "proc-search",
        "thresholds-dialog",
        "/api/incidents/",
        "/api/slo",
        "/api/forecast",
        "/api/audit",
        "/api/logs",
        "/api/ports",
        "/api/config",
        "/api/config/thresholds",
        "/api/openapi.json",
        "shm_theme",
        "data-theme",
        "localStorage",
    ):
        assert marker in combined, f"Missing UI marker: {marker}"

    # Verify static/app.js syntax with node --check
    node_bin = shutil.which("node")
    if node_bin:
        js_path = project_root / "static" / "app.js"
        proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
        assert proc.returncode == 0, f"static/app.js syntax error:\n{proc.stderr}"


def test_synthetic_probes_tcp_dns_tls_and_alerting(tmp_path):
    # TCP probe up & down
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    fake_sock.__exit__.return_value = False
    with patch("probes.socket.create_connection", return_value=fake_sock) as conn_mock:
        tcp_ok = probes.run_tcp_probe("Redis", "127.0.0.1", 6379, timeout_seconds=2)
    assert tcp_ok["ok"] is True
    assert tcp_ok["type"] == "tcp"
    assert tcp_ok["severity"] == "OK"
    assert tcp_ok["latency_ms"] >= 0.0
    conn_mock.assert_called_once_with(("127.0.0.1", 6379), timeout=2.0)

    with patch("probes.socket.create_connection", side_effect=ConnectionRefusedError("refused")):
        tcp_down = probes.run_tcp_probe("Redis", "127.0.0.1", 6379, timeout_seconds=2)
    assert tcp_down["ok"] is False
    assert tcp_down["severity"] == "CRITICAL"
    assert tcp_down["error"] == "ConnectionRefusedError"

    # DNS probe up (deduplicates IPs) & down
    fake_records = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
    ]
    with patch("probes.socket.getaddrinfo", return_value=fake_records):
        dns_ok = probes.run_dns_probe("ExampleDNS", "example.com")
    assert dns_ok["ok"] is True
    assert dns_ok["ip_count"] == 2
    assert dns_ok["severity"] == "OK"

    with patch("probes.socket.getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")):
        dns_down = probes.run_dns_probe("BadDNS", "nonexistent.invalid")
    assert dns_down["ok"] is False
    assert dns_down["ip_count"] == 0
    assert dns_down["severity"] == "CRITICAL"

    # TLS certificate expiry classification: OK (>=30d), WARNING (<30d), CRITICAL (<7d), Expired (<0d)
    fixed_now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)

    def _run_mock_tls(days_offset):
        expiry_dt = fixed_now + timedelta(days=days_offset)
        not_after = expiry_dt.strftime("%b %d %H:%M:%S %Y GMT")
        fake_ssock = MagicMock()
        fake_ssock.getpeercert.return_value = {"notAfter": not_after}
        fake_ssock.__enter__.return_value = fake_ssock
        fake_ssock.__exit__.return_value = False
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value = fake_ssock
        raw_sock = MagicMock()
        raw_sock.__enter__.return_value = raw_sock
        raw_sock.__exit__.return_value = False
        with (
            patch("probes.socket.create_connection", return_value=raw_sock),
            patch("probes.ssl.create_default_context", return_value=fake_ctx),
        ):
            return probes.run_tls_probe("API TLS", "api.example.com", 443, warn_days=30, critical_days=7, now=fixed_now)

    tls_ok = _run_mock_tls(60)
    assert tls_ok["ok"] is True and tls_ok["severity"] == "OK" and tls_ok["days_remaining"] == 60.0

    tls_warn = _run_mock_tls(15)
    assert tls_warn["ok"] is True and tls_warn["severity"] == "WARNING" and tls_warn["days_remaining"] == 15.0

    tls_crit = _run_mock_tls(3)
    assert tls_crit["ok"] is False and tls_crit["severity"] == "CRITICAL" and tls_crit["days_remaining"] == 3.0

    tls_exp = _run_mock_tls(-2)
    assert tls_exp["ok"] is False and tls_exp["severity"] == "CRITICAL" and tls_exp["days_remaining"] == -2.0

    with (
        patch("probes.socket.create_connection", side_effect=ssl.SSLError("bad cert")),
    ):
        tls_err = probes.run_tls_probe("Bad TLS", "bad.example.com", now=fixed_now)
    assert tls_err["ok"] is False and tls_err["severity"] == "CRITICAL" and tls_err["days_remaining"] is None

    # Config runner skips disabled probes
    cfg = {
        "probes": [
            {"name": "SkipMe", "enabled": False, "type": "tcp", "host": "127.0.0.1", "port": 1},
            {"name": "LiveDNS", "enabled": True, "type": "dns", "host": "example.com"},
        ]
    }
    with patch("probes.socket.getaddrinfo", return_value=fake_records):
        run_res = probes.run_probes(cfg)
    assert [r["name"] for r in run_res] == ["LiveDNS"]

    # Alerting + incident lifecycle + endpoint_checks persistence + Prometheus metrics
    db_file = tmp_path / "probes.db"
    database.init_db(db_path=db_file)
    mgr = alerting.AlertManager(consecutive_threshold=1, webhooks=[])

    snap = {
        "host": "probe-host",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metrics": [
            {"name": "CPU", "usage": 20.0, "warning": 80, "critical": 90},
            {"name": "Memory", "usage": 30.0, "warning": 80, "critical": 90},
            {"name": "Disk", "usage": 40.0, "warning": 80, "critical": 90},
        ],
        "io_rates": {"net_sent_kbps": 1.0, "net_recv_kbps": 2.0, "disk_read_kbps": 3.0, "disk_write_kbps": 4.0},
        "endpoints": [],
        "probes": [tcp_ok, dns_ok, tls_warn],
    }
    with patch("server_health.write_report"):
        server_health._persist_snapshot(snap, host="probe-host", db_path=db_file)
    stored = database.get_endpoint_checks(hours=1, db_path=db_file, host="probe-host")
    assert {row["name"] for row in stored} == {"Redis", "ExampleDNS", "API TLS"}

    # Expiring TLS cert opens WARNING incident -> escalates to CRITICAL -> auto-resolves on renewal
    server_health._process_alerts([], [], mgr, host="probe-host", db_path=db_file, probes=[tls_warn])
    incs = database.get_incidents(db_path=db_file, host="probe-host")
    assert len(incs) == 1 and incs[0]["severity"] == "WARNING" and incs[0]["metric"] == "PROBE:TLS:API TLS"

    server_health._process_alerts([], [], mgr, host="probe-host", db_path=db_file, probes=[tls_crit])
    incs = database.get_incidents(db_path=db_file, host="probe-host")
    assert len(incs) == 1 and incs[0]["severity"] == "CRITICAL"

    server_health._process_alerts([], [], mgr, host="probe-host", db_path=db_file, probes=[tls_ok])
    assert database.get_incident(incs[0]["id"], db_path=db_file)["status"] == "resolved"

    state = web_dashboard.SharedMonitorState()
    state.update(snap, host="probe-host")
    prom_text = web_dashboard.build_prometheus_metrics(state, alert_manager=mgr, db_path=db_file)
    assert 'server_health_probe_up{host="probe-host",name="Redis",type="tcp",target="tcp://127.0.0.1:6379"} 1' in prom_text
    assert 'server_health_probe_latency_ms{host="probe-host",name="ExampleDNS",type="dns",target="dns://example.com"}' in prom_text
    assert 'server_health_tls_cert_days_remaining{host="probe-host",name="API TLS",target="tls://api.example.com:443"} 15.00' in prom_text


def test_capacity_forecasting_and_report_integration(tmp_path):
    # Pure least-squares verification
    slope, intercept, r2 = forecasting.linear_regression([0.0, 1.0, 2.0, 3.0], [10.0, 12.0, 14.0, 16.0])
    assert abs(slope - 2.0) < 1e-6
    assert abs(intercept - 10.0) < 1e-6
    assert abs(r2 - 1.0) < 1e-6

    # Insufficient samples -> Stable
    short = forecasting.compute_forecast(
        [{"timestamp": "2026-12-27 10:00:00", "cpu": 20.0, "memory": 40.0, "disk": 50.0}],
        disk_critical=90.0,
    )
    assert short["insufficient_data"] is True
    assert short["disk"]["eta"] == "Stable"
    assert short["disk"]["days_to_critical"] is None
    assert short["memory"]["drift_detected"] is False
    assert short["cpu"]["trend"] == "stable"

    # Rising disk (+1%/hr from 50% to 60% over 10h -> 30h left to 90% = 1.25 days),
    # leaking memory (+0.5%/hr), falling CPU (-1%/hr)
    base = datetime.now() - timedelta(hours=10)
    db_file = tmp_path / "forecast.db"
    database.init_db(db_path=db_file)
    for i in range(11):
        ts = base + timedelta(hours=i)
        database.log_health_check(
            cpu=70.0 - i * 1.0,
            memory=40.0 + i * 0.5,
            disk=50.0 + i * 1.0,
            db_path=db_file,
            timestamp=ts,
            host="fc-1",
        )

    fc = forecasting.forecast_from_db(hours=24, host="fc-1", db_path=db_file, disk_critical=90.0)
    assert fc["insufficient_data"] is False
    assert abs(fc["disk"]["days_to_critical"] - 1.25) < 0.05
    assert fc["disk"]["r_squared"] > 0.99
    assert fc["memory"]["drift_detected"] is True
    assert abs(fc["memory"]["slope_pct_per_hour"] - 0.5) < 0.01
    assert fc["cpu"]["trend"] == "falling"

    # Stable / falling disk series
    stable_rows = [
        {"timestamp": (base + timedelta(hours=i)).strftime("%Y-%m-%d %H:%M:%S"), "cpu": 25.0, "memory": 45.0, "disk": 60.0 - i * 0.2}
        for i in range(10)
    ]
    fc_stable = forecasting.compute_forecast(stable_rows, disk_critical=90.0)
    assert fc_stable["disk"]["eta"] == "Stable"
    assert fc_stable["disk"]["days_to_critical"] is None
    assert fc_stable["memory"]["drift_detected"] is False
    assert fc_stable["cpu"]["trend"] == "stable"

    # API + Prometheus + Executive Reports
    state = web_dashboard.SharedMonitorState()
    state.update(
        {
            "host": "fc-1",
            "metrics": [
                {"name": "CPU", "usage": 60.0, "warning": 80, "critical": 90},
                {"name": "Memory", "usage": 45.0, "warning": 80, "critical": 90},
                {"name": "Disk", "usage": 60.0, "warning": 80, "critical": 90},
            ],
        }
    )
    server, port = _start_test_server(state, db_file, disk_critical=90.0)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/forecast?hours=24&host=fc-1")
        api_fc = json.loads(conn.getresponse().read().decode("utf-8"))
        assert abs(api_fc["disk"]["days_to_critical"] - 1.25) < 0.05
        assert api_fc["memory"]["drift_detected"] is True

        conn.request("GET", "/metrics")
        prom = conn.getresponse().read().decode("utf-8")
        assert 'server_health_disk_days_to_critical{host="fc-1"} 1.25' in prom
        assert 'server_health_memory_drift_pct_per_hour{host="fc-1"} 0.5000' in prom
        conn.close()
    finally:
        server.shutdown()
        server.server_close()

    md_out, _, _ = reporting.generate_report("md", hours=24, host="fc-1", db_path=db_file, disk_critical=90.0)
    html_out, _, _ = reporting.generate_report("html", hours=24, host="fc-1", db_path=db_file, disk_critical=90.0)
    json_out, _, _ = reporting.generate_report("json", hours=24, host="fc-1", db_path=db_file, disk_critical=90.0)
    assert "## Capacity & Drift Forecast" in md_out
    assert "Capacity &amp; Drift Forecast" in html_out
    assert "LEAK SUSPECTED" in html_out
    assert json.loads(json_out)["forecast"]["memory"]["drift_detected"] is True


def test_web_basic_auth_and_bypasses(tmp_path, monkeypatch):
    monkeypatch.setenv("HEALTH_WEB_PASSWORD", "env-web-pass")
    db_file = tmp_path / "auth.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    state.update({"host": "sec-1", "metrics": [{"name": "CPU", "usage": 11.0, "warning": 80, "critical": 90}]})

    server, port = _start_test_server(
        state,
        db_file,
        api_token="ingest-tok",
        web_auth={"enabled": True, "username": "ops", "password": "ignored-cfg-pass"},
    )
    valid_basic = "Basic " + base64.b64encode(b"ops:env-web-pass").decode("ascii")
    bad_basic = "Basic " + base64.b64encode(b"ops:wrong-pass").decode("ascii")
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        # /healthz bypasses Basic Auth
        conn.request("GET", "/healthz")
        r = conn.getresponse()
        assert r.status == 200
        r.read()

        # Protected routes return 401 without or with bad Basic Auth
        for path in ("/", "/api/live", "/api/forecast", "/api/audit", "/metrics"):
            conn.request("GET", path)
            r = conn.getresponse()
            assert r.status == 401
            assert "Basic" in (r.getheader("WWW-Authenticate") or "")
            r.read()

        conn.request("GET", "/api/live", headers={"Authorization": bad_basic})
        r = conn.getresponse()
        assert r.status == 401
        r.read()

        # Valid Basic Auth returns 200
        for path in ("/", "/api/live", "/api/forecast", "/api/audit", "/metrics"):
            conn.request("GET", path, headers={"Authorization": valid_basic})
            r = conn.getresponse()
            assert r.status == 200
            r.read()

        # /api/ingest bypasses Basic Auth and uses Bearer token
        ingest_body = json.dumps({"host": "sec-1", "metrics": [{"name": "CPU", "usage": 15.0}]}).encode("utf-8")
        conn.request("POST", "/api/ingest", body=ingest_body, headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        assert r.status == 401
        assert "Bearer" in (r.getheader("WWW-Authenticate") or "")
        r.read()

        conn.request(
            "POST",
            "/api/ingest",
            body=ingest_body,
            headers={"Content-Type": "application/json", "Authorization": "Bearer ingest-tok"},
        )
        r = conn.getresponse()
        assert r.status == 200
        r.read()
        conn.close()
    finally:
        server.shutdown()
        server.server_close()

    # Empty password with enabled=True fails closed (401)
    monkeypatch.delenv("HEALTH_WEB_PASSWORD", raising=False)
    server2, port2 = _start_test_server(
        state,
        db_file,
        web_auth={"enabled": True, "username": "ops", "password": ""},
    )
    try:
        conn2 = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
        conn2.request("GET", "/api/live", headers={"Authorization": "Basic " + base64.b64encode(b"ops:").decode("ascii")})
        assert conn2.getresponse().status == 401
        conn2.close()
    finally:
        server2.shutdown()
        server2.server_close()


def test_audit_log_persistence_api_and_remediation(tmp_path):
    db_file = tmp_path / "audit.db"
    database.init_db(db_path=db_file)
    old = datetime.now() - timedelta(days=45)
    database.log_audit_event("config_reloaded", actor="system", target="config.yaml", detail="old", db_path=db_file, timestamp=old)
    database.log_audit_event("config_reloaded", actor="system", target="config.yaml", detail="fresh", db_path=db_file)
    purged = database.purge_old_records(days=30, db_path=db_file)
    assert purged == 1
    assert len(database.get_audit_log(limit=10, db_path=db_file)) == 1

    # Remediation records remediation_executed in audit_log
    inc, _ = database.open_or_escalate_incident("srv-a", "CPU", "CRITICAL", "Hot", db_path=db_file)
    eng = remediation.RemediationEngine(
        enabled=True,
        dry_run=True,
        rules=[{"name": "diag-cpu", "type": "diagnostic", "action": "top_processes", "metric": "CPU"}],
        db_path=db_file,
    )
    eng.trigger_for_incident(inc, incident_action="opened", wait=True)

    mgr = alerting.AlertManager(webhooks=[])
    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(
        state,
        db_file,
        alert_manager=mgr,
        web_auth={"enabled": True, "username": "alice", "password": "secret"},
    )
    auth_hdr = {"Authorization": "Basic " + base64.b64encode(b"alice:secret").decode("ascii"), "Content-Type": "application/json"}
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", f"/api/incidents/{inc['id']}/ack", body=json.dumps({"notes": "checking"}).encode("utf-8"), headers=auth_hdr)
        assert conn.getresponse().status == 200
        conn.request("POST", f"/api/incidents/{inc['id']}/resolve", body=json.dumps({"notes": "fixed"}).encode("utf-8"), headers=auth_hdr)
        assert conn.getresponse().status == 200
        conn.request("POST", "/api/silences", body=json.dumps({"duration_minutes": 15, "reason": "patch"}).encode("utf-8"), headers=auth_hdr)
        sil_id = json.loads(conn.getresponse().read().decode("utf-8"))["silence"]["id"]
        conn.request("DELETE", f"/api/silences/{sil_id}", headers={"Authorization": auth_hdr["Authorization"]})
        assert conn.getresponse().status == 200
        conn.request("POST", "/api/test-alert", body=b"{}", headers=auth_hdr)
        assert conn.getresponse().status == 200

        conn.request("GET", "/api/audit?limit=20", headers={"Authorization": auth_hdr["Authorization"]})
        audit_resp = json.loads(conn.getresponse().read().decode("utf-8"))
        actions = {ev["action"] for ev in audit_resp["events"]}
        assert {
            "config_reloaded",
            "remediation_executed",
            "ack_incident",
            "resolve_incident",
            "create_silence",
            "delete_silence",
            "test_alert",
        } <= actions
        ack_ev = next(ev for ev in audit_resp["events"] if ev["action"] == "ack_incident")
        assert ack_ev["actor"] == "alice"
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_hourly_rollup_and_long_window_history(tmp_path):
    db_file = tmp_path / "rollup.db"
    database.init_db(db_path=db_file)
    h1 = (datetime.now() - timedelta(days=4)).replace(minute=0, second=0, microsecond=0)
    h2 = h1 + timedelta(hours=1)

    database.log_health_check(20.0, 40.0, 50.0, db_path=db_file, timestamp=h1 + timedelta(minutes=5), host="n1")
    database.log_health_check(60.0, 80.0, 52.0, db_path=db_file, timestamp=h1 + timedelta(minutes=25), host="n1")
    database.log_health_check(30.0, 50.0, 54.0, db_path=db_file, timestamp=h2 + timedelta(minutes=10), host="n1")

    # Idempotent upsert
    assert database.rollup_hourly_metrics(db_path=db_file) == 2
    database.rollup_hourly_metrics(db_path=db_file)

    with database.get_connection(db_file) as conn:
        rows = conn.execute("SELECT * FROM health_checks_hourly ORDER BY hour_bucket ASC").fetchall()
    assert len(rows) == 2
    assert rows[0]["samples"] == 2
    assert rows[0]["avg_cpu"] == 40.0
    assert rows[0]["max_cpu"] == 60.0
    assert rows[0]["avg_memory"] == 60.0
    assert rows[0]["max_disk"] == 52.0

    # Long window (>48h) automatically reads hourly rollup table
    hist_7d = database.get_history(hours=168, db_path=db_file, host="n1")
    assert len(hist_7d) == 2
    assert hist_7d[0]["resolution"] == "hourly"
    assert hist_7d[0]["cpu"] == 40.0
    assert hist_7d[0]["max_cpu"] == 60.0
    assert hist_7d[0]["samples"] == 2

    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(state, db_file)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/history?hours=168&host=n1")
        data = json.loads(conn.getresponse().read().decode("utf-8"))
        assert data["resolution"] == "hourly"
        assert len(data["samples"]) == 2
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_online_backup_cli_and_wal_mode(tmp_path):
    src_db = tmp_path / "live_wal.db"
    backup_file = tmp_path / "nested" / "backup_health.db"
    database.init_db(db_path=src_db)
    database.log_health_check(42.0, 55.0, 61.0, db_path=src_db, host="wal-host")

    # Hold an active WAL connection open while performing online backup via CLI
    live_conn = sqlite3.connect(str(src_db), timeout=10)
    live_conn.execute("PRAGMA journal_mode=WAL")
    live_conn.execute(
        "INSERT INTO health_checks (timestamp, host, cpu, memory, disk) VALUES (?, 'wal-host', 77.0, 66.0, 62.0)",
        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),),
    )
    live_conn.commit()
    try:
        env = dict(os.environ, HEALTH_DB_PATH=str(src_db))
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parent.parent / "server_health.py"), "--backup", str(backup_file)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"Backup CLI failed:\n{proc.stderr}\n{proc.stdout}"
        assert backup_file.exists()
    finally:
        live_conn.close()

    with sqlite3.connect(str(backup_file)) as bconn:
        integrity = bconn.execute("PRAGMA integrity_check").fetchone()[0]
        count = bconn.execute("SELECT COUNT(*) FROM health_checks WHERE host = 'wal-host'").fetchone()[0]
    assert integrity == "ok"
    assert count == 2

    # Refuse overwriting source DB in place
    try:
        database.backup_db(src_db, db_path=src_db)
        assert False, "Expected ValueError when backing up onto source DB"
    except ValueError:
        pass

    # Missing source DB fails cleanly
    try:
        database.backup_db(tmp_path / "out.db", db_path=tmp_path / "missing.db")
        assert False, "Expected FileNotFoundError for missing source DB"
    except FileNotFoundError:
        pass


def test_dockerfile_includes_v6_modules():
    dockerfile = (Path(__file__).resolve().parent.parent / "Dockerfile").read_text(encoding="utf-8")
    assert "probes.py" in dockerfile
    assert "forecasting.py" in dockerfile
    assert "plugins.py" in dockerfile
    assert "log_watcher.py" in dockerfile
    assert "service_install.py" in dockerfile
    assert "static" in dockerfile
    assert "plugins ./plugins" in dockerfile


def test_static_assets_etag_and_path_traversal_blocking(tmp_path):
    db_file = tmp_path / "static_test.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(state, db_file)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

        # GET / serves static/index.html with ETag
        conn.request("GET", "/")
        r_idx = conn.getresponse()
        assert r_idx.status == 200
        assert "text/html" in r_idx.getheader("Content-Type")
        idx_body = r_idx.read().decode("utf-8")
        assert "/static/styles.css" in idx_body
        assert "/static/app.js" in idx_body
        assert r_idx.getheader("ETag")

        # CSS and JS MIME types + 304 Not Modified when If-None-Match matches
        for asset, expected_ct in (
            ("/static/styles.css", "text/css"),
            ("/static/app.js", "application/javascript"),
            ("/static/index.html", "text/html"),
        ):
            conn.request("GET", asset)
            r = conn.getresponse()
            assert r.status == 200
            assert expected_ct in r.getheader("Content-Type")
            etag = r.getheader("ETag")
            assert etag
            r.read()

            conn.request("GET", asset, headers={"If-None-Match": etag})
            r304 = conn.getresponse()
            assert r304.status == 304
            assert r304.read() == b""

            # Weak ETag comparison also returns 304
            conn.request("GET", asset, headers={"If-None-Match": f"W/{etag}"})
            rw304 = conn.getresponse()
            assert rw304.status == 304
            assert rw304.read() == b""

        # Missing file inside static/ -> 404
        conn.request("GET", "/static/does_not_exist.js")
        assert conn.getresponse().status == 404

        # Path traversal attempts -> 403 or 404 (never 200!)
        for bad_path in (
            "/static/../config.yaml",
            "/static/%2e%2e/config.yaml",
            "/static/..%2fconfig.yaml",
            "/static/%2e%2e%5cconfig.yaml",
            "/static/sub/../../server_health.py",
            "/static/C:/Windows/win.ini",
        ):
            conn.request("GET", bad_path)
            bad_resp = conn.getresponse()
            assert bad_resp.status in (403, 404), f"Expected 403/404 for {bad_path}, got {bad_resp.status}"
            bad_resp.read()

        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_plugins_discovery_collection_fault_isolation_and_prometheus(tmp_path):
    p_dir = tmp_path / "plugins"
    p_dir.mkdir()

    (p_dir / "good_metric.py").write_text(
        "def collect(config):\n"
        "    return [{'name': 'queue_depth', 'value': 42, 'unit': 'jobs', 'warning': 30, 'critical': 60, 'detail': 'Worker queue'}]\n",
        encoding="utf-8",
    )
    (p_dir / "unlisted_metric.py").write_text(
        "def collect(config):\n"
        "    return [{'name': 'should_not_run', 'value': 1}]\n",
        encoding="utf-8",
    )
    (p_dir / "broken_plugin.py").write_text(
        "def collect(config):\n"
        "    raise RuntimeError('boom')\n",
        encoding="utf-8",
    )
    (p_dir / "slow_plugin.py").write_text(
        "import time\n"
        "def collect(config):\n"
        "    time.sleep(1.5)\n"
        "    return [{'name': 'too_slow', 'value': 99}]\n",
        encoding="utf-8",
    )
    (p_dir / "bad_import.py").write_text("this is not valid python ::\n", encoding="utf-8")

    # Disabled by default -> loads nothing
    disabled_mgr = plugins.PluginManager(enabled=False, allowlist=["good_metric"], plugins_dir=p_dir)
    assert disabled_mgr.loaded_plugins() == []
    assert disabled_mgr.collect({}) == []

    # Empty allowlist -> loads nothing even when enabled
    empty_mgr = plugins.PluginManager(enabled=True, allowlist=[], plugins_dir=p_dir)
    assert empty_mgr.loaded_plugins() == []

    # Enabled with allowlist -> isolates bad_import, broken_plugin, and slow_plugin while collecting good_metric
    mgr = plugins.PluginManager(
        enabled=True,
        allowlist=["good_metric", "broken_plugin", "slow_plugin", "bad_import", "../escape"],
        plugins_dir=p_dir,
        timeout_seconds=0.2,
    )
    assert "good_metric" in mgr.loaded_plugins()
    assert "unlisted_metric" not in mgr.loaded_plugins()
    metrics = mgr.collect({})
    assert len(metrics) == 1
    assert metrics[0]["name"] == "queue_depth"
    assert metrics[0]["value"] == 42.0
    assert metrics[0]["unit"] == "jobs"
    assert metrics[0]["status"] == "WARNING"
    errors = mgr.last_errors()
    assert "bad_import" in errors
    assert "broken_plugin" in errors
    assert "slow_plugin" in errors

    # Verify bundled example plugin works when explicitly called
    example_path = Path(__file__).resolve().parent.parent / "plugins"
    ex_mgr = plugins.PluginManager(enabled=True, allowlist=["example_process_count"], plugins_dir=example_path)
    ex_metrics = ex_mgr.collect({})
    assert len(ex_metrics) == 1
    assert ex_metrics[0]["name"] == "process_count"
    assert ex_metrics[0]["value"] > 0

    # Verify Prometheus output + threshold alerting/incident lifecycle
    db_file = tmp_path / "plugins.db"
    database.init_db(db_path=db_file)
    alert_mgr = alerting.AlertManager(consecutive_threshold=1, webhooks=[])
    state = web_dashboard.SharedMonitorState()
    state.update(
        {
            "host": "plug-host",
            "metrics": [{"name": "CPU", "usage": 10.0, "warning": 80, "critical": 90}],
            "custom_metrics": metrics,
        }
    )
    prom = web_dashboard.build_prometheus_metrics(state, alert_manager=alert_mgr, db_path=db_file)
    assert 'server_health_custom_metric{host="plug-host",name="queue_depth"} 42.0000' in prom

    server_health._process_alerts([], [], alert_mgr, host="plug-host", db_path=db_file, custom_metrics=metrics)
    incs = database.get_incidents(db_path=db_file, host="plug-host")
    assert len(incs) == 1
    assert incs[0]["metric"] == "CUSTOM:queue_depth"
    assert incs[0]["severity"] == "WARNING"

    # Recovery resolves incident
    recovered_metrics = [dict(metrics[0], value=5.0, status="OK")]
    server_health._process_alerts([], [], alert_mgr, host="plug-host", db_path=db_file, custom_metrics=recovered_metrics)
    assert database.get_incident(incs[0]["id"], db_path=db_file)["status"] == "resolved"


def test_log_watcher_tailing_rotation_truncation_and_api(tmp_path):
    log_file = tmp_path / "app.log"
    log_file.write_text("INFO old startup line\nERROR old error before start\n", encoding="utf-8")

    clock_box = [1000.0]
    watcher = log_watcher.LogWatcher(
        watches=[
            {
                "name": "app-err",
                "path": str(log_file),
                "pattern": "ERROR|CRITICAL|OutOfMemory",
                "window_seconds": 60,
                "threshold_per_window": 2,
                "severity": "CRITICAL",
            }
        ],
        max_events=5,
        clock=lambda: clock_box[0],
    )

    # First poll attaches at EOF -> does not re-read pre-existing error
    matches, alerts = watcher.poll()
    assert matches == []
    assert alerts == []

    # Append 2 matches -> equal to threshold (2), does NOT exceed yet
    with open(log_file, "a", encoding="utf-8") as f:
        f.write("INFO ok\nERROR failed 1\nCRITICAL failed 2\n")
    matches, alerts = watcher.poll()
    assert len(matches) == 2
    assert alerts == []

    # 3rd match -> exceeds threshold_per_window (> 2) -> fires alert!
    clock_box[0] = 1010.0
    with open(log_file, "a", encoding="utf-8") as f:
        f.write("OutOfMemory killed worker\n")
    matches, alerts = watcher.poll()
    assert len(matches) == 1
    assert len(alerts) == 1
    assert alerts[0]["status"] == "alert"
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[0]["count"] == 3

    # Truncation resets offset cleanly
    clock_box[0] = 1015.0
    log_file.write_text("ERROR after truncate\n", encoding="utf-8")
    matches, alerts = watcher.poll()
    assert len(matches) == 1
    assert matches[0]["line"] == "ERROR after truncate"

    # Log rotation (replace with new file / inode) resets offset cleanly
    clock_box[0] = 1020.0
    rotated_old = tmp_path / "app.log.1"
    new_file = tmp_path / "app.log.new"
    new_file.write_text("CRITICAL after rotate 1\nERROR after rotate 2\n", encoding="utf-8")
    os.replace(str(log_file), str(rotated_old))
    os.replace(str(new_file), str(log_file))
    matches, _ = watcher.poll()
    assert len(matches) == 2

    # Ring buffer is bounded to max_events=5 (newest first)
    recent = watcher.get_recent_matches(limit=50)
    assert len(recent) == 5
    assert "after rotate" in recent[0]["line"]

    # Advancing clock past window recovers alert
    clock_box[0] = 1100.0
    _, rec_alerts = watcher.poll()
    assert len(rec_alerts) == 1
    assert rec_alerts[0]["status"] == "recovered"

    # Verify /api/logs endpoint & _process_alerts integration
    db_file = tmp_path / "logs.db"
    database.init_db(db_path=db_file)
    mgr = alerting.AlertManager(consecutive_threshold=1, webhooks=[])
    server_health._process_alerts([], [], mgr, host="log-host", db_path=db_file, log_alerts=alerts)
    assert any(i["metric"] == "LOG:app-err" for i in database.get_incidents(db_path=db_file, host="log-host"))
    server_health._process_alerts([], [], mgr, host="log-host", db_path=db_file, log_alerts=rec_alerts)
    log_inc = next(i for i in database.get_incidents(db_path=db_file, host="log-host") if i["metric"] == "LOG:app-err")
    assert log_inc["status"] == "resolved"

    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(state, db_file, log_watcher=watcher)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/logs?limit=2")
        r = conn.getresponse()
        assert r.status == 200
        data = json.loads(r.read().decode("utf-8"))
        assert data["count"] == 2
        assert len(data["events"]) == 2
        assert len(data["watches"]) == 1
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_scheduled_reports_generation_pruning_and_notify(tmp_path):
    db_file = tmp_path / "sched_report.db"
    out_dir = tmp_path / "reports"
    database.init_db(db_path=db_file)
    database.log_health_check(25.0, 50.0, 60.0, db_path=db_file, host="rep-1")

    clock_box = [1_700_000_000.0]
    mgr = alerting.AlertManager(
        webhooks=[{"name": "hook", "type": "slack", "url": "https://example.invalid/hook"}],
        consecutive_threshold=1,
        clock=lambda: clock_box[0],
    )
    mgr.start()
    try:
        runner = reporting.ScheduledReportRunner(
            enabled=True,
            interval_hours=1,
            fmt="html",
            output_dir=out_dir,
            keep_last=2,
            notify=True,
            db_path=db_file,
            alert_manager=mgr,
            clock=lambda: clock_box[0],
        )

        ok_resp = MagicMock(status_code=200)
        ok_resp.raise_for_status.return_value = None
        with patch("alerting.requests.post", return_value=ok_resp) as post_mock:
            # First run generates immediately
            res1 = runner.maybe_run(host="rep-1")
            assert res1 is not None and res1["path"].exists()
            assert res1["notified"] == "dispatched"

            # Before interval elapses -> skipped
            clock_box[0] += 600.0
            assert runner.maybe_run(host="rep-1") is None

            # 2nd and 3rd runs -> prunes oldest so only keep_last=2 remain
            clock_box[0] += 3600.0
            res2 = runner.maybe_run(host="rep-1")
            assert res2 is not None
            clock_box[0] += 3600.0
            res3 = runner.maybe_run(host="rep-1")
            assert res3 is not None
            time.sleep(0.15)
            assert post_mock.call_count >= 1

        remaining = sorted(out_dir.iterdir())
        assert len(remaining) == 2
        assert res1["path"] not in remaining
        assert res2["path"] in remaining and res3["path"] in remaining
        assert any(ev["action"] == "scheduled_report_generated" for ev in database.get_audit_log(limit=10, db_path=db_file))
    finally:
        mgr.stop()


def test_listening_ports_collector_and_api(tmp_path):
    fake_conn_tcp = MagicMock(
        status=telemetry.psutil.CONN_LISTEN,
        family=socket.AF_INET,
        type=socket.SOCK_STREAM,
        laddr=MagicMock(ip="127.0.0.1", port=8080),
        pid=1234,
    )
    fake_conn_est = MagicMock(
        status=telemetry.psutil.CONN_ESTABLISHED,
        family=socket.AF_INET,
        type=socket.SOCK_STREAM,
        laddr=MagicMock(ip="127.0.0.1", port=55555),
        pid=1234,
    )
    fake_proc = MagicMock()
    fake_proc.name.return_value = "python.exe"

    with (
        patch("telemetry.psutil.net_connections", return_value=[fake_conn_tcp, fake_conn_est]),
        patch("telemetry.psutil.Process", return_value=fake_proc),
    ):
        ports = telemetry.collect_listening_ports(limit=25)
    assert ports == [{"proto": "tcp", "address": "127.0.0.1", "port": 8080, "pid": 1234, "process": "python.exe"}]

    # AccessDenied handled gracefully
    with patch("telemetry.psutil.net_connections", side_effect=telemetry.psutil.AccessDenied(0)):
        assert telemetry.collect_listening_ports(limit=25) == []

    db_file = tmp_path / "ports.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(
        state,
        db_file,
        ports_collector=lambda limit=25: [{"proto": "tcp", "address": "0.0.0.0", "port": 8080, "pid": 42, "process": "python"}],
    )
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/ports?limit=10")
        r = conn.getresponse()
        assert r.status == 200
        data = json.loads(r.read().decode("utf-8"))
        assert data["count"] == 1
        assert data["ports"][0]["port"] == 8080
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_config_redaction_and_live_threshold_editor_api(tmp_path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "cpu_limit: 80\n"
        "cpu_critical: 90\n"
        "memory_limit: 80\n"
        "memory_critical: 90\n"
        "disk_limit: 80\n"
        "disk_critical: 90\n"
        "api_token: 'super-secret-token'\n"
        "web_auth:\n"
        "  enabled: false\n"
        "  username: 'admin'\n"
        "  password: 'super-secret-web-password'\n"
        "alerts:\n"
        "  webhooks:\n"
        "    - name: 'discord-main'\n"
        "      type: 'discord'\n"
        "      url: 'https://discord.com/api/webhooks/123456/secret-hook-token'\n"
        "    - name: 'smtp-main'\n"
        "      type: 'email'\n"
        "      smtp_host: 'smtp.example.com'\n"
        "      password: 'smtp-secret-password'\n"
        "remediation:\n"
        "  enabled: false\n"
        "  allowlisted_urls:\n"
        "    - 'https://hooks.example.com/private/abc123'\n"
        "  rules:\n"
        "    - name: 'hook-1'\n"
        "      type: 'webhook'\n"
        "      url: 'https://hooks.example.com/private/abc123'\n",
        encoding="utf-8",
    )

    reloader = server_health.ConfigReloader(config_path=cfg_file)
    db_file = tmp_path / "cfg_api.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    reload_calls = []

    def _do_reload():
        ok, _ = reloader.check_and_reload(force=True)
        reload_calls.append(ok)
        return ok

    server, port = _start_test_server(
        state,
        db_file,
        config_provider=lambda: reloader.config,
        threshold_updater=lambda updates: server_health.update_config_thresholds(cfg_file, updates),
        config_reload_callback=_do_reload,
    )
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/config")
        r = conn.getresponse()
        assert r.status == 200
        raw_text = r.read().decode("utf-8")
        assert "super-secret-token" not in raw_text
        assert "super-secret-web-password" not in raw_text
        assert "secret-hook-token" not in raw_text
        assert "smtp-secret-password" not in raw_text
        assert "abc123" not in raw_text
        parsed_cfg = json.loads(raw_text)
        assert parsed_cfg["api_token"] == "***"
        assert parsed_cfg["web_auth"]["password"] == "***"
        assert parsed_cfg["alerts"]["webhooks"][0]["url"] == "https://discord.com/***"
        assert parsed_cfg["alerts"]["webhooks"][1]["password"] == "***"
        assert parsed_cfg["remediation"]["allowlisted_urls"][0] == "https://hooks.example.com/***"
        assert parsed_cfg["cpu_limit"] == 80

        # Invalid thresholds rejected with 400
        for bad in (
            {"cpu_limit": 90, "cpu_critical": 85},
            {"disk_limit": 0, "disk_critical": 90},
            {"memory_limit": 80, "memory_critical": 105},
            {"unknown_key": 50},
            {"cpu_limit": True},
        ):
            conn.request(
                "POST",
                "/api/config/thresholds",
                body=json.dumps(bad).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert conn.getresponse().status == 400

        # Valid update persists atomically, reloads, and writes audit_log entry
        conn.request(
            "POST",
            "/api/config/thresholds",
            body=json.dumps({"cpu_limit": 72, "cpu_critical": 88, "memory_limit": 75, "memory_critical": 92}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        ok_resp = conn.getresponse()
        assert ok_resp.status == 200
        ok_data = json.loads(ok_resp.read().decode("utf-8"))
        assert ok_data["ok"] is True
        assert ok_data["reloaded"] is True
        assert reload_calls == [True]
        assert reloader.config["cpu_limit"] == 72
        assert reloader.config["cpu_critical"] == 88
        assert server_health.load_config(cfg_file)["memory_limit"] == 75

        audit_events = database.get_audit_log(limit=10, action="thresholds_updated", db_path=db_file)
        assert len(audit_events) == 1
        assert "cpu_limit=72" in audit_events[0]["detail"]
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_generate_service_cli_systemd_and_windows_task(tmp_path):
    script_path = Path(__file__).resolve().parent.parent / "server_health.py"

    # systemd stdout
    p_sys = subprocess.run(
        [sys.executable, str(script_path), "--generate-service", "systemd"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_sys.returncode == 0, p_sys.stderr
    assert "[Unit]" in p_sys.stdout
    assert "[Service]" in p_sys.stdout
    assert "ExecStart=" in p_sys.stdout
    assert "server_health.py" in p_sys.stdout

    # windows-task --out
    ps_file = tmp_path / "register_monitor.ps1"
    p_win = subprocess.run(
        [sys.executable, str(script_path), "--generate-service", "windows-task", "--out", str(ps_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_win.returncode == 0, p_win.stderr
    assert ps_file.exists()
    ps_text = ps_file.read_text(encoding="utf-8")
    assert "Register-ScheduledTask" in ps_text
    assert "New-ScheduledTaskAction" in ps_text
    assert "server_health.py" in ps_text

    # Reject unsupported target
    try:
        service_install.generate_service("launchd")
        assert False, "Expected ValueError for unsupported service target"
    except ValueError:
        pass


def test_openapi_spec_packaging_and_dockerfile_v7(tmp_path):
    project_root = Path(__file__).resolve().parent.parent
    pyproject_text = (project_root / "pyproject.toml").read_text(encoding="utf-8")
    assert "[project]" in pyproject_text
    assert 'version = "7.0"' in pyproject_text
    assert "[project.scripts]" in pyproject_text
    assert 'server-health = "server_health:main"' in pyproject_text

    db_file = tmp_path / "openapi.db"
    database.init_db(db_path=db_file)
    state = web_dashboard.SharedMonitorState()
    server, port = _start_test_server(state, db_file)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/openapi.json")
        r = conn.getresponse()
        assert r.status == 200
        spec = json.loads(r.read().decode("utf-8"))
        conn.close()
    finally:
        server.shutdown()
        server.server_close()

    assert spec["openapi"].startswith("3.0.")
    assert spec["info"]["version"] == "7.0"
    required_paths = {
        "/api/live",
        "/api/history",
        "/api/alerts",
        "/api/slo",
        "/api/incidents",
        "/api/silences",
        "/api/forecast",
        "/api/audit",
        "/api/logs",
        "/api/ports",
        "/api/config",
        "/api/config/thresholds",
        "/api/report",
        "/api/ingest",
        "/api/export.csv",
        "/api/openapi.json",
        "/metrics",
        "/healthz",
    }
    assert required_paths <= set(spec["paths"].keys())
    for path_item in spec["paths"].values():
        assert isinstance(path_item, dict) and path_item
        for op in path_item.values():
            assert "responses" in op and op["responses"]
