import http.client
import json
import os
import threading
import time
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
