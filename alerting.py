"""Asynchronous webhook alerting with severity escalation, anomalies, and retry (v4.0).

An alert fires only after a metric stays in a breaching state for
`consecutive_threshold` checks in a row. Escalation from WARNING to CRITICAL
triggers a new alert immediately once sustained, and recovery triggers a
RECOVERED event (and optional webhook). Supports per-host streak isolation,
one-shot ANOMALY alerts, runtime reconfiguration (config hot-reload), and
synchronous test webhook delivery (`send_test_alert`).
"""
import asyncio
import logging
import threading
import time

import requests

logger = logging.getLogger("server_health.alerting")

SEVERITY_RANK = {"OK": 0, "WARNING": 1, "CRITICAL": 2}


class AlertManager:
    def __init__(
        self,
        webhooks=None,
        consecutive_threshold=3,
        timeout=5,
        enabled=True,
        send_recovery=True,
        max_retries=2,
    ):
        self._lock = threading.Lock()
        self.webhooks = [w for w in (webhooks or []) if isinstance(w, dict) and w.get("url")]
        self.consecutive_threshold = max(1, int(consecutive_threshold))
        self.timeout = timeout
        self.enabled = enabled
        self.send_recovery = send_recovery
        self.max_retries = max(0, int(max_retries))
        self._streaks = {}
        self._active_severity = {}
        self._loop = None
        self._thread = None

    def reconfigure(
        self,
        webhooks=None,
        consecutive_threshold=None,
        timeout=None,
        enabled=None,
        send_recovery=None,
        max_retries=None,
    ):
        """Update webhook and threshold settings safely at runtime (hot-reload)."""
        with self._lock:
            if webhooks is not None:
                self.webhooks = [w for w in webhooks if isinstance(w, dict) and w.get("url")]
            if consecutive_threshold is not None:
                self.consecutive_threshold = max(1, int(consecutive_threshold))
            if timeout is not None:
                self.timeout = timeout
            if enabled is not None:
                self.enabled = bool(enabled)
            if send_recovery is not None:
                self.send_recovery = bool(send_recovery)
            if max_retries is not None:
                self.max_retries = max(0, int(max_retries))
        logger.info("Alert manager reconfigured (%d webhook(s), enabled=%s)", len(self.webhooks), self.enabled)

    # lifecycle ---------------------------------------------------------
    def start(self):
        if self._loop is not None:
            return
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="alert-loop")
        self._thread.start()
        logger.info("Alert manager started (%d webhook(s))", len(self.webhooks))

    def _run_loop(self):
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def stop(self):
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
            if self._thread is not None:
                self._thread.join(timeout=2)
            self._loop = None
            self._thread = None
            logger.info("Alert manager stopped")

    # streak & severity tracking ----------------------------------------
    def update(self, metric, status_or_breached, host=None):
        """Track consecutive breaches and return 'alert', 'escalated', 'recovered', or None.

        Accepts either a severity string ('OK', 'WARNING', 'CRITICAL') or a bool
        (True -> 'WARNING', False -> 'OK') for backward compatibility.
        When `host` is passed, streak state is isolated per `(host, metric)`.
        """
        if isinstance(status_or_breached, bool):
            severity = "WARNING" if status_or_breached else "OK"
        else:
            severity = str(status_or_breached).upper()

        key = (host, metric) if host else metric
        rank = SEVERITY_RANK.get(severity, 0)
        with self._lock:
            if rank > 0:
                self._streaks[key] = self._streaks.get(key, 0) + 1
                if self._streaks[key] < self.consecutive_threshold:
                    return None

                prev_severity = self._active_severity.get(key, "OK")
                prev_rank = SEVERITY_RANK.get(prev_severity, 0)
                if prev_rank == 0:
                    self._active_severity[key] = severity
                    return "alert"
                if rank > prev_rank:
                    self._active_severity[key] = severity
                    return "escalated"
                return None

            self._streaks[key] = 0
            if self._active_severity.get(key, "OK") != "OK":
                self._active_severity[key] = "OK"
                return "recovered"
            return None

    def get_active_alert_counts(self):
        """Return active non-OK alert counts grouped by (host, severity)."""
        counts = {}
        with self._lock:
            for key, severity in self._active_severity.items():
                if severity == "OK":
                    continue
                if isinstance(key, tuple):
                    host_name = key[0]
                else:
                    host_name = ""
                bucket = (host_name, severity)
                counts[bucket] = counts.get(bucket, 0) + 1
        return counts

    # dispatch ----------------------------------------------------------
    def dispatch(self, metric, value, threshold, severity="WARNING", custom_message=None, host=None):
        with self._lock:
            enabled = self.enabled
            has_webhooks = bool(self.webhooks)
            send_recovery = self.send_recovery
        if not enabled or not has_webhooks or self._loop is None:
            return
        if severity == "RECOVERED" and not send_recovery:
            return
        asyncio.run_coroutine_threadsafe(
            self.send_alert(
                metric,
                value,
                threshold,
                severity=severity,
                custom_message=custom_message,
                host=host,
            ),
            self._loop,
        )

    def send_test_alert(self, message=None, host=None):
        """Synchronously send a test notification to all configured webhooks.

        Returns a dict describing overall success and per-webhook delivery results.
        """
        with self._lock:
            webhooks = list(self.webhooks)
            timeout = self.timeout

        if not webhooks:
            return {
                "ok": False,
                "configured": False,
                "message": "No webhook URLs configured in config.yaml.",
                "results": [],
            }

        host_tag = f"[{host}]" if host else ""
        text = message or f"[ServerHealth]{host_tag}[TEST] Test notification from Server Health Monitor v4.0"
        results = []
        any_ok = False
        for wh in webhooks:
            name = wh.get("name", wh["url"])
            wh_type = (wh.get("type") or "generic").lower()
            payload = self._build_payload(wh, text)
            start = time.perf_counter()
            try:
                resp = requests.post(wh["url"], json=payload, timeout=timeout)
                latency_ms = round((time.perf_counter() - start) * 1000.0, 1)
                resp.raise_for_status()
                any_ok = True
                results.append(
                    {
                        "name": name,
                        "type": wh_type,
                        "ok": True,
                        "status_code": resp.status_code,
                        "latency_ms": latency_ms,
                        "error": None,
                    }
                )
            except Exception as exc:  # noqa: BLE001 - report delivery failure cleanly to UI
                latency_ms = round((time.perf_counter() - start) * 1000.0, 1)
                status_code = getattr(getattr(exc, "response", None), "status_code", None)
                results.append(
                    {
                        "name": name,
                        "type": wh_type,
                        "ok": False,
                        "status_code": status_code,
                        "latency_ms": latency_ms,
                        "error": str(exc),
                    }
                )

        all_ok = all(r["ok"] for r in results)
        summary = (
            f"Delivered to {sum(1 for r in results if r['ok'])}/{len(results)} webhook(s)."
            if any_ok
            else "All webhook deliveries failed."
        )
        return {
            "ok": all_ok,
            "partial": any_ok and not all_ok,
            "configured": True,
            "message": summary,
            "results": results,
        }

    async def send_alert(self, metric, value, threshold, severity="WARNING", custom_message=None, host=None):
        host_tag = f"[{host}]" if host else ""
        if custom_message:
            message = f"[ServerHealth]{host_tag}[{severity}] {custom_message}"
        elif severity == "RECOVERED":
            message = f"[ServerHealth]{host_tag}[RECOVERED] {metric} usage back to {value:.1f}%"
        elif severity == "ANOMALY":
            message = f"[ServerHealth]{host_tag}[ANOMALY] {metric} spiked to {value:.1f} (z-score threshold {threshold})"
        else:
            message = f"[ServerHealth]{host_tag}[{severity}] {metric} usage at {value:.1f}% (threshold {threshold}%)"
        with self._lock:
            webhooks = list(self.webhooks)
        await asyncio.gather(
            *(self._post(wh, message) for wh in webhooks),
            return_exceptions=True,
        )

    async def _post(self, webhook, message):
        payload = self._build_payload(webhook, message)
        loop = asyncio.get_running_loop()
        name = webhook.get("name", webhook["url"])
        with self._lock:
            attempts = self.max_retries + 1
        for attempt in range(1, attempts + 1):
            try:
                await loop.run_in_executor(None, lambda: self._request(webhook["url"], payload))
                logger.info("Webhook '%s' delivered", name)
                return
            except Exception as exc:  # noqa: BLE001 - never crash the monitor loop
                if attempt < attempts:
                    logger.warning(
                        "Webhook '%s' attempt %d/%d failed (%s); retrying...",
                        name,
                        attempt,
                        attempts,
                        exc,
                    )
                    await asyncio.sleep(attempt)
                else:
                    logger.error("Webhook '%s' failed after %d attempt(s): %s", name, attempts, exc)

    @staticmethod
    def _build_payload(webhook, message):
        wh_type = (webhook.get("type") or "generic").lower()
        if wh_type == "discord":
            return {"content": message}
        if wh_type == "telegram":
            payload = {"text": message}
            if webhook.get("chat_id"):
                payload["chat_id"] = webhook["chat_id"]
            return payload
        if wh_type == "slack":
            return {"text": message}
        return {"text": message, "message": message}

    def _request(self, url, payload):
        with self._lock:
            timeout = self.timeout
        resp = requests.post(url, json=payload, timeout=timeout)
        resp.raise_for_status()
        return resp
