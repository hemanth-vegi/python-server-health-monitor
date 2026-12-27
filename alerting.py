"""Asynchronous webhook alerting with severity escalation and retry (v2.1).

An alert fires only after a metric stays in a breaching state for
`consecutive_threshold` checks in a row. Escalation from WARNING to CRITICAL
triggers a new alert immediately once sustained, and recovery triggers a
RECOVERED event (and optional webhook). Delivery runs on a background asyncio
loop with short retry backoff so network issues never block the monitor loop.
"""
import asyncio
import logging
import threading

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
        self.webhooks = [w for w in (webhooks or []) if w.get("url")]
        self.consecutive_threshold = max(1, int(consecutive_threshold))
        self.timeout = timeout
        self.enabled = enabled
        self.send_recovery = send_recovery
        self.max_retries = max(0, int(max_retries))
        self._streaks = {}
        self._active_severity = {}
        self._loop = None
        self._thread = None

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
    def update(self, metric, status_or_breached):
        """Track consecutive breaches and return 'alert', 'escalated', 'recovered', or None.

        Accepts either a severity string ('OK', 'WARNING', 'CRITICAL') or a bool
        (True -> 'WARNING', False -> 'OK') for backward compatibility.
        """
        if isinstance(status_or_breached, bool):
            severity = "WARNING" if status_or_breached else "OK"
        else:
            severity = str(status_or_breached).upper()

        rank = SEVERITY_RANK.get(severity, 0)
        if rank > 0:
            self._streaks[metric] = self._streaks.get(metric, 0) + 1
            if self._streaks[metric] < self.consecutive_threshold:
                return None

            prev_severity = self._active_severity.get(metric, "OK")
            prev_rank = SEVERITY_RANK.get(prev_severity, 0)
            if prev_rank == 0:
                self._active_severity[metric] = severity
                return "alert"
            if rank > prev_rank:
                self._active_severity[metric] = severity
                return "escalated"
            return None

        self._streaks[metric] = 0
        if self._active_severity.get(metric, "OK") != "OK":
            self._active_severity[metric] = "OK"
            return "recovered"
        return None

    # dispatch ----------------------------------------------------------
    def dispatch(self, metric, value, threshold, severity="WARNING", custom_message=None):
        if not self.enabled or not self.webhooks or self._loop is None:
            return
        if severity == "RECOVERED" and not self.send_recovery:
            return
        asyncio.run_coroutine_threadsafe(
            self.send_alert(metric, value, threshold, severity=severity, custom_message=custom_message),
            self._loop,
        )

    async def send_alert(self, metric, value, threshold, severity="WARNING", custom_message=None):
        if custom_message:
            message = f"[ServerHealth][{severity}] {custom_message}"
        elif severity == "RECOVERED":
            message = f"[ServerHealth][RECOVERED] {metric} usage back to {value:.1f}%"
        else:
            message = f"[ServerHealth][{severity}] {metric} usage at {value:.1f}% (threshold {threshold}%)"
        await asyncio.gather(
            *(self._post(wh, message) for wh in self.webhooks),
            return_exceptions=True,
        )

    async def _post(self, webhook, message):
        payload = self._build_payload(webhook, message)
        loop = asyncio.get_running_loop()
        name = webhook.get("name", webhook["url"])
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
        resp = requests.post(url, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp
