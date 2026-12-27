"""Asynchronous webhook & SMTP email alerting with cooldowns, silences, routing, and retry (v5.0).

An alert fires only after a metric stays in a breaching state for
`consecutive_threshold` checks in a row. Escalation from WARNING to CRITICAL
triggers a new alert immediately once sustained, and recovery triggers a
RECOVERED event (and optional notification). Supports:
- Per-host streak isolation and per-(host, metric) alert cooldowns
- Maintenance / silence windows (from config.yaml or runtime API)
- Per-channel severity routing (`severities: ["CRITICAL", "ANOMALY"]`)
- Discord, Slack, Telegram, generic JSON webhooks, and stdlib `smtplib` Email (`type: "email"`)
  with STARTTLS/SSL and `HEALTH_SMTP_PASSWORD` environment variable support
- One-shot ANOMALY alerts, runtime reconfiguration (config hot-reload), and `send_test_alert`
"""
import asyncio
import fnmatch
import logging
import os
import smtplib
import ssl
import threading
import time
import uuid
from datetime import datetime
from email.message import EmailMessage

import requests

logger = logging.getLogger("server_health.alerting")

SEVERITY_RANK = {"OK": 0, "WARNING": 1, "CRITICAL": 2}
DEFAULT_SMTP_PASSWORD_ENV = "HEALTH_SMTP_PASSWORD"


def _parse_recipients(raw):
    if raw is None:
        return []
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    if isinstance(raw, (list, tuple, set)):
        return [str(part).strip() for part in raw if str(part).strip()]
    return []


def _is_valid_channel(channel):
    if not isinstance(channel, dict):
        return False
    ch_type = (channel.get("type") or "generic").lower()
    if ch_type == "email":
        smtp_host = str(channel.get("smtp_host") or channel.get("host") or "").strip()
        from_addr = str(channel.get("from_addr") or channel.get("from") or "").strip()
        to_addrs = _parse_recipients(channel.get("to") or channel.get("to_addrs") or channel.get("recipients"))
        return bool(smtp_host and from_addr and to_addrs)
    return bool(channel.get("url"))


def _normalize_severities(raw):
    if raw is None:
        return None
    if isinstance(raw, str):
        val = raw.strip().upper()
        return {val} if val else None
    if isinstance(raw, (list, tuple, set)):
        vals = {str(item).strip().upper() for item in raw if str(item).strip()}
        return vals or None
    return None


def _channel_accepts_severity(channel, severity):
    allowed = _normalize_severities(channel.get("severities"))
    if allowed is None:
        return True
    return str(severity or "").strip().upper() in allowed


def _parse_silence_ts(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.timestamp()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError as exc:
        raise ValueError(f"Invalid timestamp format: '{text}'") from exc


def _format_silence_ts(epoch_ts):
    return datetime.fromtimestamp(float(epoch_ts)).strftime("%Y-%m-%d %H:%M:%S")


def _matches_pattern(pattern, value):
    pat = str(pattern or "*").strip()
    if not pat or pat.lower() in ("*", "all"):
        return True
    return fnmatch.fnmatchcase(str(value or "").strip().lower(), pat.lower())


def _channel_label(channel):
    ch_type = (channel.get("type") or "generic").lower()
    if channel.get("name"):
        return str(channel["name"])
    if ch_type == "email":
        return str(channel.get("smtp_host") or channel.get("host") or "email")
    return str(channel.get("url") or ch_type)


class AlertManager:
    def __init__(
        self,
        webhooks=None,
        consecutive_threshold=3,
        timeout=5,
        enabled=True,
        send_recovery=True,
        max_retries=2,
        cooldown_seconds=0,
        silences=None,
        clock=None,
    ):
        self._lock = threading.Lock()
        self._clock = clock or time.time
        self.webhooks = [w for w in (webhooks or []) if _is_valid_channel(w)]
        self.consecutive_threshold = max(1, int(consecutive_threshold))
        self.timeout = timeout
        self.enabled = enabled
        self.send_recovery = send_recovery
        self.max_retries = max(0, int(max_retries))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds or 0))
        self._streaks = {}
        self._active_severity = {}
        self._last_dispatch = {}
        self._silences = []
        self._loop = None
        self._thread = None
        if silences:
            self.set_config_silences(silences)

    def _now(self):
        return float(self._clock())

    def reconfigure(
        self,
        webhooks=None,
        consecutive_threshold=None,
        timeout=None,
        enabled=None,
        send_recovery=None,
        max_retries=None,
        cooldown_seconds=None,
        silences=None,
    ):
        """Update channel, threshold, cooldown, and config silence settings safely at runtime."""
        with self._lock:
            if webhooks is not None:
                self.webhooks = [w for w in webhooks if _is_valid_channel(w)]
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
            if cooldown_seconds is not None:
                self.cooldown_seconds = max(0.0, float(cooldown_seconds or 0))
        if silences is not None:
            self.set_config_silences(silences)
        logger.info(
            "Alert manager reconfigured (%d channel(s), enabled=%s, cooldown=%ss)",
            len(self.webhooks),
            self.enabled,
            self.cooldown_seconds,
        )

    # lifecycle ---------------------------------------------------------
    def start(self):
        if self._loop is not None:
            return
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="alert-loop")
        self._thread.start()
        logger.info("Alert manager started (%d channel(s))", len(self.webhooks))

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

    # silence / maintenance windows ------------------------------------
    def _serialize_silence(self, entry, now_ts):
        active = entry["start_ts"] <= now_ts <= entry["end_ts"]
        return {
            "id": entry["id"],
            "host": entry["host"],
            "metric": entry["metric"],
            "starts_at": _format_silence_ts(entry["start_ts"]),
            "ends_at": _format_silence_ts(entry["end_ts"]),
            "reason": entry["reason"],
            "source": entry["source"],
            "created_at": _format_silence_ts(entry["created_at"]),
            "active": active,
            "remaining_seconds": max(0, int(round(entry["end_ts"] - now_ts))) if active else 0,
        }

    def set_config_silences(self, silences):
        """Replace config-defined silence windows while preserving runtime API silences."""
        now_ts = self._now()
        parsed = []
        for idx, item in enumerate(silences or [], start=1):
            if not isinstance(item, dict):
                logger.warning("Ignoring invalid silence entry #%d (not a mapping)", idx)
                continue
            try:
                start_ts = _parse_silence_ts(item.get("starts_at")) if item.get("starts_at") else now_ts
                if item.get("ends_at"):
                    end_ts = _parse_silence_ts(item.get("ends_at"))
                elif item.get("duration_seconds") is not None:
                    end_ts = start_ts + float(item["duration_seconds"])
                elif item.get("duration_minutes") is not None:
                    end_ts = start_ts + float(item["duration_minutes"]) * 60.0
                else:
                    raise ValueError("Missing ends_at or duration_minutes.")
                if end_ts <= start_ts:
                    raise ValueError("ends_at must be after starts_at.")
            except (TypeError, ValueError) as exc:
                logger.warning("Ignoring invalid config silence entry #%d: %s", idx, exc)
                continue
            parsed.append(
                {
                    "id": str(item.get("id") or f"cfg-{idx}"),
                    "host": str(item.get("host") or "*").strip() or "*",
                    "metric": str(item.get("metric") or "*").strip() or "*",
                    "start_ts": start_ts,
                    "end_ts": end_ts,
                    "reason": str(item.get("reason") or "Scheduled maintenance").strip(),
                    "source": "config",
                    "created_at": now_ts,
                }
            )
        with self._lock:
            api_silences = [s for s in self._silences if s["source"] != "config"]
            self._silences = parsed + api_silences

    def add_silence(
        self,
        ends_at=None,
        starts_at=None,
        duration_minutes=None,
        duration_seconds=None,
        host="*",
        metric="*",
        reason="",
        source="api",
        silence_id=None,
    ):
        now_ts = self._now()
        start_ts = _parse_silence_ts(starts_at) if starts_at else now_ts
        if ends_at:
            end_ts = _parse_silence_ts(ends_at)
        elif duration_seconds is not None:
            end_ts = start_ts + float(duration_seconds)
        elif duration_minutes is not None:
            end_ts = start_ts + float(duration_minutes) * 60.0
        else:
            raise ValueError("Provide 'ends_at', 'duration_minutes', or 'duration_seconds'.")
        if end_ts <= start_ts:
            raise ValueError("Silence end time must be after start time.")

        entry = {
            "id": str(silence_id or uuid.uuid4().hex[:10]),
            "host": str(host or "*").strip() or "*",
            "metric": str(metric or "*").strip() or "*",
            "start_ts": start_ts,
            "end_ts": end_ts,
            "reason": str(reason or "Maintenance window").strip(),
            "source": source,
            "created_at": now_ts,
        }
        with self._lock:
            self._silences.append(entry)
        logger.info(
            "Silence window '%s' added (host=%s, metric=%s, until=%s)",
            entry["id"],
            entry["host"],
            entry["metric"],
            _format_silence_ts(entry["end_ts"]),
        )
        return self._serialize_silence(entry, now_ts)

    def remove_silence(self, silence_id):
        target = str(silence_id or "").strip()
        now_ts = self._now()
        with self._lock:
            for idx, entry in enumerate(self._silences):
                if entry["id"] == target:
                    if entry["source"] == "config":
                        raise ValueError("Silence is defined in config.yaml; remove it there.")
                    removed = self._silences.pop(idx)
                    return self._serialize_silence(removed, now_ts)
        return None

    def get_silences(self, include_expired=False, now=None):
        now_ts = self._now() if now is None else float(now)
        with self._lock:
            # Prune runtime silences that expired more than 1 hour ago to bound memory
            self._silences = [
                s for s in self._silences if s["source"] == "config" or s["end_ts"] >= (now_ts - 3600.0)
            ]
            items = [
                self._serialize_silence(s, now_ts)
                for s in self._silences
                if include_expired or s["end_ts"] >= now_ts
            ]
        items.sort(key=lambda s: (not s["active"], s["ends_at"]))
        return items

    def is_silenced(self, host=None, metric=None, now=None):
        """Return the matching active silence dict for (host, metric), or None."""
        now_ts = self._now() if now is None else float(now)
        with self._lock:
            for entry in self._silences:
                if entry["start_ts"] <= now_ts <= entry["end_ts"]:
                    if _matches_pattern(entry["host"], host) and _matches_pattern(entry["metric"], metric):
                        return self._serialize_silence(entry, now_ts)
        return None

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
    def _is_in_cooldown_locked(self, host, metric, severity, now_ts):
        if self.cooldown_seconds <= 0 or severity == "RECOVERED":
            return False
        key = (host or "", metric)
        last = self._last_dispatch.get(key)
        if last is None:
            return False
        last_ts, last_sev = last
        if (now_ts - last_ts) >= self.cooldown_seconds:
            return False
        # Escalation to CRITICAL is never suppressed by a prior WARNING/ANOMALY cooldown.
        if severity == "CRITICAL" and SEVERITY_RANK.get(last_sev, 0) < SEVERITY_RANK["CRITICAL"]:
            return False
        return True

    def is_in_cooldown(self, metric, severity="WARNING", host=None, now=None):
        now_ts = self._now() if now is None else float(now)
        sev = str(severity or "WARNING").upper()
        with self._lock:
            return self._is_in_cooldown_locked(host, metric, sev, now_ts)

    def dispatch(self, metric, value, threshold, severity="WARNING", custom_message=None, host=None):
        sev = str(severity or "WARNING").upper()
        now_ts = self._now()
        with self._lock:
            enabled = self.enabled
            channels = list(self.webhooks)
            send_recovery = self.send_recovery
            loop = self._loop

        if not enabled:
            return "disabled"
        if not channels:
            return "no_channels"
        if sev == "RECOVERED" and not send_recovery:
            return "recovery_disabled"

        silence = self.is_silenced(host=host, metric=metric, now=now_ts)
        if silence is not None:
            logger.info(
                "Alert suppressed by silence '%s' (%s on %s, severity=%s)",
                silence["id"],
                metric,
                host or "*",
                sev,
            )
            return "suppressed_silence"

        matching = [ch for ch in channels if _channel_accepts_severity(ch, sev)]
        if not matching:
            logger.debug("No alert channels matched severity=%s for %s", sev, metric)
            return "no_matching_channels"

        if loop is None:
            return "no_loop"

        with self._lock:
            if self._is_in_cooldown_locked(host, metric, sev, now_ts):
                logger.info(
                    "Alert suppressed by cooldown (%.0fs) for (%s, %s, severity=%s)",
                    self.cooldown_seconds,
                    host or "*",
                    metric,
                    sev,
                )
                return "suppressed_cooldown"
            if sev != "RECOVERED":
                self._last_dispatch[(host or "", metric)] = (now_ts, sev)

        asyncio.run_coroutine_threadsafe(
            self.send_alert(
                metric,
                value,
                threshold,
                severity=sev,
                custom_message=custom_message,
                host=host,
            ),
            loop,
        )
        return "dispatched"

    def send_test_alert(self, message=None, host=None):
        """Synchronously send a test notification to all configured webhook & email channels.

        Returns a dict describing overall success and per-channel delivery results.
        """
        with self._lock:
            channels = list(self.webhooks)
            timeout = self.timeout

        if not channels:
            return {
                "ok": False,
                "configured": False,
                "message": "No webhook or email notification channels configured in config.yaml.",
                "results": [],
            }

        host_tag = f"[{host}]" if host else ""
        text = message or f"[ServerHealth]{host_tag}[TEST] Test notification from Server Health Monitor v7.0"
        results = []
        any_ok = False
        for ch in channels:
            name = _channel_label(ch)
            ch_type = (ch.get("type") or "generic").lower()
            start = time.perf_counter()
            try:
                if ch_type == "email":
                    self._send_email(ch, text, subject=f"[ServerHealth]{host_tag}[TEST] Test Notification", timeout=timeout)
                    status_code = None
                else:
                    payload = self._build_payload(ch, text)
                    resp = requests.post(ch["url"], json=payload, timeout=timeout)
                    resp.raise_for_status()
                    status_code = resp.status_code
                latency_ms = round((time.perf_counter() - start) * 1000.0, 1)
                any_ok = True
                results.append(
                    {
                        "name": name,
                        "type": ch_type,
                        "ok": True,
                        "status_code": status_code,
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
                        "type": ch_type,
                        "ok": False,
                        "status_code": status_code,
                        "latency_ms": latency_ms,
                        "error": str(exc),
                    }
                )

        all_ok = all(r["ok"] for r in results)
        summary = (
            f"Delivered to {sum(1 for r in results if r['ok'])}/{len(results)} channel(s)."
            if any_ok
            else "All alert channel deliveries failed."
        )
        return {
            "ok": all_ok,
            "partial": any_ok and not all_ok,
            "configured": True,
            "message": summary,
            "results": results,
        }

    async def send_alert(self, metric, value, threshold, severity="WARNING", custom_message=None, host=None):
        sev = str(severity or "WARNING").upper()
        host_tag = f"[{host}]" if host else ""
        if custom_message:
            message = f"[ServerHealth]{host_tag}[{sev}] {custom_message}"
        elif sev == "RECOVERED":
            message = f"[ServerHealth]{host_tag}[RECOVERED] {metric} usage back to {value:.1f}%"
        elif sev == "ANOMALY":
            message = f"[ServerHealth]{host_tag}[ANOMALY] {metric} spiked to {value:.1f} (z-score threshold {threshold})"
        else:
            message = f"[ServerHealth]{host_tag}[{sev}] {metric} usage at {value:.1f}% (threshold {threshold}%)"
        subject = f"[ServerHealth]{host_tag}[{sev}] {metric}"

        with self._lock:
            channels = [ch for ch in self.webhooks if _channel_accepts_severity(ch, sev)]

        await asyncio.gather(
            *(self._post(ch, message, subject=subject) for ch in channels),
            return_exceptions=True,
        )

    async def _post(self, channel, message, subject=None):
        ch_type = (channel.get("type") or "generic").lower()
        name = _channel_label(channel)
        loop = asyncio.get_running_loop()
        with self._lock:
            attempts = self.max_retries + 1
            timeout = self.timeout

        for attempt in range(1, attempts + 1):
            try:
                if ch_type == "email":
                    await loop.run_in_executor(
                        None,
                        lambda: self._send_email(channel, message, subject=subject, timeout=timeout),
                    )
                else:
                    payload = self._build_payload(channel, message)
                    await loop.run_in_executor(None, lambda: self._request(channel["url"], payload))
                logger.info("Alert channel '%s' (%s) delivered", name, ch_type)
                return
            except Exception as exc:  # noqa: BLE001 - never crash the monitor loop
                if attempt < attempts:
                    logger.warning(
                        "Alert channel '%s' (%s) attempt %d/%d failed (%s); retrying...",
                        name,
                        ch_type,
                        attempt,
                        attempts,
                        exc,
                    )
                    await asyncio.sleep(attempt)
                else:
                    logger.error(
                        "Alert channel '%s' (%s) failed after %d attempt(s): %s",
                        name,
                        ch_type,
                        attempts,
                        exc,
                    )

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

    @staticmethod
    def _resolve_smtp_password(channel):
        env_name = str(channel.get("password_env") or DEFAULT_SMTP_PASSWORD_ENV).strip()
        env_val = os.environ.get(env_name)
        if env_val is not None and env_val != "":
            return env_val
        return str(channel.get("password") or "")

    @classmethod
    def _build_email_message(cls, channel, body, subject=None):
        from_addr = str(channel.get("from_addr") or channel.get("from") or "").strip()
        to_addrs = _parse_recipients(channel.get("to") or channel.get("to_addrs") or channel.get("recipients"))
        prefix = str(channel.get("subject_prefix") or "").strip()
        final_subject = subject or "[ServerHealth] Alert Notification"
        if prefix and not final_subject.startswith(prefix):
            final_subject = f"{prefix} {final_subject}"

        msg = EmailMessage()
        msg["Subject"] = final_subject
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs)
        msg.set_content(body)
        return msg

    @classmethod
    def _send_email(cls, channel, body, subject=None, timeout=5):
        smtp_host = str(channel.get("smtp_host") or channel.get("host") or "").strip()
        use_ssl = bool(channel.get("use_ssl", False))
        raw_starttls = channel.get("starttls")
        if raw_starttls is None:
            raw_starttls = channel.get("use_tls", not use_ssl)
        use_starttls = bool(raw_starttls) and not use_ssl

        default_port = 465 if use_ssl else 587
        smtp_port = int(channel.get("smtp_port") or channel.get("port") or default_port)
        username = str(channel.get("username") or "").strip()
        password = cls._resolve_smtp_password(channel)
        msg = cls._build_email_message(channel, body, subject=subject)

        ssl_context = ssl.create_default_context()
        if use_ssl:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=timeout, context=ssl_context) as server:
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=timeout) as server:
                server.ehlo()
                if use_starttls:
                    server.starttls(context=ssl_context)
                    server.ehlo()
                if username and password:
                    server.login(username, password)
                server.send_message(msg)

    def _request(self, url, payload):
        with self._lock:
            timeout = self.timeout
        resp = requests.post(url, json=payload, timeout=timeout)
        resp.raise_for_status()
        return resp
