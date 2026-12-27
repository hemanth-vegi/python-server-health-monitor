"""Opt-in safe remediation engine for CRITICAL incidents (v5.0).

Disabled by default and `dry_run: true` by default. Supports only allowlisted
webhook POST actions and read-only diagnostic snapshots (no arbitrary shell
execution). Rules execute asynchronously on daemon threads so the monitor loop
and HTTP ingest handler are never blocked, and every outcome is recorded onto
the triggering incident's `notes`.
"""
import fnmatch
import logging
import threading
import time
from datetime import datetime
from urllib.parse import urlparse

import psutil
import requests

import database
import telemetry

logger = logging.getLogger("server_health.remediation")

VALID_RULE_TYPES = ("diagnostic", "webhook")


def _diag_top_processes():
    procs = telemetry.collect_top_processes(limit=5)
    if not procs:
        return "no processes captured"
    return "; ".join(
        f"{p['name']}(pid={p['pid']}, cpu={p['cpu_percent']:.1f}%, mem={p['memory_percent']:.1f}%)"
        for p in procs
    )


def _diag_disk_usage():
    disks = telemetry.collect_all_disks({"disk_limit": 80, "disk_critical": 90})
    if not disks:
        return "no disks captured"
    return "; ".join(
        f"{d['mountpoint']}={d['usage']:.1f}% ({d['used_gb']:.1f}/{d['total_gb']:.1f}GB)"
        for d in disks
    )


def _diag_memory_snapshot():
    vm = psutil.virtual_memory()
    swap = psutil.swap_memory()
    return (
        f"ram={vm.percent:.1f}% ({vm.used / (1024 ** 3):.1f}/{vm.total / (1024 ** 3):.1f}GB), "
        f"swap={swap.percent:.1f}%"
    )


def _diag_network_summary():
    net = psutil.net_io_counters()
    if net is None:
        return "network counters unavailable"
    parts = [
        f"bytes_sent={net.bytes_sent}",
        f"bytes_recv={net.bytes_recv}",
        f"errin={net.errin}",
        f"errout={net.errout}",
    ]
    try:
        parts.append(f"connections={len(psutil.net_connections(kind='inet'))}")
    except (psutil.AccessDenied, OSError):
        pass
    return ", ".join(parts)


def _diag_system_info():
    info = telemetry.collect_system_info()
    return (
        f"host={info['hostname']}, os={info['os']}, "
        f"cores={info['cpu_cores']}, uptime={info['uptime']}"
    )


ALLOWLISTED_DIAGNOSTICS = {
    "top_processes": _diag_top_processes,
    "disk_usage": _diag_disk_usage,
    "memory_snapshot": _diag_memory_snapshot,
    "network_summary": _diag_network_summary,
    "system_info": _diag_system_info,
}


def _matches_pattern(pattern, value):
    pat = str(pattern or "*").strip()
    if not pat or pat.lower() in ("*", "all"):
        return True
    return fnmatch.fnmatchcase(str(value or "").strip().lower(), pat.lower())


def _is_valid_http_url(url):
    try:
        parsed = urlparse(str(url or "").strip())
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _truncate(text, max_len=400):
    s = str(text or "").strip().replace("\r", " ").replace("\n", " | ")
    if len(s) <= max_len:
        return s
    return s[: max_len - 3] + "..."


class RemediationEngine:
    """Evaluates and safely executes allowlisted remediation hooks asynchronously."""

    def __init__(
        self,
        enabled=False,
        dry_run=True,
        rules=None,
        default_cooldown_seconds=300,
        timeout_seconds=5,
        allowlisted_urls=None,
        db_path=database.DB_PATH,
        clock=None,
    ):
        self._lock = threading.Lock()
        self._clock = clock or time.time
        self.db_path = db_path
        self.enabled = False
        self.dry_run = True
        self.default_cooldown_seconds = 300.0
        self.timeout_seconds = 5.0
        self.allowlisted_urls = None
        self.rules = []
        self._cooldowns = {}
        self._threads = []
        self.reconfigure(
            enabled=enabled,
            dry_run=dry_run,
            rules=rules or [],
            default_cooldown_seconds=default_cooldown_seconds,
            timeout_seconds=timeout_seconds,
            allowlisted_urls=allowlisted_urls,
            db_path=db_path,
        )

    @classmethod
    def from_config(cls, config, db_path=database.DB_PATH, clock=None):
        rem_cfg = (config or {}).get("remediation") or {}
        return cls(
            enabled=rem_cfg.get("enabled", False),
            dry_run=rem_cfg.get("dry_run", True),
            rules=rem_cfg.get("rules") or [],
            default_cooldown_seconds=rem_cfg.get("default_cooldown_seconds", 300),
            timeout_seconds=rem_cfg.get("timeout_seconds", 5),
            allowlisted_urls=rem_cfg.get("allowlisted_urls"),
            db_path=db_path,
            clock=clock,
        )

    def _now(self):
        return float(self._clock())

    def _validate_rule(self, raw_rule, idx, default_cooldown, allowlisted_urls):
        if not isinstance(raw_rule, dict):
            logger.warning("Ignoring invalid remediation rule #%d (not a mapping)", idx)
            return None
        if not raw_rule.get("enabled", True):
            return None
        name = str(raw_rule.get("name") or f"rule-{idx}").strip()
        r_type = str(raw_rule.get("type") or "").strip().lower()
        if r_type not in VALID_RULE_TYPES:
            logger.warning("Ignoring remediation rule '%s': unsupported type '%s'", name, r_type)
            return None

        action = str(raw_rule.get("action") or "").strip().lower()
        url = str(raw_rule.get("url") or "").strip()

        if r_type == "diagnostic":
            if action not in ALLOWLISTED_DIAGNOSTICS:
                logger.warning(
                    "Ignoring remediation rule '%s': diagnostic action '%s' is not allowlisted",
                    name,
                    action,
                )
                return None
        elif r_type == "webhook":
            if not _is_valid_http_url(url):
                logger.warning("Ignoring remediation rule '%s': invalid webhook URL", name)
                return None
            if allowlisted_urls is not None and url not in allowlisted_urls:
                logger.warning(
                    "Ignoring remediation rule '%s': webhook URL is not in allowlisted_urls",
                    name,
                )
                return None

        try:
            cooldown = max(0.0, float(raw_rule.get("cooldown_seconds", default_cooldown)))
        except (TypeError, ValueError):
            cooldown = default_cooldown

        return {
            "name": name,
            "type": r_type,
            "action": action,
            "url": url,
            "metric": str(raw_rule.get("metric") or "*").strip() or "*",
            "host": str(raw_rule.get("host") or "*").strip() or "*",
            "severity": str(raw_rule.get("severity") or "CRITICAL").strip().upper(),
            "cooldown_seconds": cooldown,
            "dry_run": bool(raw_rule.get("dry_run", False)),
        }

    def reconfigure(
        self,
        enabled=None,
        dry_run=None,
        rules=None,
        default_cooldown_seconds=None,
        timeout_seconds=None,
        allowlisted_urls=None,
        db_path=None,
    ):
        with self._lock:
            if enabled is not None:
                self.enabled = bool(enabled)
            if dry_run is not None:
                self.dry_run = bool(dry_run)
            if default_cooldown_seconds is not None:
                self.default_cooldown_seconds = max(0.0, float(default_cooldown_seconds))
            if timeout_seconds is not None:
                self.timeout_seconds = max(0.5, float(timeout_seconds))
            if allowlisted_urls is not None:
                self.allowlisted_urls = {str(u).strip() for u in allowlisted_urls if str(u).strip()}
            if db_path is not None:
                self.db_path = db_path
            if rules is not None:
                valid = []
                for idx, raw in enumerate(rules, start=1):
                    parsed = self._validate_rule(raw, idx, self.default_cooldown_seconds, self.allowlisted_urls)
                    if parsed is not None:
                        valid.append(parsed)
                self.rules = valid
        logger.info(
            "Remediation engine configured (enabled=%s, dry_run=%s, rules=%d)",
            self.enabled,
            self.dry_run,
            len(self.rules),
        )

    def trigger_for_incident(
        self,
        incident,
        incident_action="opened",
        value=None,
        threshold=None,
        db_path=None,
        wait=False,
    ):
        """Evaluate matching remediation rules for a CRITICAL incident and run asynchronously.

        Returns a list of dispatch records (`scheduled`, `skipped_cooldown`, etc.).
        Never blocks the caller unless `wait=True` is explicitly passed (e.g. in tests).
        """
        if not incident or incident_action not in ("opened", "escalated"):
            return []
        severity = str(incident.get("severity") or "").upper()
        if severity != "CRITICAL":
            return []

        host = str(incident.get("host") or "")
        metric = str(incident.get("metric") or "")
        incident_id = incident.get("id")
        now_ts = self._now()

        outcomes = []
        threads_to_wait = []

        with self._lock:
            if not self.enabled or not self.rules:
                return []
            global_dry_run = self.dry_run
            timeout = self.timeout_seconds
            target_db = db_path or self.db_path
            # Clean up finished threads
            self._threads = [t for t in self._threads if t.is_alive()]

            for rule in self.rules:
                if rule["severity"] != severity:
                    continue
                if not _matches_pattern(rule["host"], host):
                    continue
                if not _matches_pattern(rule["metric"], metric):
                    continue

                cd_key = (rule["name"], host, metric)
                last_run = self._cooldowns.get(cd_key)
                if rule["cooldown_seconds"] > 0 and last_run is not None:
                    elapsed = now_ts - last_run
                    if elapsed < rule["cooldown_seconds"]:
                        remaining = int(round(rule["cooldown_seconds"] - elapsed))
                        note = (
                            f"Remediation '{rule['name']}' skipped_cooldown "
                            f"({remaining}s remaining)"
                        )
                        if incident_id is not None:
                            database.append_incident_note(incident_id, note, db_path=target_db)
                        outcomes.append({"rule": rule["name"], "status": "skipped_cooldown", "remaining_seconds": remaining})
                        continue

                self._cooldowns[cd_key] = now_ts
                effective_dry_run = global_dry_run or rule["dry_run"]
                worker = threading.Thread(
                    target=self._execute_rule,
                    args=(rule, incident, effective_dry_run, timeout, value, threshold, target_db),
                    daemon=True,
                    name=f"remediation-{rule['name']}",
                )
                self._threads.append(worker)
                threads_to_wait.append(worker)
                outcomes.append(
                    {
                        "rule": rule["name"],
                        "status": "scheduled",
                        "dry_run": effective_dry_run,
                        "type": rule["type"],
                    }
                )
                worker.start()

        if wait:
            for t in threads_to_wait:
                t.join(timeout=max(5.0, timeout + 2.0))
        return outcomes

    def wait_all(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        with self._lock:
            threads = list(self._threads)
        for t in threads:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            t.join(timeout=remaining)

    def _execute_rule(self, rule, incident, dry_run, timeout, value, threshold, target_db):
        incident_id = incident.get("id")
        rule_name = rule["name"]
        r_type = rule["type"]

        try:
            if dry_run:
                target_desc = f"diagnostic:{rule['action']}" if r_type == "diagnostic" else f"webhook:{rule['url']}"
                note = f"Remediation '{rule_name}' dry_run ({target_desc}) - no action executed."
                logger.info("[incident=%s] %s", incident_id, note)
            elif r_type == "diagnostic":
                fn = ALLOWLISTED_DIAGNOSTICS[rule["action"]]
                output = _truncate(fn())
                note = f"Remediation '{rule_name}' succeeded (diagnostic:{rule['action']}): {output}"
                logger.info("[incident=%s] %s", incident_id, note)
            else:
                payload = {
                    "rule": rule_name,
                    "incident_id": incident_id,
                    "host": incident.get("host"),
                    "metric": incident.get("metric"),
                    "severity": incident.get("severity"),
                    "summary": incident.get("summary"),
                    "value": value,
                    "threshold": threshold,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
                resp = requests.post(rule["url"], json=payload, timeout=timeout)
                resp.raise_for_status()
                note = (
                    f"Remediation '{rule_name}' succeeded (webhook HTTP {resp.status_code}): "
                    f"{_truncate(resp.text, 200) or 'ok'}"
                )
                logger.info("[incident=%s] %s", incident_id, note)
        except Exception as exc:  # noqa: BLE001 - remediation must never crash monitor
            note = f"Remediation '{rule_name}' failed ({r_type}): {_truncate(exc, 240)}"
            logger.error("[incident=%s] %s", incident_id, note)

        if incident_id is not None:
            try:
                database.append_incident_note(incident_id, note, db_path=target_db)
            except Exception as exc:  # noqa: BLE001
                logger.error("Failed to record remediation note on incident %s: %s", incident_id, exc)
        try:
            database.log_audit_event(
                "remediation_executed",
                actor="remediation",
                target=f"incident:{incident_id}" if incident_id is not None else rule_name,
                detail=note,
                db_path=target_db,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to record remediation audit event for rule '%s': %s", rule_name, exc)
