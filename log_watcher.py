"""Incremental local log file watcher with regex pattern alerting (v7.0).

Tracks per-file device/inode, size, and byte offset so log rotation or
truncation resets cleanly without re-reading stale lines. Recent regex matches
are stored in a bounded ring buffer and exposed via `GET /api/logs`.
Alerts fire when the match count within `window_seconds` exceeds
`threshold_per_window`.
"""
import logging
import os
import re
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("server_health.log_watcher")

DEFAULT_RING_BUFFER_SIZE = 500
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_THRESHOLD_PER_WINDOW = 3
MAX_READ_BYTES_PER_POLL = 2 * 1024 * 1024  # 2 MiB per poll tick


def _truncate(text, max_len=400):
    s = str(text or "").rstrip("\r\n")
    if len(s) <= max_len:
        return s
    return s[: max_len - 3] + "..."


class LogWatcher:
    """Watches configured local log files incrementally for regex pattern matches."""

    def __init__(
        self,
        watches=None,
        max_events=DEFAULT_RING_BUFFER_SIZE,
        base_dir=None,
        clock=None,
        start_at_end=True,
    ):
        self._lock = threading.Lock()
        self._clock = clock or time.time
        self.base_dir = Path(base_dir) if base_dir is not None else Path(__file__).parent
        self.default_start_at_end = bool(start_at_end)
        self._events = deque(maxlen=max(1, int(max_events)))
        self._watches = {}
        self._states = {}
        self.reconfigure(watches or [])

    @classmethod
    def from_config(cls, config, base_dir=None, max_events=DEFAULT_RING_BUFFER_SIZE, clock=None):
        watches = (config or {}).get("log_watches") or []
        return cls(watches=watches, max_events=max_events, base_dir=base_dir, clock=clock, start_at_end=True)

    def _now(self):
        return float(self._clock())

    def _resolve_path(self, raw_path):
        p = Path(str(raw_path or "").strip())
        if not p.is_absolute():
            p = self.base_dir / p
        return p

    def reconfigure(self, watches):
        """Replace configured watches while keeping byte offsets for unchanged targets."""
        parsed = {}
        for idx, raw in enumerate(watches or [], start=1):
            if not isinstance(raw, dict):
                logger.warning("Ignoring invalid log_watches entry #%d (not a mapping)", idx)
                continue
            if not raw.get("enabled", True):
                continue
            name = str(raw.get("name") or f"log-{idx}").strip()
            raw_path = str(raw.get("path") or "").strip()
            pattern_text = str(raw.get("pattern") or "").strip()
            if not raw_path or not pattern_text:
                logger.warning("Ignoring log watch '%s': missing path or pattern", name)
                continue

            flags = re.IGNORECASE if raw.get("case_insensitive", False) else 0
            try:
                compiled = re.compile(pattern_text, flags)
            except re.error as exc:
                logger.error("Ignoring log watch '%s': invalid regex %r (%s)", name, pattern_text, exc)
                continue

            try:
                window_seconds = max(1.0, float(raw.get("window_seconds", DEFAULT_WINDOW_SECONDS)))
            except (TypeError, ValueError):
                window_seconds = DEFAULT_WINDOW_SECONDS

            try:
                threshold = max(0, int(raw.get("threshold_per_window", DEFAULT_THRESHOLD_PER_WINDOW)))
            except (TypeError, ValueError):
                threshold = DEFAULT_THRESHOLD_PER_WINDOW

            severity = str(raw.get("severity") or "WARNING").strip().upper()
            if severity not in ("WARNING", "CRITICAL"):
                severity = "WARNING"

            start_at_end = bool(raw.get("start_at_end", self.default_start_at_end))
            resolved_path = self._resolve_path(raw_path)

            parsed[name] = {
                "name": name,
                "path": str(resolved_path),
                "display_path": raw_path,
                "pattern_text": pattern_text,
                "regex": compiled,
                "window_seconds": window_seconds,
                "threshold_per_window": threshold,
                "severity": severity,
                "start_at_end": start_at_end,
            }

        with self._lock:
            new_states = {}
            for name, cfg in parsed.items():
                prev = self._states.get(name)
                if prev is not None and prev["path"] == cfg["path"]:
                    new_states[name] = prev
                else:
                    new_states[name] = {
                        "path": cfg["path"],
                        "initialized": False,
                        "missing": False,
                        "dev": None,
                        "inode": None,
                        "offset": 0,
                        "size": 0,
                        "match_times": deque(),
                        "alert_active": False,
                        "total_matches": 0,
                        "last_error": None,
                    }
            self._watches = parsed
            self._states = new_states

        logger.info("Log watcher configured (%d watch(es))", len(parsed))

    def _read_new_lines(self, cfg, state):
        path = cfg["path"]
        try:
            st = os.stat(path)
        except OSError as exc:
            state["missing"] = True
            state["last_error"] = exc.__class__.__name__
            return []

        dev = st.st_dev
        inode = st.st_ino
        size = st.st_size
        state["last_error"] = None

        if not state["initialized"]:
            state["initialized"] = True
            state["dev"] = dev
            state["inode"] = inode
            state["size"] = size
            if state["missing"]:
                # File did not exist previously; read newly created content from byte 0.
                state["missing"] = False
                state["offset"] = 0
            elif cfg["start_at_end"]:
                state["offset"] = size
                return []
            else:
                state["offset"] = 0
        else:
            was_missing = state["missing"]
            state["missing"] = False
            rotated = was_missing or (
                (inode and state["inode"] and inode != state["inode"])
                or (dev != state["dev"])
            )
            truncated = size < state["offset"]
            if rotated or truncated:
                reason = "rotated" if rotated else "truncated"
                logger.info("Log watch '%s' file %s (%s); resetting offset to 0", cfg["name"], reason, path)
                state["offset"] = 0
            state["dev"] = dev
            state["inode"] = inode
            state["size"] = size

        if size <= state["offset"]:
            return []

        try:
            with open(path, "rb") as f:
                f.seek(state["offset"])
                chunk = f.read(MAX_READ_BYTES_PER_POLL)
                state["offset"] = f.tell()
        except OSError as exc:
            state["last_error"] = exc.__class__.__name__
            logger.warning("Log watch '%s' read error on %s: %s", cfg["name"], path, exc)
            return []

        if not chunk:
            return []
        text = chunk.decode("utf-8", errors="replace")
        return text.splitlines()

    def poll(self):
        """Incrementally tail all watches and return `(new_matches, alerts)`."""
        now_ts = self._now()
        ts_str = datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
        new_matches = []
        alerts = []

        with self._lock:
            for name, cfg in self._watches.items():
                state = self._states[name]
                lines = self._read_new_lines(cfg, state)
                regex = cfg["regex"]
                window_cutoff = now_ts - cfg["window_seconds"]
                match_times = state["match_times"]
                while match_times and match_times[0] < window_cutoff:
                    match_times.popleft()

                last_matched_line = ""
                for line in lines:
                    m = regex.search(line)
                    if m is None:
                        continue
                    event = {
                        "timestamp": ts_str,
                        "watch": name,
                        "path": cfg["display_path"],
                        "pattern": cfg["pattern_text"],
                        "match": m.group(0),
                        "line": _truncate(line),
                        "severity": cfg["severity"],
                    }
                    self._events.append(event)
                    new_matches.append(event)
                    match_times.append(now_ts)
                    state["total_matches"] += 1
                    last_matched_line = event["line"]

                count = len(match_times)
                threshold = cfg["threshold_per_window"]
                if count > threshold:
                    state["alert_active"] = True
                    alerts.append(
                        {
                            "watch": name,
                            "path": cfg["display_path"],
                            "pattern": cfg["pattern_text"],
                            "count": count,
                            "threshold": threshold,
                            "window_seconds": cfg["window_seconds"],
                            "severity": cfg["severity"],
                            "status": "alert",
                            "last_line": last_matched_line,
                            "message": (
                                f"LOG ALERT [{cfg['severity']}]: '{name}' matched /{cfg['pattern_text']}/ "
                                f"{count} times in {int(cfg['window_seconds'])}s "
                                f"(threshold > {threshold})"
                                + (f" — {last_matched_line[:120]}" if last_matched_line else "")
                            ),
                        }
                    )
                elif state["alert_active"]:
                    state["alert_active"] = False
                    alerts.append(
                        {
                            "watch": name,
                            "path": cfg["display_path"],
                            "pattern": cfg["pattern_text"],
                            "count": count,
                            "threshold": threshold,
                            "window_seconds": cfg["window_seconds"],
                            "severity": "OK",
                            "status": "recovered",
                            "last_line": "",
                            "message": (
                                f"RECOVERED: Log watch '{name}' back to {count} match(es) "
                                f"in {int(cfg['window_seconds'])}s"
                            ),
                        }
                    )

        return new_matches, alerts

    def get_recent_matches(self, limit=50):
        """Return up to `limit` most recent regex matches (newest first)."""
        capped = max(1, min(500, int(limit)))
        with self._lock:
            items = list(self._events)
        items.reverse()
        return items[:capped]

    def get_status(self):
        now_ts = self._now()
        result = []
        with self._lock:
            for name in sorted(self._watches.keys()):
                cfg = self._watches[name]
                state = self._states[name]
                cutoff = now_ts - cfg["window_seconds"]
                window_count = sum(1 for t in state["match_times"] if t >= cutoff)
                result.append(
                    {
                        "name": name,
                        "path": cfg["display_path"],
                        "pattern": cfg["pattern_text"],
                        "severity": cfg["severity"],
                        "window_seconds": cfg["window_seconds"],
                        "threshold_per_window": cfg["threshold_per_window"],
                        "window_matches": window_count,
                        "total_matches": state["total_matches"],
                        "alert_active": state["alert_active"],
                        "offset": state["offset"],
                        "missing": state["missing"],
                        "last_error": state["last_error"],
                    }
                )
        return result
