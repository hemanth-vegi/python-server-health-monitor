"""Opt-in custom metric plugin loader with fault and timeout isolation (v7.0).

Plugins live in the configured `plugins/` directory (no `__init__.py`) and are
ONLY loaded when `plugins.enabled` is true AND their module stem is explicitly
listed in `plugins.allowlist`.

Each plugin exposes `collect(config) -> list[dict]` where each dict contains:
- `name`     (str, required)  : metric name
- `value`    (float, required): finite numeric reading
- `unit`     (str, optional)  : display unit (e.g. "procs", "ms", "items")
- `warning`  (float, optional): warning threshold
- `critical` (float, optional): critical threshold
- `detail`   (str, optional)  : short contextual description
"""
import importlib.util
import logging
import math
import re
import threading
import time
from pathlib import Path

logger = logging.getLogger("server_health.plugins")

DEFAULT_PLUGINS_DIR = Path(__file__).parent / "plugins"
DEFAULT_PLUGIN_TIMEOUT_SECONDS = 5.0
_VALID_PLUGIN_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _normalize_plugin_name(raw_name):
    name = str(raw_name or "").strip()
    if name.endswith(".py"):
        name = name[:-3]
    return name


def _is_valid_plugin_name(name):
    return bool(name and not name.startswith("_") and _VALID_PLUGIN_NAME_RE.match(name))


def _to_finite_float(value):
    if isinstance(value, bool) or value is None:
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def evaluate_custom_metric_severity(metric):
    """Return 'CRITICAL', 'WARNING', or 'OK' for a normalized custom metric dict."""
    val = _to_finite_float(metric.get("value"))
    if val is None:
        return "OK"
    crit = _to_finite_float(metric.get("critical"))
    warn = _to_finite_float(metric.get("warning"))
    if crit is not None and val >= crit:
        return "CRITICAL"
    if warn is not None and val >= warn:
        return "WARNING"
    return "OK"


def _normalize_metric(raw, plugin_name):
    if not isinstance(raw, dict):
        logger.warning("Plugin '%s' returned non-dict metric entry; ignoring", plugin_name)
        return None
    name = str(raw.get("name") or "").strip()
    if not name:
        logger.warning("Plugin '%s' returned metric without a name; ignoring", plugin_name)
        return None
    value = _to_finite_float(raw.get("value"))
    if value is None:
        logger.warning("Plugin '%s' metric '%s' has non-numeric value %r; ignoring", plugin_name, name, raw.get("value"))
        return None

    warning = _to_finite_float(raw.get("warning"))
    critical = _to_finite_float(raw.get("critical"))
    entry = {
        "name": name,
        "value": round(value, 4),
        "unit": str(raw.get("unit") or "").strip(),
        "warning": warning,
        "critical": critical,
        "detail": str(raw.get("detail") or "").strip(),
        "plugin": plugin_name,
    }
    entry["status"] = evaluate_custom_metric_severity(entry)
    return entry


def _run_with_timeout(fn, config, timeout_seconds):
    """Execute `fn(config)` on a daemon thread so slow or hung plugins never block monitoring."""
    result_box = {}
    done_event = threading.Event()

    def _target():
        try:
            result_box["value"] = fn(config)
        except Exception as exc:  # noqa: BLE001 - isolate arbitrary plugin failures
            result_box["error"] = exc
        finally:
            done_event.set()

    worker = threading.Thread(target=_target, daemon=True, name="shm-plugin-runner")
    worker.start()
    finished = done_event.wait(timeout=max(0.05, float(timeout_seconds)))
    if not finished:
        return None, TimeoutError(f"plugin exceeded timeout of {timeout_seconds}s")
    if "error" in result_box:
        return None, result_box["error"]
    return result_box.get("value"), None


class PluginManager:
    """Discovers, validates, and runs allowlisted custom metric plugins safely."""

    def __init__(
        self,
        enabled=False,
        allowlist=None,
        plugins_dir=DEFAULT_PLUGINS_DIR,
        timeout_seconds=DEFAULT_PLUGIN_TIMEOUT_SECONDS,
    ):
        self._lock = threading.Lock()
        self.base_dir = Path(__file__).parent
        self.enabled = False
        self.allowlist = []
        self.plugins_dir = Path(plugins_dir)
        self.timeout_seconds = DEFAULT_PLUGIN_TIMEOUT_SECONDS
        self._loaded = {}
        self._last_errors = {}
        self.reconfigure(
            enabled=enabled,
            allowlist=allowlist or [],
            plugins_dir=plugins_dir,
            timeout_seconds=timeout_seconds,
        )

    @classmethod
    def from_config(cls, config, base_dir=None):
        p_cfg = (config or {}).get("plugins") or {}
        root = Path(base_dir) if base_dir is not None else Path(__file__).parent
        raw_dir = p_cfg.get("directory") or "plugins"
        p_dir = Path(raw_dir)
        if not p_dir.is_absolute():
            p_dir = root / p_dir
        mgr = cls(
            enabled=p_cfg.get("enabled", False),
            allowlist=p_cfg.get("allowlist") or [],
            plugins_dir=p_dir,
            timeout_seconds=p_cfg.get("timeout_seconds", DEFAULT_PLUGIN_TIMEOUT_SECONDS),
        )
        mgr.base_dir = root
        return mgr

    def reconfigure(self, enabled=None, allowlist=None, plugins_dir=None, timeout_seconds=None):
        with self._lock:
            if enabled is not None:
                self.enabled = bool(enabled)
            if timeout_seconds is not None:
                try:
                    t = float(timeout_seconds)
                    self.timeout_seconds = max(0.05, t)
                except (TypeError, ValueError):
                    self.timeout_seconds = DEFAULT_PLUGIN_TIMEOUT_SECONDS
            if plugins_dir is not None:
                candidate = Path(plugins_dir)
                if not candidate.is_absolute():
                    candidate = self.base_dir / candidate
                self.plugins_dir = candidate
            if allowlist is not None:
                cleaned = []
                seen = set()
                for item in allowlist:
                    stem = _normalize_plugin_name(item)
                    if not _is_valid_plugin_name(stem):
                        logger.warning("Ignoring invalid plugin allowlist entry: %r", item)
                        continue
                    if stem not in seen:
                        seen.add(stem)
                        cleaned.append(stem)
                self.allowlist = cleaned
            self._loaded = {}
            self._last_errors = {}
            if self.enabled and self.allowlist:
                self._discover_locked()

    def _discover_locked(self):
        root = self.plugins_dir.resolve()
        if not root.is_dir():
            logger.warning("Plugins directory does not exist: %s", root)
            return

        for stem in self.allowlist:
            plugin_path = (root / f"{stem}.py").resolve()
            try:
                plugin_path.relative_to(root)
            except ValueError:
                logger.warning("Blocked plugin path escape for '%s'", stem)
                continue
            if not plugin_path.is_file():
                logger.warning("Allowlisted plugin '%s' not found at %s", stem, plugin_path)
                self._last_errors[stem] = "file not found"
                continue

            try:
                mod_name = f"shm_plugin_{stem}_{time.monotonic_ns()}"
                spec = importlib.util.spec_from_file_location(mod_name, str(plugin_path))
                if spec is None or spec.loader is None:
                    raise ImportError(f"cannot create module spec for {plugin_path}")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                collect_fn = getattr(module, "collect", None)
                if not callable(collect_fn):
                    raise AttributeError("plugin missing callable collect(config)")
                self._loaded[stem] = collect_fn
                logger.info("Loaded plugin '%s' from %s", stem, plugin_path)
            except Exception as exc:  # noqa: BLE001 - isolate broken plugin imports
                self._last_errors[stem] = f"{exc.__class__.__name__}: {exc}"
                logger.error("Failed to load plugin '%s': %s", stem, exc)

    def loaded_plugins(self):
        with self._lock:
            return sorted(self._loaded.keys())

    def last_errors(self):
        with self._lock:
            return dict(self._last_errors)

    def collect(self, config=None):
        """Execute all loaded allowlisted plugins and return normalized custom metrics."""
        with self._lock:
            if not self.enabled or not self._loaded:
                return []
            items = list(self._loaded.items())
            timeout = self.timeout_seconds

        metrics = []
        errors = {}
        cfg = config if isinstance(config, dict) else {}

        for stem, collect_fn in items:
            raw_result, err = _run_with_timeout(collect_fn, cfg, timeout)
            if err is not None:
                errors[stem] = f"{err.__class__.__name__}: {err}"
                logger.warning("Plugin '%s' failed: %s", stem, err)
                continue
            if raw_result is None:
                continue
            if not isinstance(raw_result, list):
                errors[stem] = "collect() must return list[dict]"
                logger.warning("Plugin '%s' returned %s instead of list; ignoring", stem, type(raw_result).__name__)
                continue
            for item in raw_result:
                normalized = _normalize_metric(item, stem)
                if normalized is not None:
                    metrics.append(normalized)

        with self._lock:
            # Preserve load-time errors for missing/broken plugins and merge runtime errors
            load_errs = {k: v for k, v in self._last_errors.items() if k not in self._loaded}
            load_errs.update(errors)
            self._last_errors = load_errs

        return metrics
