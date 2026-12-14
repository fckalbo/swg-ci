"""The policy: pulled from the sidecar at start, every 60 s, and as soon as the Redis version key changes;
the catalogue file when there is none yet.

current() never does I/O: it returns the last good policy (or EMPTY_POLICY before the first pull).
"""
from __future__ import annotations

import logging
import os
import string
import threading
from collections.abc import Callable
from pathlib import Path
from types import MappingProxyType

import yaml

from .defaults import BUILTIN_ACTIONS, CLASSES, DATA_TYPES, EXCEPTION_REASONS, allowed_actions
from .identity import fold_host
from .model import AppPolicy, ExceptionRule, KeywordRule, Policy
from .sidecar_client import SidecarClient, SidecarError

logger = logging.getLogger(__name__)

POLICY_PATH = "/internal/ai-guard/policy"
DEFAULT_CATALOGUE = "/config/ai-guard/catalogue.yaml"
DEFAULT_BODY_CAP = 1_048_576
MAX_BODY_CAP = 16 * 1_048_576
REFRESH_S = 60.0
VERSION_KEY = "ai:policy:version"     # the sidecar writes the policy version here on every change
WATCH_S = 5.0                          # how often the key is read
FIRST_RETRY_S = 5.0                    # how often to pull while the policy does not come from the sidecar
VERSION_TIMEOUT_S = 0.05

_HEX = frozenset("0123456789abcdef")
_ID_CHARS = frozenset(string.ascii_lowercase + string.digits + "_")          # the sidecar's ^[a-z0-9_]{1,64}$
_VERSION_CHARS = frozenset(string.ascii_letters + string.digits + "_.-")
_CLASSES = ("chat", "api", "coding", "mcp")
_MODES = ("allow", "account_only", "check", "remote_browser", "block")
_FAIL_MODES = ("open", "closed")
_WARN_LEVELS = ("record", "block")
_KEYWORD_ACTIONS = ("warn", "block")
_KEYWORD_MODES = ("preview", "enforce")

# Before the first pull (or if neither the sidecar nor the file can be read): nothing is in check mode.
EMPTY_POLICY = Policy("none", "block", DEFAULT_BODY_CAP, MappingProxyType({}), source="none")
# The AI guard module is off (the sidecar answered 409 module_off): nothing is checked, and the guard keeps serving.
_OFF_STATUS = 409


class PolicyError(ValueError):
    """The policy document cannot be used."""


def _cells(raw) -> MappingProxyType:
    """The valid {data type: action} cells of a mapping; anything else is left out."""
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for t in DATA_TYPES:
            if raw.get(t) in allowed_actions(t):
                out[t] = raw[t]
    return MappingProxyType(out)


def _actions(raw) -> MappingProxyType:
    """actions[class][type]: every class and type is present; a bad or missing cell is the built-in one."""
    table = {}
    for cls in CLASSES:
        row = _cells(raw.get(cls) if isinstance(raw, dict) else None)
        table[cls] = MappingProxyType({t: row.get(t, BUILTIN_ACTIONS[cls][t]) for t in DATA_TYPES})
    return MappingProxyType(table)


def _strings(raw, *, nonempty: bool) -> list[str] | None:
    if not isinstance(raw, list) or (nonempty and not raw):
        return None
    if not all(isinstance(x, str) and x.strip() for x in raw):
        return None
    return raw


def _is_ref(v, prefix: str) -> bool:
    """^<prefix>_[0-9a-f]{8}$ (the sidecar's pattern): an id the sidecar would refuse in an event is never kept."""
    return isinstance(v, str) and len(v) == 11 and v.startswith(prefix + "_") and set(v[3:]) <= _HEX


def _keyword(raw) -> KeywordRule | None:
    if not isinstance(raw, dict):
        return None
    kid, phrases = raw.get("id"), _strings(raw.get("phrases"), nonempty=True)
    if not _is_ref(kid, "kw") or phrases is None:
        return None
    if raw.get("action") not in _KEYWORD_ACTIONS or raw.get("mode") not in _KEYWORD_MODES:
        return None
    return KeywordRule(kid, tuple(phrases), raw["action"], raw["mode"])


def _exception(raw) -> ExceptionRule | None:
    if not isinstance(raw, dict):
        return None
    eid, users, pcs = raw.get("id"), _strings(raw.get("users"), nonempty=False), _strings(raw.get("pcs"), nonempty=False)
    reasons, expires = _strings(raw.get("reasons"), nonempty=True), raw.get("expires_at")
    if not _is_ref(eid, "ex") or users is None or pcs is None or reasons is None:
        return None
    if not (users or pcs) or not set(reasons) <= set(EXCEPTION_REASONS):
        return None
    if isinstance(expires, bool) or not isinstance(expires, (int, float)):
        return None
    return ExceptionRule(eid, frozenset(u.casefold() for u in users), frozenset(fold_host(p) for p in pcs),
                         frozenset(reasons), float(expires))


def _list(raw, build) -> tuple[tuple, int]:
    """(valid entries, how many were skipped). A missing list is an empty one."""
    if not isinstance(raw, list):
        return (), 0
    kept = [x for x in map(build, raw) if x is not None]
    return tuple(kept), len(raw) - len(kept)


def _app(raw) -> AppPolicy | None:
    if not isinstance(raw, dict):
        return None
    app_id, cls, mode, fail = raw.get("id"), raw.get("class"), raw.get("mode"), raw.get("fail_mode")
    if not (isinstance(app_id, str) and 1 <= len(app_id) <= 64 and set(app_id) <= _ID_CHARS):
        return None
    if cls not in _CLASSES or mode not in _MODES or fail not in _FAIL_MODES:
        return None
    warn_level = raw.get("warn_level") if raw.get("warn_level") in _WARN_LEVELS else "record"
    cannot_check = raw.get("cannot_check") if raw.get("cannot_check") in ("block", "record") else None
    return AppPolicy(app_id, cls, mode, fail, warn_level, cannot_check, _cells(raw.get("actions")))


def _apps(raw_apps) -> MappingProxyType:
    if not isinstance(raw_apps, list):
        raise PolicyError("apps must be a list")
    apps: dict[str, AppPolicy] = {}
    skipped = 0
    for raw in raw_apps:
        app = _app(raw)
        if app is None or app.id in apps:
            skipped += 1
            continue
        apps[app.id] = app
    if skipped:
        logger.warning("policy: %d app entries skipped (invalid or duplicate)", skipped)
    return MappingProxyType(apps)


def _body_cap(v) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= MAX_BODY_CAP:
        return DEFAULT_BODY_CAP
    return v


def policy_from_json(doc) -> Policy:
    """The sidecar's GET /internal/ai-guard/policy answer (see sidecar/app/ai_pack/internal_routes.build_policy)."""
    if not isinstance(doc, dict):
        raise PolicyError("policy must be an object")
    version = doc.get("version")
    if not (isinstance(version, str) and 1 <= len(version) <= 64 and set(version) <= _VERSION_CHARS):
        raise PolicyError("bad version")
    apps = _apps(doc.get("apps"))
    if doc.get("enabled") is False:
        apps = MappingProxyType({})
    cannot_check = doc.get("cannot_check") if doc.get("cannot_check") in ("block", "record") else "block"
    keywords, bad_kw = _list(doc.get("keywords"), _keyword)
    exceptions, bad_ex = _list(doc.get("exceptions"), _exception)
    if bad_kw or bad_ex:        # counts only: never a phrase or a subject
        logger.warning("policy: %d keyword entries and %d exception entries skipped (invalid)", bad_kw, bad_ex)
    return Policy(version, cannot_check, _body_cap(doc.get("body_cap_bytes")), apps, _actions(doc.get("actions")),
                  keywords, exceptions)


def policy_off() -> Policy:
    """The module is off: nothing is checked, but there is a policy, so the guard keeps serving."""
    return Policy("off", "block", DEFAULT_BODY_CAP, MappingProxyType({}), source="off")


def catalogue_path() -> Path:
    return Path((os.environ.get("AI_GUARD_CATALOGUE_PATH") or "").strip() or DEFAULT_CATALOGUE)


def policy_from_catalogue(path: Path | str | None = None) -> Policy:
    """The fallback: the catalogue file shipped in the image. Version "file", cannot_check block."""
    p = Path(path) if path is not None else catalogue_path()
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise PolicyError(type(exc).__name__) from None
    if not isinstance(data, dict):
        raise PolicyError("catalogue must be a mapping")
    return Policy("file", "block", DEFAULT_BODY_CAP, _apps(data.get("apps")), source="file")


def redis_version_reader(url: str | None = None, *, client=None) -> Callable[[], str | None] | None:
    """A reader of the sidecar's policy version key (sync Redis, 0.05 s timeouts). The reader never raises:
    None means "unknown" (no key, Redis down, no ACL). None itself when there is no Redis URL.
    ``client`` is for tests."""
    if client is None:
        url = (url if url is not None else os.environ.get("AI_GUARD_REDIS_URL") or "").strip()
        if not url:
            return None
        try:
            import redis

            client = redis.Redis.from_url(url, socket_timeout=VERSION_TIMEOUT_S, socket_connect_timeout=VERSION_TIMEOUT_S,
                                          health_check_interval=0, retry_on_timeout=False)
        except Exception as exc:  # noqa: BLE001
            logger.warning("policy: version watch unavailable (%s)", type(exc).__name__)
            return None

    def read() -> str | None:
        try:
            v = client.get(VERSION_KEY)
        except Exception:  # noqa: BLE001 - timeout, connection, auth, ACL: all mean "unknown"
            return None
        if isinstance(v, bytes):
            v = v.decode("utf-8", "replace")
        return v if isinstance(v, str) and v else None
    return read


class PolicyStore:
    def __init__(self, client: SidecarClient | None = None, *, interval: float = REFRESH_S,
                 version_reader: Callable[[], str | None] | None = None, watch: float = WATCH_S):
        self._client = client if client is not None else SidecarClient()
        self._interval = interval
        self._version_reader = version_reader
        self._watch = watch
        self._seen: str | None = None            # the version key's value when a pull last got that version
        self._policy: Policy | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def current(self) -> Policy:
        return self._policy or EMPTY_POLICY

    @property
    def has_policy(self) -> bool:
        """False only for EMPTY_POLICY: no sidecar answer yet and no catalogue file."""
        return self.current().source != "none"

    def _read_version(self) -> str | None:
        if self._version_reader is None:
            return None
        try:
            return self._version_reader()
        except Exception:  # noqa: BLE001 - the reader should not raise; if it does, "unknown"
            return None

    def refresh(self) -> bool:
        """One pull. True if the sidecar answered (a policy, or module_off).

        Only a 200 or a 409 changes the policy. A 503, a timeout or a connection error keeps the current
        one (or the file, or nothing, on a cold start)."""
        with self._lock:
            seen = self._read_version()              # before the pull: a change during it is pulled again
            try:
                pol = policy_from_json(self._client.get_json(POLICY_PATH))
            except SidecarError as exc:
                if exc.status != _OFF_STATUS:
                    self._keep(exc.kind)
                    return False
                pol = policy_off()
            except PolicyError:
                self._keep("invalid_policy")
                return False
            if self._policy is None or self._policy.version != pol.version:
                logger.info("policy: version %s, %d apps", pol.version, len(pol.apps))
            self._policy = pol
            # Only a pull that got the version the key named marks it seen: each sidecar worker caches the policy
            # for 5 s, so a pull served by a worker still holding the older one must be pulled again on the next
            # watch tick, not left until the 60 s refresh. The module-off answer has no version to compare.
            if pol.source == "off" or pol.version == seen:
                self._seen = seen
            return True

    def _keep(self, kind: str) -> None:
        if self._policy is None:
            self._policy = self._fallback()
            logger.warning("policy: pull failed (%s); using %s policy", kind, self._policy.version)
        else:
            logger.warning("policy: pull failed (%s); keeping version %s", kind, self._policy.version)

    def _fallback(self) -> Policy:
        try:
            return policy_from_catalogue()
        except PolicyError as exc:
            logger.error("policy: catalogue file unreadable (%s); nothing is checked", exc)
            return EMPTY_POLICY

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """First pull now (blocking, at most the client timeout), then in a thread: every interval, when the
        version key changes, and every FIRST_RETRY_S while the policy does not come from the sidecar."""
        self.refresh()
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="ai-guard-policy", daemon=True)
            self._thread.start()

    def _version_changed(self) -> bool:
        v = self._read_version()
        return v is not None and v != self._seen

    def _loop(self) -> None:
        tick = max(min(self._watch, self._interval), 0.01)
        waited = 0.0
        while not self._stop.wait(tick):
            waited += tick
            try:
                period = self._interval if self.current().source == "sidecar" else min(self._interval, FIRST_RETRY_S)
                if waited >= period or self._version_changed():
                    self.refresh()
                    waited = 0.0
            except Exception as exc:  # noqa: BLE001 - the loop must survive anything
                logger.error("policy: refresh crashed (%s)", type(exc).__name__)

    def close(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
