"""Events and counters for the sidecar, and the heartbeat payload.

Every payload must validate against sidecar/app/ai_pack/internal_routes.py (Event, EventsIn,
CountersIn, HeartbeatIn); sidecar/tests/test_ai_guard_contract.py checks it. Prompt text is not
stored (spec §12.1): an event carries detector names and counts, and up to 5 masked excerpts
(Hit.masked: the match with ±30 characters of context, every detected value masked, ≤ 120
characters; a keyword hit shows the admin's phrase as written). Hit.value_id never leaves the
pipeline. An event carries keyword rule ids, never their phrases.

A leak-drill request (RequestMeta.drill, Plan 5 Task 9) is written with drill true like any other
event and never counted: the counters are usage (ai_usage_daily), and a drill is not.

An event is written for a block or a record, and for an allow that a preview rule or an exception
explains (writes_event): mode "preview" says what the preview rules would do (would), and the
sidecar stores it as risk_action "preview", out of Data leaks. rules_block / rules_record say what each
rule that hit would do on its own; the admin's keyword preview counts those, not would.

EventSink.add() never does I/O: it updates counters, queues the event and wakes the flusher
thread. flush() runs on that thread (every 2 s, or as soon as 50 events are queued) or when a
test calls it.
"""
from __future__ import annotations

import ipaddress
import logging
import string
import threading
import time
import uuid
from collections import deque
from typing import TYPE_CHECKING

from .sidecar_client import SidecarError, SidecarRejected

if TYPE_CHECKING:  # pragma: no cover
    from .model import Outcome, RequestMeta

logger = logging.getLogger(__name__)

EVENTS_PATH = "/internal/ai-guard/events"
COUNTERS_PATH = "/internal/ai-guard/counters"
HEARTBEAT_PATH = "/internal/ai-guard/heartbeat"

MAX_QUEUE = 1000
FLUSH_AT = 50
FLUSH_EVERY_S = 2.0
MAX_BATCH = 200              # the sidecar's EventsIn / CountersIn limit
MAX_COUNTER_KEYS = 2000
BACKOFF_FIRST_S = 1.0
BACKOFF_MAX_S = 60.0


class _PromCounter:
    """Minimal Prometheus counter (no new dependency): exposition via ``format_prometheus``."""

    def __init__(self, name: str, documentation: str) -> None:
        self._name = name
        self._documentation = documentation
        self._lock = threading.Lock()
        self._value = 0.0

    def inc(self, amount: float = 1.0) -> None:
        with self._lock:
            self._value += float(amount)

    def get(self) -> float:
        with self._lock:
            return self._value

    def format_prometheus(self) -> str:
        with self._lock:
            value = self._value
        return (
            f"# HELP {self._name} {self._documentation}\n"
            f"# TYPE {self._name} counter\n"
            f"{self._name} {value}\n"
        )


# F-138: batches the sidecar refused with 4xx (not retried).
EVENTS_REFUSED_TOTAL = _PromCounter(
    "ai_guard_events_refused_total",
    "AI Guard event batches refused by the sidecar (HTTP 4xx); dropped, not retried",
)
ai_guard_events_refused_total = EVENTS_REFUSED_TOTAL  # alias for scrapers / tests

COUNTER_FIELDS = ("checked", "blocked", "recorded", "cannot_check", "upload_unchecked")
# Until Task 10's self-check runs, the heartbeat says isolation was not checked.
NOT_CHECKED = {"ok": False, "checked_at": 0.0, "failures": ["not_checked"]}

# The sidecar's patterns, checked without a regex engine (no stdlib re in the guard; no re2 here).
_LOWER_DIGITS = frozenset(string.ascii_lowercase + string.digits)
_ID_CHARS = _LOWER_DIGITS | {"_"}                  # ^[a-z0-9_]{1,64}$
_VERSION_CHARS = _LOWER_DIGITS | set("_.-")        # ^[a-z0-9_.-]{1,64}$
_HOST_CHARS = _LOWER_DIGITS | set(".-")            # ^[a-z0-9.-]{1,253}$
_CLASSES = ("chat", "api", "coding", "mcp")
_LEVELS = ("universal", "raw", "none")
# Same order as decide._REASON_ORDER (decide imports re2; this module must not).
_REASON_ORDER = ("secret_key", "password", "card_number", "bank_account", "national_id", "custom_rule",
                 "classification", "business_id")
_HEX = frozenset("0123456789abcdef")
MAX_RULES = 16                     # the sidecar's Event.rules limit
_IDENTITY_LIMITS = {"hostname": 255, "os_user": 255, "device_id": 128}
MAX_SAMPLES = 5
MAX_DETECTORS = 32


# ------------------------------------------------------------------ fields

def _matches(v, chars: frozenset, max_len: int) -> bool:
    return isinstance(v, str) and 1 <= len(v) <= max_len and set(v) <= chars


def is_id(v) -> bool:
    return _matches(v, _ID_CHARS, 64)


def _is_ref(v, prefix: str) -> bool:
    """^<prefix>_[0-9a-f]{8}$, the sidecar's pattern for keyword rule (kw) and exception (ex) ids."""
    return isinstance(v, str) and len(v) == 11 and v.startswith(prefix + "_") and set(v[3:]) <= _HEX


def writes_event(outcome) -> bool:
    """A block or a record, or an allow that a preview rule or an exception explains."""
    d = outcome.decision
    return d.action in ("block", "record") or d.mode == "preview" or d.exception is not None


def app_label(app_id) -> str:
    if app_id is None:
        return "untagged"
    return app_id if is_id(app_id) else "unknown"


def dest_host_of(authority) -> str:
    """:authority -> lower case, no port, one trailing dot removed; "unknown-host" if not a plain name."""
    h = (authority or "").strip().lower() if isinstance(authority, str) else ""
    if h.startswith("["):                     # IPv6 literal
        return "unknown-host"
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    if h.endswith("."):
        h = h[:-1]
    return h if _matches(h, _HOST_CHARS, 253) else "unknown-host"


def client_ip_of(raw) -> str:
    if isinstance(raw, str) and raw.strip():
        try:
            ip = str(ipaddress.ip_address(raw.strip()))
            if len(ip) <= 64:
                return ip
        except ValueError:
            pass
    return "0.0.0.0"


def _identity(identity, ip_ok: bool) -> dict:
    out = {"source": "ip", "hostname": "", "os_user": "", "device_id": ""}
    if not ip_ok or not isinstance(identity, dict) or identity.get("source") != "agent":
        return out
    out["source"] = "agent"
    for k, n in _IDENTITY_LIMITS.items():
        v = identity.get(k)
        out[k] = (v if isinstance(v, str) else "")[:n]
    return out


def _reason(outcome) -> str:
    r = outcome.decision.reason
    if is_id(r):
        return r
    found = {h.reason for h in outcome.hits}
    for cand in _REASON_ORDER:
        if cand in found:
            return cand
    for cand in sorted(found):
        if is_id(cand):
            return cand
    return "recorded"


def _detectors(hits, capped=frozenset()) -> list[dict]:
    """One row per detector. capped (Outcome.capped): a detector past 50 near_certain hits in a text, its count
    being the hits built (at most 50 per text); for "keyword", preview collection stopped (past 20,000 preview
    hits in a text, or the preview time reserve), so its count and the preview counts are a lower bound."""
    rows: dict[str, dict] = {}
    for h in hits:
        if not is_id(h.detector):
            continue
        row = rows.setdefault(h.detector, {"type": h.detector, "certainty": "likely", "count": 0,
                                           "capped": h.detector in capped})
        row["count"] += 1
        if h.certainty == "near_certain":
            row["certainty"] = "near_certain"
    return list(rows.values())[:MAX_DETECTORS]


def _samples(hits) -> list[str]:
    out: list[str] = []
    ordered = [h for h in hits if h.certainty == "near_certain"] + [h for h in hits if h.certainty != "near_certain"]
    for h in ordered:
        s = h.masked[:120] if isinstance(h.masked, str) else ""
        if s and s not in out:
            out.append(s)
        if len(out) == MAX_SAMPLES:
            break
    return out


def build_event(meta: RequestMeta, outcome: Outcome, identity: dict | None = None) -> dict:
    """One event for the sidecar's Event model. Built field by field: never asdict(Hit)."""
    ip = client_ip_of(meta.client_ip)
    rv = outcome.reader_version
    d = outcome.decision
    rules = [r for r in d.rules if _is_ref(r, "kw")][:MAX_RULES]
    sent = set(rules)
    return {
        "id": str(uuid.uuid4()),
        "ts": time.time(),
        "app": app_label(meta.app_id),
        "app_class": outcome.app_class if outcome.app_class in _CLASSES else "chat",
        "level": outcome.level if outcome.level in _LEVELS else "none",
        "client_ip": ip,
        "identity": _identity(identity, ip != "0.0.0.0"),
        "decision": d.action,
        "mode": "preview" if d.mode == "preview" else "enforce",
        "would": d.would if d.would in ("block", "record") else None,
        "rules": rules,
        "rules_block": [r for r in d.rules_block if r in sent],      # each rule's own outcome: the preview counts
        "rules_record": [r for r in d.rules_record if r in sent],
        "exception": d.exception if _is_ref(d.exception, "ex") else None,
        "drill": meta.drill is True,       # a leak drill (Plan 5 Task 9): chain only, never Data leaks
        "reason": _reason(outcome),
        "detectors": _detectors(outcome.hits, outcome.capped),
        "masked_samples": _samples(outcome.hits),
        "reader_version": rv if _matches(rv, _VERSION_CHARS, 64) else "none",
        "latency_ms": float(min(max(outcome.latency_ms, 0), 600_000)),
        "dest_host": dest_host_of(meta.authority),
        "content_length": int(min(max(outcome.content_length, 0), 2**40)),
    }


def heartbeat_payload(workers: int, policy_version: str, isolation: dict | None = None, *, serving: int) -> dict:
    """``serving``: how many worker sockets answered the health check (0..64)."""
    iso = isolation if isolation is not None else NOT_CHECKED
    return {"workers": int(workers), "serving": min(max(int(serving), 0), 64), "policy_version": str(policy_version)[:64],
            "isolation": {"ok": bool(iso["ok"]), "checked_at": float(iso["checked_at"]),
                          "failures": [str(f)[:256] for f in iso["failures"]][:32]}}


def _utc_day() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


# ------------------------------------------------------------------ the sink

class EventSink:
    def __init__(self, client=None, *, max_queue: int = MAX_QUEUE, flush_at: int = FLUSH_AT,
                 flush_every: float = FLUSH_EVERY_S):
        self._client = client
        self._max = max_queue
        self._flush_at = flush_at
        self._flush_every = flush_every
        self._q: deque[dict] = deque()
        self._counts: dict[tuple[str, str], dict[str, int]] = {}
        self._lock = threading.Lock()          # queue and counters
        self._flush_lock = threading.Lock()    # one flush at a time
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._retry_at = 0.0
        self.retry_delay = 0.0
        self.dropped = 0                       # events dropped because the queue was full
        self.rejected = 0                      # events the sidecar refused with a 4xx (not retried)
        self.counters_rejected = 0             # counter rows the sidecar refused with a 4xx
        self.counters_dropped = 0              # counter increments with no room for a new (day, app) key
        self.sent = 0

    # -- request path (no I/O)

    def add(self, meta: RequestMeta, outcome: Outcome, identity: dict | None = None) -> None:
        if not meta.drill:                 # a leak drill is not usage: its event is written, nothing is counted
            self._count_outcome(meta, outcome)
        if not writes_event(outcome):
            return
        ev = build_event(meta, outcome, identity)
        with self._lock:
            self._push([ev])
            n = len(self._q)
        if n >= self._flush_at:
            self._wake.set()

    def _count_outcome(self, meta: RequestMeta, outcome: Outcome) -> None:
        app = app_label(meta.app_id)
        action = outcome.decision.action
        if outcome.checked:
            self.count(app, "checked")
        if action == "block":
            self.count(app, "blocked")
        elif action == "record":
            self.count(app, "recorded")
        if outcome.decision.reason == "cannot_check":
            self.count(app, "cannot_check")
        if outcome.uploads_skipped:
            self.count(app, "upload_unchecked", outcome.uploads_skipped)

    def count(self, app: str, field: str, n: int = 1) -> None:
        if field not in COUNTER_FIELDS:
            raise ValueError(f"unknown counter {field!r}")
        key = (_utc_day(), app_label(app))
        with self._lock:
            row = self._counts.get(key)
            if row is None:
                if len(self._counts) >= MAX_COUNTER_KEYS:
                    self.counters_dropped += n
                    return
                row = self._counts[key] = dict.fromkeys(COUNTER_FIELDS, 0)
            row[field] += n

    def _push(self, events: list[dict], front: bool = False) -> None:
        """Caller holds the lock. Keeps at most max_queue events; the oldest go first."""
        if front:
            self._q.extendleft(reversed(events))
        else:
            self._q.extend(events)
        while len(self._q) > self._max:
            self._q.popleft()
            self.dropped += 1

    @property
    def queued(self) -> int:
        with self._lock:
            return len(self._q)

    # -- flusher

    def flush(self) -> None:
        """Send queued events and counters. 4xx: the batch is dropped and counted. 5xx/network: kept,
        and the flusher thread waits retry_delay (1 s doubling to 60 s) before the next try."""
        if self._client is None:
            return
        with self._flush_lock:
            events_ok = self._flush_events()
            counters_ok = self._flush_counters()
            if events_ok and counters_ok:
                self.retry_delay = 0.0
            else:
                self.retry_delay = min(BACKOFF_MAX_S, self.retry_delay * 2 or BACKOFF_FIRST_S)
                self._retry_at = time.monotonic() + self.retry_delay

    def _flush_events(self) -> bool:
        while True:
            with self._lock:
                batch = [self._q.popleft() for _ in range(min(MAX_BATCH, len(self._q)))]
            if not batch:
                return True
            try:
                self._client.post_json(EVENTS_PATH, {"events": batch})
            except SidecarRejected as exc:
                self.rejected += len(batch)
                EVENTS_REFUSED_TOTAL.inc(len(batch))
                logger.error(
                    "events: %d refused by the sidecar (%s), dropped (ai_guard_events_refused_total+=%d)",
                    len(batch),
                    exc.kind,
                    len(batch),
                )
                continue
            except Exception as exc:  # noqa: BLE001 - 5xx, network, anything: keep and retry later
                with self._lock:
                    self._push(batch, front=True)
                kind = exc.kind if isinstance(exc, SidecarError) else type(exc).__name__
                logger.warning("events: post failed (%s), %d kept", kind, len(batch))
                return False
            self.sent += len(batch)

    def _flush_counters(self) -> bool:
        with self._lock:
            counts, self._counts = self._counts, {}
        if not counts:
            return True
        by_day: dict[str, list[dict]] = {}
        for (day, app), row in counts.items():
            by_day.setdefault(day, []).append({"app": app, **row})
        failed: list[tuple[str, dict]] = []
        for day, rows in sorted(by_day.items()):
            for i in range(0, len(rows), MAX_BATCH):
                chunk = rows[i:i + MAX_BATCH]
                try:
                    self._client.post_json(COUNTERS_PATH, {"day": day, "counts": chunk})
                except SidecarRejected as exc:
                    self.counters_rejected += len(chunk)
                    logger.error("counters: %d rows refused by the sidecar (%s), dropped", len(chunk), exc.kind)
                except Exception as exc:  # noqa: BLE001
                    failed += [(day, r) for r in chunk]
                    kind = exc.kind if isinstance(exc, SidecarError) else type(exc).__name__
                    logger.warning("counters: post failed (%s), %d rows kept", kind, len(chunk))
        if not failed:
            return True
        with self._lock:                      # merge back what was not sent
            for day, r in failed:
                key = (day, r["app"])
                row = self._counts.get(key)
                if row is None:
                    row = self._counts[key] = dict.fromkeys(COUNTER_FIELDS, 0)
                for f in COUNTER_FIELDS:
                    row[f] += r[f]
        return False

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="ai-guard-events", daemon=True)
            self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            wait = self._retry_at - time.monotonic()
            if wait > 0:                       # backing off: ignore wake-ups, retry at the retry time
                if self._stop.wait(wait):
                    break
            else:
                self._wake.wait(self._flush_every)
                if self._stop.is_set():
                    break
            self._wake.clear()
            try:
                self.flush()
            except Exception as exc:  # noqa: BLE001 - the flusher must survive anything
                logger.error("events: flush crashed (%s)", type(exc).__name__)

    def close(self, timeout: float = 5.0) -> None:
        """Stop the thread, then one last try to send what is queued (bounded by the client timeout)."""
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None
            try:
                self.flush()
            except Exception as exc:  # noqa: BLE001
                logger.error("events: final flush crashed (%s)", type(exc).__name__)
