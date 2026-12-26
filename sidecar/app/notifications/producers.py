"""Inbox producers for the rows the console bell shows (W8 review R1), run by the background sync.

Every row says what the appliance measured, with a link to the page that has the detail. The bell itself
never carries a file name, a destination, a person or a PC name (R2): those stay behind the linked page,
which runs its own role and licence gates.

- Data leak: files flagged by DLP in the last 24 hours (detect-and-flag, never "blocked"); only when the
  DLP module is on and licensed. Link: Data leaks.
- PC agent: enrolled PCs that have not checked in for N days. Link: Computers.
- Security: look-alike sites blocked by the policy check in the last 24 hours, counted in Redis by the
  classify path (``count_lookalike_block``). Link: Activity.

Each ``sync_*`` returns what it found, or ``None`` when it could not tell (the row is then left as is and
the summary lists the check as not checked).
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import UTC, datetime, timedelta

from .. import database
from . import inbox

logger = logging.getLogger(__name__)

DLP_KEY = "dlp:files_flagged"
DLP_NAME = "dlp.files_flagged"
DLP_WINDOW_HOURS = 24

AGENT_KEY = "agent:not_checked_in"
AGENT_NAME = "agent.not_checked_in"
AGENT_NOT_CHECKED_IN_DAYS = max(1, int(os.getenv("INBOX_AGENT_NOT_CHECKED_IN_DAYS", "3") or 3))

LOOKALIKE_KEY = "security:lookalike_blocked"
LOOKALIKE_NAME = "security.lookalike_blocked"
LOOKALIKE_WINDOW_HOURS = 24
_LOOKALIKE_REDIS_PREFIX = "swg:inbox:lookalike_blocks:"
_LOOKALIKE_BUCKET_TTL = (LOOKALIKE_WINDOW_HOURS + 2) * 3600


def _plural(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


async def _dlp_licensed() -> bool:
    from ..licensing.schema import Feature
    from ..licensing.store import resolve_license_context
    from ..modules import module_enabled

    if not module_enabled("dlp"):
        return False
    ctx = await resolve_license_context()
    return bool(ctx.has_feature(Feature.DLP_SCANNING))


async def sync_dlp_flags() -> int | None:
    """One row while DLP flagged files in the last 24 h. Count only: no file, destination or person."""
    from ..dlp.events_query import build_dlp_events_match

    if not await _dlp_licensed():
        await inbox.resolve(DLP_KEY)  # never a data leak row on a box without DLP
        return 0
    coll = database.dlp_events_collection
    if coll is None:
        return None
    since = datetime.now(UTC) - timedelta(hours=DLP_WINDOW_HOURS)
    n = int(await coll.count_documents(build_dlp_events_match(base={"timestamp": {"$gte": since}})))
    if n <= 0:
        await inbox.resolve(DLP_KEY)
        return 0
    await inbox.upsert_firing(
        DLP_KEY,
        source="dlp",
        name=DLP_NAME,
        severity="warning",
        summary=f"{n} {_plural(n, 'file', 'files')} flagged in the last {DLP_WINDOW_HOURS} hours (data leak).",
        labels={"count": str(n), "window_hours": str(DLP_WINDOW_HOURS)},
        link="/data-leaks",
    )
    return n


async def sync_agents_not_checked_in() -> int | None:
    """One row while enrolled (active) PCs have not checked in for N days. Count only, no PC names."""
    coll = database.authenticated_collection("pilot_endpoints")
    if coll is None:
        return None
    cutoff = datetime.now(UTC) - timedelta(days=AGENT_NOT_CHECKED_IN_DAYS)
    n = int(await coll.count_documents({"status": "active", "last_heartbeat": {"$lt": cutoff}}))
    if n <= 0:
        await inbox.resolve(AGENT_KEY)
        return 0
    days = AGENT_NOT_CHECKED_IN_DAYS
    await inbox.upsert_firing(
        AGENT_KEY,
        source="agent",
        name=AGENT_NAME,
        severity="warning",
        summary=f"{n} {_plural(n, 'PC has', 'PCs have')} not checked in for {days} days or more.",
        labels={"count": str(n), "days": str(days)},
        link="/computers",
    )
    return n


def _hour_bucket(ts: float | None = None) -> int:
    return int((ts if ts is not None else time.time()) // 3600)


async def count_lookalike_block() -> None:
    """Classify path (background task): one more look-alike block in this hour's Redis bucket."""
    from ..redis_call import redis_call_or_none

    r = database.redis_client
    if r is None:
        return
    key = f"{_LOOKALIKE_REDIS_PREFIX}{_hour_bucket()}"
    try:
        if await redis_call_or_none(r.incr, key) is not None:
            await redis_call_or_none(r.expire, key, _LOOKALIKE_BUCKET_TTL)
    except Exception:  # noqa: BLE001 - a counter must never fail a classify
        logger.debug("look-alike block counter not written", exc_info=True)


async def sync_lookalike_blocks() -> int | None:
    """One info row while look-alike sites were blocked in the last 24 h (Redis down: unknown, row kept)."""
    from ..redis_call import redis_call_or_none

    r = database.redis_client
    if r is None:
        return None
    now = _hour_bucket()
    keys = [f"{_LOOKALIKE_REDIS_PREFIX}{h}" for h in range(now - LOOKALIKE_WINDOW_HOURS + 1, now + 1)]
    raw = await redis_call_or_none(r.mget, keys)
    if raw is None:
        return None
    n = 0
    for v in raw:
        try:
            n += int(v) if v is not None else 0
        except (TypeError, ValueError):
            continue
    if n <= 0:
        await inbox.resolve(LOOKALIKE_KEY)
        return 0
    await inbox.upsert_firing(
        LOOKALIKE_KEY,
        source="policy",
        name=LOOKALIKE_NAME,
        severity="info",
        summary=(
            f"Look-alike sites (fake brand names) were blocked {n} {_plural(n, 'time', 'times')} "
            f"in the last {LOOKALIKE_WINDOW_HOURS} hours."
        ),
        labels={"count": str(n), "window_hours": str(LOOKALIKE_WINDOW_HOURS)},
        link="/activity",
    )
    return n


# ---------- W9 rule 7 notices (RULINGS (CTO) W9 OPS READINESS PLAN; team/briefs/w9-rule7-notices.md) ----------
# Each sync opens its row while the state holds and resolves it when it clears, as the alert.chat_failing
# sync does (dispatch.py:626-633). The rows are category system (preferences.py), so the dispatcher mails
# them at once and posts them to chat. A change of state logs one stable line: ``<name> bell=open|resolved``.
_last_bell: dict[str, str] = {}


def _bell_changed(name: str, state: str, **fields: str) -> None:
    if _last_bell.get(name) == state:
        return
    _last_bell[name] = state
    if state == "open":
        logger.warning("%s bell=open %s", name, " ".join(f"{k}={v}" for k, v in fields.items()))
    else:
        logger.info("%s bell=%s", name, state)


# Part 1 (FINDING RBI-DOWN-NO-BELL, P1, RULING (P)). The key NotificationService gives the catalog event, so
# the row is the one GET /admin/notifications names; nothing else writes it (w9-bundle-shipped-triage.md,
# Correction 2). The probe is the Service status goblin_hop row's own (metrics_api
# _system_health_probe_goblin_hop, which calls rbi_engine.available()), bounded here: the hop client waits up
# to 30 s, and a probe that does not answer in time counts as down.
RBI_KEY = "evt:rbi.unavailable"
RBI_NAME = "rbi.unavailable"
RBI_PROBE_TIMEOUT_S = 10.0
# RULING 3 (CTO): a hold file that exists but cannot be read or used is an alarm, never silent.
RBI_HOLD_UNREADABLE_SUMMARY = "A safe browser hold was recorded but cannot be read."


def _hold_text(template: str, hold: dict[str, str]) -> str:
    """The hold-bell template (catalog.py), with the fields it takes since the hold-bell merge."""
    return template.format(since=hold["since"], admin_steps=hold["admin_steps"], support_steps=hold["support_steps"])


async def _goblin_hop_probe() -> tuple[bool, str]:
    from ..metrics_api import _system_health_probe_goblin_hop

    try:
        status, _ms, detail = await asyncio.wait_for(_system_health_probe_goblin_hop(), RBI_PROBE_TIMEOUT_S)
    except asyncio.TimeoutError:
        return False, "probe_timeout"
    return status == "healthy", str(detail)


async def sync_rbi_unavailable() -> str:
    """Open ``evt:rbi.unavailable`` while the goblin_hop probe fails, while a valid hold records a failed
    own stop (stop_failed, list_failed, project_unknown: the old Goblin may still run while the probe passes),
    or while a hold file exists but is unusable; resolve it otherwise, and where the RBI module is off.
    The hold-bell texts: a failed own stop, else a recorded hold beside a failing probe, else the catalog's."""
    from ..rbi.goblin_hold import STATE_ABSENT, STATE_CLEARED, STATE_UNUSABLE, goblin_hold_state, own_stop_failed
    from .catalog import (
        EVENT_CATALOG,
        RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY,
        RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY,
        render_summary,
    )

    if not inbox._module_present("rbi"):  # cannot tell counts as present: never hides an outage
        await inbox.resolve(RBI_KEY)
        _bell_changed(RBI_NAME, "resolved")
        return "off"
    hold_state, hold = goblin_hold_state()  # the hold-bell reader's answer, as is (its trust and step rules)
    if hold_state == STATE_CLEARED:
        hold_state = STATE_ABSENT  # the cleared marker: no hold, no alarm, no hold text
    ok, probe = await _goblin_hop_probe()
    labels = {"probe": probe, "hold": hold_state}
    if hold_state == STATE_UNUSABLE:  # RULING 3: a file that is there but not trusted or not a hold
        summary = RBI_HOLD_UNREADABLE_SUMMARY
    elif hold is not None and own_stop_failed(hold):
        labels["own_stop"] = hold["own_stop"]
        summary = _hold_text(RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY, hold)
    elif not ok:
        if await _rbi_hop_alert_tells_it():  # review P3: the alert row tells this outage (and its hold text)
            _bell_changed(RBI_NAME, "alert_row")
            return "alert_row"
        if hold is not None:
            summary = _hold_text(RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY, hold)
        else:
            summary = render_summary(RBI_NAME, {})
    else:
        await inbox.resolve(RBI_KEY)
        _bell_changed(RBI_NAME, "resolved")
        return "available"
    await inbox.upsert_firing(
        RBI_KEY,
        source="sidecar",
        name=RBI_NAME,
        severity=EVENT_CATALOG[RBI_NAME].default_severity.value,
        summary=summary,
        labels=labels,
    )
    _bell_changed(RBI_NAME, "open", probe=probe, hold=hold_state)
    return "unavailable"


# Review P3 (DOUBLE NOTIFY): the Alertmanager alert RbiHopUnreachable (failed RBI traffic,
# monitoring/prometheus/alert-rules.yml) and this row tell the same outage, under different keys, and both are
# category system. The one open first tells it; the other does not open meanwhile, so the outage is mailed and
# posted to chat once. Never silent: when Alertmanager clears its row while the probe fails, the next producer
# step (the same tick on the leader, inbox.sync_if_due) opens this one. The hold alarms (a failed own stop, an
# unusable file: RULING 3) are another text and take no part. After the last failed attempt the alert keeps
# firing for its 5 m window plus its 1 m ``for`` (and evaluation and sync time): a new alert row waits
# RBI_HOP_ALERT_TAIL after this row cleared, so a recovery is not mailed again as an outage.
RBI_HOP_ALERT = "RbiHopUnreachable"
RBI_HOP_ALERT_TAIL = timedelta(minutes=10)


def _rbi_plain_outage(row: dict) -> bool:
    labels = row.get("labels") or {}
    return labels.get("hold") != "unusable" and "own_stop" not in labels


# Fail open: a lookup that raises (Mongo error) answers False, so the row opens: a double is better than
# silence. Logged once per lookup until it works again.
_rbi_dedupe_failing: set[str] = set()


def _rbi_dedupe_failed(name: str) -> bool:
    if name not in _rbi_dedupe_failing:
        _rbi_dedupe_failing.add(name)
        logger.warning("rbi hop dedupe %s failed; the row opens (fail open)", name, exc_info=True)
    return False


async def _rbi_hop_alert_tells_it() -> bool:
    """True when an RbiHopUnreachable row is not resolved and this row is not open (an open one goes on)."""
    try:
        held = await _rbi_hop_alert_tells_it_lookup()
    except Exception:
        return _rbi_dedupe_failed("alert_lookup")
    _rbi_dedupe_failing.discard("alert_lookup")
    return held


async def rbi_hop_alert_held(key: str) -> bool:
    """For inbox.sync_alertmanager: True when the RbiHopUnreachable row ``key`` is not open and this row tells
    the outage (a failing probe, not a hold alarm), open or resolved less than RBI_HOP_ALERT_TAIL ago."""
    try:
        held = await _rbi_hop_alert_held_lookup(key)
    except Exception:
        return _rbi_dedupe_failed("evt_lookup")
    _rbi_dedupe_failing.discard("evt_lookup")
    return held


async def _rbi_hop_alert_tells_it_lookup() -> bool:
    coll = inbox._coll()
    if coll is None:
        return False
    own = await coll.find_one({"_id": RBI_KEY}, {"state": 1})
    if own is not None and own.get("state") != inbox.RESOLVED:
        return False
    alert = {"source": "alertmanager", "name": RBI_HOP_ALERT, "state": {"$ne": inbox.RESOLVED}}
    return await coll.find_one(alert, {"_id": 1}) is not None


async def _rbi_hop_alert_held_lookup(key: str) -> bool:
    coll = inbox._coll()
    if coll is None:
        return False
    row = await coll.find_one({"_id": key}, {"state": 1})
    if row is not None and row.get("state") != inbox.RESOLVED:
        return False  # already open: it goes on
    own = await coll.find_one({"_id": RBI_KEY}, {"state": 1, "labels": 1, "resolved_at": 1})
    if own is None or not _rbi_plain_outage(own):
        return False
    if own.get("state") != inbox.RESOLVED:
        return True
    resolved = own.get("resolved_at")
    if not isinstance(resolved, datetime):
        return False
    if resolved.tzinfo is None:
        resolved = resolved.replace(tzinfo=UTC)
    age = datetime.now(UTC) - resolved
    # A resolved_at ahead of now (the clock was stepped back) does not hold: it could hold for hours.
    return timedelta(0) <= age < RBI_HOP_ALERT_TAIL


# Part 2 (ops readiness row 4): the SIEM forwarder's circuit (workers/siem_forwarder.py _trip_circuit) holds
# events on the box while the destination does not take them. alert.chat_failing opens on the first failed
# post; a SIEM trip opens after the first batch fails its retries and closes on the first good half-open probe
# (30 s, then 60 s, 120 s ... SIEM_CIRCUIT_RETRY_*), so a receiver restart would ring it each time. Five
# minutes is three failed probes. The row never names the destination (last_error can).
SIEM_DELIVERY_KEY = "siem:delivery_failing"
SIEM_DELIVERY_NAME = "siem.delivery_failing"
SIEM_DELIVERY_FAILING_AFTER_S = 300


def _iso_utc(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        d = datetime.fromisoformat(value)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


async def sync_siem_delivery_failing() -> str | None:
    """Open ``siem:delivery_failing`` while export is on and the circuit has been open for over
    SIEM_DELIVERY_FAILING_AFTER_S (an open circuit without a readable start counts as long open); resolve it
    when the circuit is closed or export is off. ``None`` when Redis is not there (row left as it is)."""
    import json

    r = database.redis_client
    if r is None:
        return None
    raw = await r.get("swg:integrations:log_export")  # the config the forwarder writes (as sync_siem_export_path)
    cfg = json.loads(raw) if raw else {}
    if not isinstance(cfg, dict):
        raise ValueError("log export config is not an object")
    if not (cfg.get("enabled") and str(cfg.get("destination_type") or "none") in ("syslog", "webhook")):
        await inbox.resolve(SIEM_DELIVERY_KEY)
        _bell_changed(SIEM_DELIVERY_NAME, "resolved")
        return "off"
    if str(cfg.get("circuit_state") or "closed") != "open":
        await inbox.resolve(SIEM_DELIVERY_KEY)
        _bell_changed(SIEM_DELIVERY_NAME, "resolved")
        return "ok"
    opened = _iso_utc(cfg.get("circuit_opened_at"))
    open_s = None if opened is None else (datetime.now(UTC) - opened).total_seconds()
    if open_s is not None and open_s <= SIEM_DELIVERY_FAILING_AFTER_S:
        return "tripped"  # a short trip: an open row from before stays as it is
    minutes = "an unknown time" if open_s is None else f"{int(open_s // 60)} min"
    await inbox.upsert_firing(
        SIEM_DELIVERY_KEY,
        source="siem",
        name=SIEM_DELIVERY_NAME,
        severity="warning",
        summary=(
            f"The SIEM has not taken events for {minutes}: they are held on the appliance and sent "
            "when it answers again."
        ),
        labels={"open_seconds": "unknown" if open_s is None else str(int(open_s))},
    )
    _bell_changed(SIEM_DELIVERY_NAME, "open", open_seconds="unknown" if open_s is None else str(int(open_s)))
    return "failing"


# Part 3 (ops readiness row 7): metrics_push.push_status() gives each destination's delivery state from the
# sending agent (``failing``: no newer sample left for over STALE_AFTER_S). A destination that has never sent
# reads ``failing`` at once, so one added less than STALE_AFTER_S ago waits for its first sample (no bell on
# every add). The row never names a destination or its address.
METRICS_PUSH_KEY = "metrics:push_failing"
METRICS_PUSH_NAME = "metrics.push_failing"


def _new_and_never_sent(row: dict, now: datetime, grace_s: float) -> bool:
    created = row.get("created_at")
    if not isinstance(created, datetime) or (row.get("delivery") or {}).get("last_sent_at") is not None:
        return False
    created = created if created.tzinfo else created.replace(tzinfo=UTC)
    return (now - created).total_seconds() < grace_s


async def sync_metrics_push_failing() -> str | None:
    """Open ``metrics:push_failing`` while a destination is ``failing``; resolve it when none is (every one
    ``ok``, or the push stopped). ``None`` when the agent's metrics cannot be read (row left as it is)."""
    from ..metrics_push import STALE_AFTER_S, push_status

    status = await push_status()  # Mongo down raises: the leader checks show it as not answered
    rows = list(status.get("destinations") or [])
    now = datetime.now(UTC)
    states = [str((r.get("delivery") or {}).get("state")) for r in rows]
    states = [  # only a "failing" never-sent new destination waits; "unknown" stays unknown
        "first_sample_pending" if st == "failing" and _new_and_never_sent(r, now, STALE_AFTER_S) else st
        for r, st in zip(rows, states, strict=True)
    ]
    failing = states.count("failing")
    if failing:
        await inbox.upsert_firing(
            METRICS_PUSH_KEY,
            source="metrics_push",
            name=METRICS_PUSH_NAME,
            severity="warning",
            summary=(
                f"Metrics push is failing for {failing} of {len(rows)} destination(s): "
                f"no sample sent for over {int(STALE_AFTER_S)} s."
            ),
            labels={"failing": str(failing), "destinations": str(len(rows))},
        )
        _bell_changed(METRICS_PUSH_NAME, "open", failing=str(failing), destinations=str(len(rows)))
        return "failing"
    if "unknown" in states:
        logger.warning("metrics push: delivery cannot be told; the bell row is left as it is")
        return None
    await inbox.resolve(METRICS_PUSH_KEY)
    _bell_changed(METRICS_PUSH_NAME, "resolved")
    return "ok"
