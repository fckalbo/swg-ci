"""Build atomic edge-policy snapshot files from Redis whitelist/blocklist sets."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from ..util.timezone import parse_iso_utc, utc_now
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from prometheus_client import Counter, Gauge

from .. import config, database
from ..async_runtime import create_tracked_task, run_blocking
from ..auth import get_tenant_key
from ..licensing.guard import feature_entitled, get_license_context
from ..licensing.schema import Feature
from ..redis_call import redis_call, redis_call_or_none
from ..rule_expiry import (
    KINDS,
    UNPARSEABLE_END,
    RuleExpiryUnreadable,
    _first_unparseable_warning,
    is_no_end_text,
)
from . import bundle_trim, scoped_set, suffix_table, wasm_bundle
from .content_hash import compute_policy_content_hash
from .version_rule import publish_new_version
from .suffix_compiler import (
    CDN_CLASS_TENANT,
    VERDICT_ALLOW,
    compile_l1_wasm_payload,
    compile_suffix_rules,
    is_valid_suffix_rule,
    merge_suffix_rules,
    normalize_suffix,
)
from .suffix_rules import load_tenant_wildcard_bases, static_suffix_rules
from .wasm_bundle import renew_classify_jwt_in_wasm_plugin_config, write_wasm_plugin_config
from .wasm_envoy_patch import apply_wasm_plugin_envoy_patch, listeners_carry_classify_jwt_of

logger = logging.getLogger(__name__)

# livemax: under Gunicorn PROMETHEUS_MULTIPROC_DIR, drop dead-worker series so a
# stale high lag/age from a crashed pid cannot keep EdgePolicyChangeLag /
# EdgePolicySnapshotStale firing after the live leader has covered (matches
# amastan_* module gauges in metrics_api; mostrecent would also drop dead files
# but livemax is the sidecar convention for "current max across live workers").
swg_edge_snapshot_age_seconds = Gauge(
    "swg_edge_snapshot_age_seconds",
    "Age of current edge policy snapshot in seconds",
    multiprocess_mode="livemax",
)

swg_edge_snapshot_change_lag_seconds = Gauge(
    "swg_edge_snapshot_change_lag_seconds",
    "Seconds since the oldest list/override change not yet covered by an edge snapshot build",
    multiprocess_mode="livemax",
)

# W3-X r4: counting skipped publishes when swg:rule_expiry cannot be read.
swg_edge_rule_expiry_unreadable_total = Counter(
    "swg_edge_rule_expiry_unreadable_total",
    "Edge snapshot builds skipped because swg:rule_expiry could not be read",
)
# W11 s07a round 3: stored end times that are there but do not parse. Not a skip: an allow or wildcard on one is left
# out of the bundle, a block or override stays, and the build publishes.
swg_edge_rule_expiry_unparseable_total = Counter(
    "swg_edge_rule_expiry_unparseable_total",
    "Stored end times (swg:rule_expiry) the edge snapshot builder read that do not parse, by kind",
    ["kind"],
)

# W11-S05: skipped publishes when the scoped-host set cannot be read or carried (scoped_set.py).
swg_edge_scoped_set_unreadable_total = Counter(
    "swg_edge_scoped_set_unreadable_total",
    "Edge snapshot builds skipped because the scoped-host set could not be read or carried",
)

# W11-S05 round 2 (F5): the bundle the filter reads, against its fetch limit (wasm_bundle.MAX_BUNDLE_FETCH_BODY).
swg_edge_bundle_bytes = Gauge(
    "swg_edge_bundle_bytes",
    "Bytes of the last built edge policy bundle as the Wasm filter fetches it (envelope reserve included)",
    multiprocess_mode="livemax",
)
swg_edge_bundle_over_limit_total = Counter(
    "swg_edge_bundle_over_limit_total",
    "Edge snapshot builds not published because the bundle was over the Wasm filter's fetch limit",
)
# W11 s05b: allow entries left out of a bundle so it fits that limit (bundle_trim.py). Blocks are never left out.
swg_edge_bundle_trimmed_total = Counter(
    "swg_edge_bundle_trimmed_total",
    "Edge snapshot builds published with allow entries left out to fit the Wasm filter's fetch limit",
)
swg_edge_bundle_trimmed_allows = Gauge(
    "swg_edge_bundle_trimmed_allows",
    "Allow entries left out of the published edge policy bundle (0: every allow entry is in it)",
    multiprocess_mode="livemax",
)

# Short retry when expiry meta is unreadable during the expiry-driven waiter
# (same ceiling order as hooks.LOCK_RETRY_MAX_SECONDS; no hooks import).
_EXPIRY_META_RETRY_SECONDS = 2.0

_rebuild_lock = asyncio.Lock()
_last_version: int = 0
_SNAPSHOT_BUILD_LOCK_PREFIX = "swg:edge_snapshot:build:"
# Sized with the waiter's backoff ceiling (``hooks.LOCK_RETRY_MAX_SECONDS``) against a full
# build (6.7-7.3 s on the appliance, attempt 11): a change accepted right after a holder dies
# is covered within lock TTL 5 + backoff 2 + build 7.3 = 14.3 s, under the 15 s promise
# (W2-PF28 / N24; the 10 s TTL gave 17.5-20.7 s). The live holder renews every second, so a
# 7 s build keeps its lock with 4 s of slack for a stalled event loop.
_SNAPSHOT_BUILD_LOCK_TTL_SECONDS = 5
_SNAPSHOT_BUILD_LOCK_RENEW_SECONDS = 1
_PENDING_CHANGE_PREFIX = "swg:edge_snapshot:pending_change:"
# Per-change times for the lag gauge (W2-PF28 / N25): sorted set, member = change number,
# score = when it was noted. Entries at or below ``covered`` are pruned on read.
_CHANGE_TIMES_PREFIX = "swg:edge_snapshot:change_times:"
# Cap on per-tenant change times (W2-PF28 review P4): keep the oldest uncovered and the
# newest; drop covered members first when bounding so lag is not understated.
_CHANGE_TIMES_MAX = 4096
# Cluster-wide "covering build in progress" (W2-PF28 review P3): TTL never longer than the
# build lock, so a dead waiter cannot suppress builds after the marker expires.
_COVERING_PREFIX = "swg:edge_snapshot:covering:"
# This process's oldest uncovered change time (noted here or last read from Redis), so the
# lag gauge keeps ageing while Redis cannot be read instead of holding a stale low value.
_lag_oldest_uncovered: dict[str, float | None] = {}
# First time this process saw covered < change number while Redis had no change_times row
# (and no pending-min stamp): ages lag honestly after a zadd failure / emptied set.
_lag_first_seen_behind: dict[str, float] = {}
_snapshot_lock_holders: dict[str, str] = {}
# Process-local covering claim (tests / no Redis); expiry is monotonic seconds.
_covering_local_holders: dict[str, str] = {}
_covering_local_expiry: dict[str, float] = {}
_covering_local_lock = asyncio.Lock()

_SNAPSHOT_RELEASE_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('del', KEYS[1])
else
  return 0
end
"""

_SNAPSHOT_RENEW_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('expire', KEYS[1], tonumber(ARGV[2]))
else
  return 0
end
"""

# Confirm the holder still owns the lock before publishing live pointers (F-331 / dual writers).
_SNAPSHOT_HOLD_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return 1
else
  return 0
end
"""

# Oldest uncovered change time: keep the minimum under concurrent notes (review P3).
_PENDING_MIN_LUA = """
local cur = redis.call('get', KEYS[1])
local now = tonumber(ARGV[1])
if (not cur) or (tonumber(cur) > now) then
  redis.call('set', KEYS[1], ARGV[1])
  return 1
end
return 0
"""

# Covered watermark: raise only (atomic max). Never lower.
_COVERED_MAX_LUA = """
local cur = redis.call('get', KEYS[1])
local n = tonumber(ARGV[1])
if (not cur) or (tonumber(cur) < n) then
  redis.call('set', KEYS[1], ARGV[1])
  return n
end
return tonumber(cur)
"""

_VERSION_COUNTER_PREFIX = "swg:edge_policy:version:"
_COVERED_PREFIX = "swg:edge_snapshot:covered:"

# W3-X r3: edge snapshot drops expired exceptions at build time; a per-tenant timer
# rebuilds when the earliest expires_at passes (independent of the leader sweep).
EDGE_EXPIRY_REBUILD_BOUND = (
    "≤ one edge snapshot build after earliest expires_at "
    "(timer armed by snapshot_builder; independent of sweep)"
)
_expiry_rebuild_tasks: dict[str, asyncio.Task] = {}


def _update_snapshot_age_from_manifest(manifest: dict[str, Any]) -> None:
    built_at = manifest.get("built_at")
    if not built_at:
        return
    try:
        ts = parse_iso_utc(str(built_at))
        if ts is None:
            return
        age = (utc_now() - ts).total_seconds()
        swg_edge_snapshot_age_seconds.set(max(0.0, age))
    except Exception as exc:
        logger.warning("Could not update swg_edge_snapshot_age_seconds: %s", exc)


def refresh_snapshot_age_metric() -> None:
    """Set age gauge from on-disk current.json when present."""
    status = read_snapshot_status()
    if status.get("ready"):
        _update_snapshot_age_from_manifest(status)


def _pending_change_key(tenant_id: str) -> str:
    tid = (tenant_id or "global").strip() or "global"
    return f"{_PENDING_CHANGE_PREFIX}{tid}"


def _covered_key(tenant_id: str) -> str:
    tid = (tenant_id or "global").strip() or "global"
    return f"{_COVERED_PREFIX}{tid}"


def _change_times_key(tenant_id: str) -> str:
    tid = (tenant_id or "global").strip() or "global"
    return f"{_CHANGE_TIMES_PREFIX}{tid}"


def _covering_key(tenant_id: str) -> str:
    tid = (tenant_id or "global").strip() or "global"
    return f"{_COVERING_PREFIX}{tid}"


def _covering_ttl_seconds() -> int:
    return max(1, int(_SNAPSHOT_BUILD_LOCK_TTL_SECONDS))


def _redis_text(raw: Any) -> str:
    return raw.decode() if isinstance(raw, (bytes, bytearray)) else str(raw)


def _remember_uncovered(tenant_id: str, noted_at: float) -> None:
    known = _lag_oldest_uncovered.get(tenant_id)
    if known is None or noted_at < known:
        _lag_oldest_uncovered[tenant_id] = noted_at


def _pending_since_path(tenant_id: str) -> Path:
    """Disk marker for the oldest uncovered change (survives Redis outage + demotion)."""
    return _tenant_policy_dir(tenant_id) / ".pending_since.json"


def _read_disk_pending_since(tenant_id: str) -> float | None:
    path = _pending_since_path(tenant_id)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return float(raw["oldest_ts"])
    except FileNotFoundError:
        return None
    except Exception:
        logger.debug("Could not read pending-since marker tenant=%s", tenant_id, exc_info=True)
        return None


def _write_disk_pending_since(tenant_id: str, oldest_ts: float) -> None:
    """Atomically persist ``oldest_ts``; never raise into callers (read-only dirs)."""
    try:
        _write_json_atomic(_pending_since_path(tenant_id), {"oldest_ts": float(oldest_ts)})
    except Exception:
        logger.debug(
            "Could not write pending-since marker tenant=%s",
            tenant_id,
            exc_info=True,
        )


def _persist_disk_pending_since_min(tenant_id: str, noted_at: float) -> None:
    """Keep the earliest pending timestamp on disk (a later change must not reset the clock)."""
    existing = _read_disk_pending_since(tenant_id)
    oldest = noted_at if existing is None else min(existing, noted_at)
    _write_disk_pending_since(tenant_id, oldest)


def _unlink_disk_pending_since(tenant_id: str) -> None:
    try:
        _pending_since_path(tenant_id).unlink(missing_ok=True)
    except TypeError:
        # Python < 3.8 style (not expected); ignore missing.
        try:
            _pending_since_path(tenant_id).unlink()
        except FileNotFoundError:
            pass
    except Exception:
        logger.debug("Could not unlink pending-since marker tenant=%s", tenant_id, exc_info=True)


async def record_change_time(tenant_id: str, change_number: Any, noted_at: float) -> bool:
    """Record ``noted_at`` for ``change_number`` in the lag sorted set.

    Non-numeric members are ignored at write (W2-PF28 review P4). Returns True when Redis
    accepted the write path (NX add or already present).
    """
    if database.redis_client is None:
        return False
    # Booleans are ints in Python; refuse them. Only plain non-negative integers.
    if isinstance(change_number, bool):
        return False
    if isinstance(change_number, int):
        if change_number < 0:
            return False
        number = change_number
    else:
        try:
            text = _redis_text(change_number).strip()
        except (TypeError, ValueError, UnicodeDecodeError):
            return False
        if not text.isdigit():
            return False
        number = int(text)
    tid = (tenant_id or "global").strip() or "global"
    times_key = _change_times_key(tid)
    try:
        await redis_call(
            database.redis_client.zadd, times_key, {str(number): float(noted_at)}, nx=True
        )
        await _bound_change_times(tid, times_key)
        return True
    except Exception:
        logger.warning("Could not record edge policy change time tenant=%s", tid, exc_info=True)
        return False


async def _bound_change_times(tenant_id: str, times_key: str) -> None:
    """Drop covered (and non-numeric) members first; then cap at ``_CHANGE_TIMES_MAX``."""
    if database.redis_client is None:
        return
    try:
        raw_covered = await redis_call(database.redis_client.get, _covered_key(tenant_id))
        entries = await redis_call(database.redis_client.zrange, times_key, 0, -1, withscores=True)
    except Exception:
        # Fall back to the legacy rank trim if we cannot read covered.
        try:
            await redis_call(database.redis_client.zremrangebyrank, times_key, 1, -_CHANGE_TIMES_MAX)
        except Exception:
            logger.warning("Could not bound edge policy change times tenant=%s", tenant_id, exc_info=True)
        return
    covered: int | None = None
    if raw_covered is not None:
        try:
            covered = int(_redis_text(raw_covered))
        except (TypeError, ValueError, UnicodeDecodeError):
            covered = None
    drop: list[Any] = []
    uncovered: list[tuple[Any, float]] = []
    for member, score in entries or []:
        try:
            number = int(_redis_text(member))
        except (TypeError, ValueError, UnicodeDecodeError):
            drop.append(member)
            continue
        if covered is not None and number <= covered:
            drop.append(member)
            continue
        uncovered.append((member, float(score)))
    if len(uncovered) >= _CHANGE_TIMES_MAX:
        # Keep the oldest uncovered and the newest; drop the middle.
        uncovered.sort(key=lambda item: (item[1], str(item[0])))
        keep = {uncovered[0][0], *(m for m, _ in uncovered[-(_CHANGE_TIMES_MAX - 1) :])}
        for member, _ in uncovered:
            if member not in keep:
                drop.append(member)
    if drop:
        try:
            await redis_call(database.redis_client.zrem, times_key, *drop)
        except Exception:
            logger.warning("Could not prune edge policy change times tenant=%s", tenant_id, exc_info=True)


def _purge_local_covering(tenant_id: str) -> None:
    exp = _covering_local_expiry.get(tenant_id)
    if exp is not None and time.monotonic() >= exp:
        _covering_local_holders.pop(tenant_id, None)
        _covering_local_expiry.pop(tenant_id, None)


async def covering_build_in_progress(tenant_id: str = "global") -> bool:
    """True when a short-lived covering-build marker is present (Redis or local)."""
    tid = (tenant_id or "global").strip() or "global"
    async with _covering_local_lock:
        _purge_local_covering(tid)
        if tid in _covering_local_holders:
            return True
    if database.redis_client is None:
        return False
    try:
        raw = await redis_call(database.redis_client.get, _covering_key(tid))
    except Exception:
        return False
    return raw is not None


async def try_claim_covering_build(tenant_id: str = "global") -> bool:
    """Claim the covering-build marker (NX, TTL ≤ build-lock TTL)."""
    tid = (tenant_id or "global").strip() or "global"
    holder = f"{database.background_leader_value or 'sidecar'}:{os.getpid()}:{time.time_ns()}"
    ttl = _covering_ttl_seconds()
    if database.redis_client is not None:
        try:
            acquired = await redis_call(
                database.redis_client.set,
                _covering_key(tid),
                holder,
                nx=True,
                ex=ttl,
            )
            if acquired:
                async with _covering_local_lock:
                    _covering_local_holders[tid] = holder
                    _covering_local_expiry[tid] = time.monotonic() + float(ttl)
            return bool(acquired)
        except Exception:
            logger.warning("Could not claim edge covering marker tenant=%s", tid, exc_info=True)
            return False
    async with _covering_local_lock:
        _purge_local_covering(tid)
        if tid in _covering_local_holders:
            return False
        _covering_local_holders[tid] = holder
        _covering_local_expiry[tid] = time.monotonic() + float(ttl)
        return True


async def renew_covering_build(tenant_id: str = "global") -> bool:
    """Refresh the covering marker TTL while this waiter still drives builds.

    Compare-and-expire only (same pattern as the snapshot build-lock renew): never
    overwrite another holder's marker (W2-PF28 r4 review P4).
    """
    tid = (tenant_id or "global").strip() or "global"
    ttl = _covering_ttl_seconds()
    async with _covering_local_lock:
        holder = _covering_local_holders.get(tid)
        if holder is None:
            return False
        _covering_local_expiry[tid] = time.monotonic() + float(ttl)
    if database.redis_client is None:
        return True
    try:
        renewed = await redis_call(
            database.redis_client.eval,
            _SNAPSHOT_RENEW_LUA,
            1,
            _covering_key(tid),
            holder,
            str(ttl),
        )
        return bool(renewed)
    except Exception:
        logger.warning("Could not renew edge covering marker tenant=%s", tid, exc_info=True)
        return False


async def clear_covering_build(tenant_id: str = "global") -> None:
    """Drop the covering marker when this waiter finishes or coverage is done.

    Deletes only when this process still owns the Redis marker (compare-and-del).
    """
    tid = (tenant_id or "global").strip() or "global"
    async with _covering_local_lock:
        holder = _covering_local_holders.pop(tid, None)
        _covering_local_expiry.pop(tid, None)
    if database.redis_client is None or holder is None:
        return
    try:
        await redis_call(
            database.redis_client.eval,
            _SNAPSHOT_RELEASE_LUA,
            1,
            _covering_key(tid),
            holder,
        )
    except Exception:
        logger.warning("Could not clear edge covering marker tenant=%s", tid, exc_info=True)


async def read_change_number(tenant_id: str = "global") -> int | None:
    """Cluster-wide change number for this tenant (``swg:policy_generation``), or None on error.

    Every list and override writer already ``INCR``s this key before scheduling a rebuild
    (W2-C / ``invalidate_domain_cache_pattern``). Reused here as the PF26 coverage number.
    Without Redis there is no cluster counter; return 0 so local builds can complete.
    """
    if database.redis_client is None:
        return 0
    return await _read_policy_generation(tenant_id)


async def read_covered_change_number(tenant_id: str = "global") -> int | None:
    """Highest change number a covering build has raised, or None when Redis cannot be read.

    A missing key means 0 (nothing covered yet). Circuit-open / Redis errors return None so
    waiters keep retrying — never treat an unreadable Redis as "covered".
    """
    if database.redis_client is None:
        return 0
    try:
        raw = await redis_call(database.redis_client.get, _covered_key(tenant_id))
    except Exception:
        return None
    if raw is None:
        return 0
    try:
        return int(raw.decode() if isinstance(raw, (bytes, bytearray)) else str(raw))
    except (TypeError, ValueError, UnicodeDecodeError):
        return None


async def _schedule_rebuild_if_generation_moved(
    tenant_id: str, covered_generation: int | None
) -> int | None:
    """If writes landed during this build, queue another rebuild immediately.

    Builds raise ``covered`` only to the generation read at start. Concurrent list /
    category writes on another worker bump ``swg:policy_generation`` without this
    process's ``_rerun`` flag (per-process). Without a follow-up here, coverage waits
    for the leader's 5 s ``cover_if_behind`` tick — the attempt16 "change 35 not
    covered (covered=33)" skew. Scheduling is lazy-imported to avoid a hooks cycle.

    Only schedule when a generation newer than this build's start-gen is still
    uncovered **and** this build is the one advancing the watermark
    (``covered_now < covered_generation`` before our raise). If another build
    already covered our start-gen or more, skip — the leader ``cover_if_behind``
    tick is the backstop (N22b / overlapping builds under full-suite load).
    """
    if covered_generation is None:
        return None
    latest = await read_change_number(tenant_id)
    if latest is None or int(latest) <= int(covered_generation):
        return latest
    covered_now = await read_covered_change_number(tenant_id)
    if covered_now is not None and int(covered_now) >= int(covered_generation):
        return latest
    logger.info(
        "Edge policy covered=%s but change now %s tenant=%s; scheduling covering rebuild",
        covered_generation,
        latest,
        tenant_id,
    )
    try:
        from .hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant_id)
    except Exception:
        logger.warning(
            "Could not schedule covering edge rebuild tenant=%s after gen moved",
            tenant_id,
            exc_info=True,
        )
    return latest


async def raise_covered_change_number(tenant_id: str, change_number: int | None) -> int | None:
    """Raise the covered watermark to ``change_number`` with an atomic max (never lower).

    When the watermark catches the current change number, clear the oldest-uncovered
    timestamp so the lag gauge falls to 0. Returns the resulting covered value, or None
    when Redis cannot complete the raise.
    """
    if change_number is None:
        return await read_covered_change_number(tenant_id)
    tid = (tenant_id or "global").strip() or "global"
    if database.redis_client is None:
        _lag_oldest_uncovered.pop(tid, None)
        _unlink_disk_pending_since(tid)
        swg_edge_snapshot_change_lag_seconds.set(0.0)
        return int(change_number)
    try:
        covered = await redis_call(
            database.redis_client.eval,
            _COVERED_MAX_LUA,
            1,
            _covered_key(tid),
            str(int(change_number)),
        )
        covered_i = int(covered)
    except Exception:
        logger.warning(
            "Could not raise covered edge change number tenant=%s to %s",
            tid,
            change_number,
            exc_info=True,
        )
        return None
    current = await read_change_number(tid)
    if current is not None and covered_i >= current:
        try:
            await redis_call_or_none(database.redis_client.delete, _pending_change_key(tid))
        except Exception:
            logger.warning("Could not clear pending edge lag stamp tenant=%s", tid, exc_info=True)
        _lag_oldest_uncovered[tid] = None
        _lag_first_seen_behind.pop(tid, None)
        _unlink_disk_pending_since(tid)
        swg_edge_snapshot_change_lag_seconds.set(0.0)
    # Prunes change times at or below ``covered`` and reports any newer change still open.
    await refresh_change_lag_metric(tid)
    return covered_i


async def note_pending_list_change(tenant_id: str = "global") -> None:
    """Record when this list/override change was made, for the lag gauge.

    The change number itself is ``swg:policy_generation`` (already incremented by the
    writer). Coverage is decided by ``covered >= N``, never by absence of these keys.
    The time is kept per change number (``_CHANGE_TIMES_PREFIX``, first note wins) so the
    gauge follows the oldest change still above ``covered`` (W2-PF28 / N25). The single
    oldest-stamp key (atomic min) is still written for operators' watch scripts.

    Also persists the earliest pending timestamp under ``_tenant_policy_dir`` so any
    gunicorn worker (including after background-leader demotion) can age
    ``swg_edge_snapshot_change_lag_seconds`` while Redis is unreachable (W2-PF29 / N25b).
    """
    tid = (tenant_id or "global").strip() or "global"
    noted_at = time.time()
    _remember_uncovered(tid, noted_at)
    _persist_disk_pending_since_min(tid, noted_at)
    if database.redis_client is None:
        await refresh_change_lag_metric(tid)
        return
    key = _pending_change_key(tid)
    try:
        await redis_call(database.redis_client.eval, _PENDING_MIN_LUA, 1, key, f"{noted_at:.6f}")
    except Exception:
        logger.warning("Could not note pending edge policy change tenant=%s", tid, exc_info=True)
    change_number = await read_change_number(tid)
    if change_number is not None:
        await record_change_time(tid, change_number, noted_at)
    await refresh_change_lag_metric(tid)


async def clear_pending_list_change(tenant_id: str = "global") -> None:
    """Compatibility helper: clear the lag stamp only (coverage uses ``raise_covered_change_number``)."""
    tid = (tenant_id or "global").strip() or "global"
    if database.redis_client is None:
        _lag_oldest_uncovered.pop(tid, None)
        _unlink_disk_pending_since(tid)
        swg_edge_snapshot_change_lag_seconds.set(0.0)
        return
    try:
        await redis_call_or_none(database.redis_client.delete, _pending_change_key(tid))
    except Exception:
        logger.warning("Could not clear pending edge policy change tenant=%s", tid, exc_info=True)
    _lag_oldest_uncovered.pop(tid, None)
    _unlink_disk_pending_since(tid)
    swg_edge_snapshot_change_lag_seconds.set(0.0)


async def pending_list_change_open(tenant_id: str = "global") -> bool | None:
    """True when an oldest-uncovered stamp exists.

    Returns None when Redis cannot be read so callers never treat an error as "covered".
    Waiters must not stop on False alone — stop only when ``covered >= N``.
    """
    if database.redis_client is None:
        return False
    try:
        raw = await redis_call(database.redis_client.get, _pending_change_key(tenant_id))
    except Exception:
        return None
    return raw is not None


async def _read_oldest_uncovered_change_time(tenant_id: str) -> tuple[bool, float | None]:
    """``(readable, time of the oldest change whose number is above covered)``.

    Prunes change times at or below ``covered``. A missing ``covered`` key means nothing is
    covered yet. ``readable`` is False when Redis cannot be read.
    """
    times_key = _change_times_key(tenant_id)
    try:
        raw_covered = await redis_call(database.redis_client.get, _covered_key(tenant_id))
        entries = await redis_call(database.redis_client.zrange, times_key, 0, -1, withscores=True)
    except Exception as exc:
        logger.warning("Could not read edge policy change times tenant=%s: %s", tenant_id, exc)
        return False, None
    covered: int | None = None
    if raw_covered is not None:
        try:
            covered = int(_redis_text(raw_covered))
        except (TypeError, ValueError, UnicodeDecodeError):
            return False, None
    oldest: float | None = None
    done: list[Any] = []
    for member, score in entries or []:
        try:
            number = int(_redis_text(member))
        except (TypeError, ValueError, UnicodeDecodeError):
            done.append(member)
            continue
        if covered is not None and number <= covered:
            done.append(member)
            continue
        noted_at = float(score)
        if oldest is None or noted_at < oldest:
            oldest = noted_at
    if done:
        try:
            await redis_call(database.redis_client.zrem, times_key, *done)
        except Exception:
            logger.warning("Could not prune covered edge change times tenant=%s", tenant_id, exc_info=True)
    return True, oldest


async def _read_pending_min_stamp(tenant_id: str) -> float | None:
    """Oldest-uncovered pending stamp, or None when missing / unreadable."""
    if database.redis_client is None:
        return None
    try:
        raw = await redis_call(database.redis_client.get, _pending_change_key(tenant_id))
    except Exception:
        return None
    if raw is None:
        return None
    try:
        return float(_redis_text(raw))
    except (TypeError, ValueError, UnicodeDecodeError):
        return None


async def refresh_change_lag_metric(tenant_id: str = "global") -> None:
    """Set ``swg_edge_snapshot_change_lag_seconds`` = now - time of the oldest uncovered change.

    Per change number (W2-PF28 / N25): a stream of changes each covered quickly reads as
    their own lag, not as the age of the first change of the stream.     When Redis cannot be
    read the gauge does not hold a stale low value: it keeps ageing from the oldest uncovered
    change this process already knows (noted here or read before the outage), then from the
    disk ``.pending_since.json`` marker so a different gunicorn worker (or a demoted former
    leader) can keep ticking past 60 s (W2-PF29 / N25b); with nothing known it keeps its last
    value. When Redis is readable but ``change_times`` has no row above ``covered`` while
    ``covered`` still trails the change number, keep ageing from the process memory, the
    pending-min stamp, or the first time this process saw the gap — never snap the gauge to 0
    (W2-PF28 review P2). An unknown ``covered`` read (None: error / circuit) is not coverage:
    keep ageing until a successful read shows ``covered >=`` the change number
    (W2-PF28 r4 review P2). Safe to call on a regular leader tick, hooks, and the
    non-leader ``_edge_change_lag_loop``.
    """
    tid = (tenant_id or "global").strip() or "global"
    if database.redis_client is None:
        oldest = _lag_oldest_uncovered.get(tid)
        if oldest is None:
            oldest = _read_disk_pending_since(tid)
            if oldest is not None:
                _lag_oldest_uncovered[tid] = oldest
        if oldest is None:
            swg_edge_snapshot_change_lag_seconds.set(0.0)
            return
        swg_edge_snapshot_change_lag_seconds.set(max(0.0, time.time() - oldest))
        return

    readable, oldest = await _read_oldest_uncovered_change_time(tid)
    change_number = await read_change_number(tid)
    covered = await read_covered_change_number(tid)
    # Unknown covered is not "caught up": treat like still behind while gen is known.
    still_uncovered = change_number is not None and (
        covered is None or covered < change_number
    )
    if not still_uncovered and readable and oldest is None:
        # Fully covered (or no change number): clear memory, disk marker, and first-seen.
        _lag_oldest_uncovered[tid] = None
        _lag_first_seen_behind.pop(tid, None)
        _unlink_disk_pending_since(tid)
        swg_edge_snapshot_change_lag_seconds.set(0.0)
        return
    if readable:
        if oldest is not None:
            # Redis has the oldest uncovered change: trust it (do not keep a covered time).
            _lag_oldest_uncovered[tid] = oldest
            _lag_first_seen_behind.pop(tid, None)
            # Sync disk so every worker sees the true oldest across the cluster.
            _write_disk_pending_since(tid, oldest)
        elif still_uncovered:
            # Never replace a known uncovered time with None while covered trails gen
            # (or while covered is unreadable).
            oldest = _lag_oldest_uncovered.get(tid)
            if oldest is None:
                pending = await _read_pending_min_stamp(tid)
                if pending is not None:
                    _lag_oldest_uncovered[tid] = pending
                    oldest = pending
                else:
                    disk = _read_disk_pending_since(tid)
                    if disk is not None:
                        _lag_oldest_uncovered[tid] = disk
                        oldest = disk
                    else:
                        first = _lag_first_seen_behind.get(tid)
                        if first is None:
                            first = time.time()
                            _lag_first_seen_behind[tid] = first
                        _lag_oldest_uncovered[tid] = first
                        oldest = first
            if oldest is not None:
                _write_disk_pending_since(tid, oldest)
        else:
            _lag_oldest_uncovered[tid] = None
            oldest = None
            _unlink_disk_pending_since(tid)
    else:
        # Redis unreachable: memory first, then disk (any live worker, even demoted).
        oldest = _lag_oldest_uncovered.get(tid)
        if oldest is None:
            oldest = _read_disk_pending_since(tid)
            if oldest is not None:
                _lag_oldest_uncovered[tid] = oldest
        if oldest is None:
            return
    lag = 0.0 if oldest is None else max(0.0, time.time() - oldest)
    swg_edge_snapshot_change_lag_seconds.set(lag)


def _policy_dir() -> Path:
    return Path(config.EDGE_POLICY_DIR)


def _normalize_domain(domain: str) -> str:
    return (domain or "").strip().lower()


async def _scan_domain_set(key: str, *, max_domains: int | None = None) -> tuple[list[str], int | None]:
    """Scan a Redis set with SSCAN. ``max_domains=None`` scans the entire set."""
    if database.redis_client is None or (max_domains is not None and max_domains <= 0):
        return [], None
    total: int | None = None
    try:
        scard_raw = await redis_call_or_none(database.redis_client.scard, key)
        if scard_raw is not None:
            total = int(scard_raw)
    except Exception as exc:
        logger.warning("SCARD failed for %s: %s", key, exc)

    domains: list[str] = []
    cursor = 0
    while max_domains is None or len(domains) < max_domains:
        cursor, batch = await redis_call(database.redis_client.sscan, key, cursor=cursor, count=1000)
        for raw in batch:
            if not isinstance(raw, str):
                continue
            domain = _normalize_domain(raw)
            if domain:
                domains.append(domain)
                if max_domains is not None and len(domains) >= max_domains:
                    break
        if cursor == 0:
            break
    return domains, total


class OverridesUnreadable(Exception):
    """Redis ``swg:overrides`` could not be read; the snapshot must not publish."""


async def _load_rule_expiry_map(tenant_id: str) -> dict[str, datetime]:
    """``kind:domain`` → ``expires_at`` from ``swg:rule_expiry`` (empty when missing).

    A Redis error must not be treated as \"all permanent\" (that would publish expired
    allows into bloom/exact). Raise ``RuleExpiryUnreadable`` so the build skips and
    the previous snapshot stays live — same fail-closed pattern as overrides.

    W11 s07a round 3: a value that is there but does not parse is not left out (that
    read as permanent). It maps to ``UNPARSEABLE_END``, counted on each read:
    ``_entry_expired`` / ``_wildcard_base_expired`` then leave that allow or wildcard
    out and keep a block (an override by its verdict, round 3b). One such field never
    skips the build.

    W11 s07a round 3b: the warning is logged once per kind and field per process
    (``rule_expiry._first_unparseable_warning``); a no-end word
    (``rule_expiry.NO_END_WORDS``) is no end time, as an empty value is, and is not counted.
    """
    if database.redis_client is None:
        return {}
    key = get_tenant_key("swg:rule_expiry", tenant_id=tenant_id)
    try:
        raw = await redis_call(database.redis_client.hgetall, key)
    except Exception as exc:
        logger.error(
            "Could not load rule expiry for edge snapshot tenant=%s: %s",
            tenant_id,
            exc,
            exc_info=True,
        )
        swg_edge_rule_expiry_unreadable_total.inc()
        raise RuleExpiryUnreadable(str(exc)) from exc
    if not isinstance(raw, dict) or not raw:
        return {}
    out: dict[str, datetime] = {}
    for field, value in raw.items():
        ftext = field.decode("utf-8", errors="replace") if isinstance(field, (bytes, bytearray)) else str(field)
        vtext = value.decode("utf-8", errors="replace") if isinstance(value, (bytes, bytearray)) else str(value)
        exp = parse_iso_utc(vtext)
        if exp is None:
            if vtext and not is_no_end_text(vtext):
                kind = ftext.partition(":")[0]
                swg_edge_rule_expiry_unparseable_total.labels(kind=kind if kind in KINDS else "other").inc()
                if _first_unparseable_warning("edge", kind, ftext):
                    logger.warning(
                        "Edge snapshot: rule end time does not parse kind=%s field=%s tenant=%s; an allow on it is "
                        "left out, a block stays, an override by its verdict (logged once per field; "
                        "swg_edge_rule_expiry_unparseable_total counts every read)",
                        kind,
                        ftext,
                        tenant_id,
                    )
                out[ftext] = UNPARSEABLE_END
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        else:
            exp = exp.astimezone(timezone.utc)
        out[ftext] = exp
    return out


def _entry_expired(
    expiry_map: dict[str, datetime],
    kind: str,
    domain: str,
    *,
    now: datetime,
    verdict: str | bytes | None = None,
) -> bool:
    """True when ``swg:rule_expiry`` says this exception is at or past ``expires_at``.

    Www aliases share the stored host's expiry (same as decision-time readers).
    Missing meta means permanent (not expired).

    W11 s07a round 3: an end time that does not parse (``UNPARSEABLE_END``) on any alias
    reads as on the sidecar (``rule_expiry.is_rule_active``): an allow or wildcard has
    ended, a block has not. Round 3b: an override by its ``verdict`` (from
    ``swg:overrides``): ``block`` or ``rbi`` has not ended; allow, or a verdict not given
    or not told, has (``rule_expiry._fails_closed``).
    """
    from ..rule_expiry import _alias_candidates, _fails_closed, _field

    when = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    when = when.astimezone(timezone.utc)
    ends = [expiry_map.get(_field(kind, c)) for c in _alias_candidates(kind, domain)]  # type: ignore[arg-type]
    if any(exp is UNPARSEABLE_END for exp in ends):
        return _fails_closed(kind, verdict)
    saw_expiry = False
    for exp in ends:
        if exp is None:
            continue
        saw_expiry = True
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp > when:
            return False
    return saw_expiry


def _wildcard_base_expired(
    expiry_map: dict[str, datetime],
    base: str,
    *,
    now: datetime,
) -> bool:
    """True when a tenant wildcard for ``base`` has passed ``expires_at``.

    W11 s07a round 3: or when either field holds an end time that does not parse.
    """
    when = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    when = when.astimezone(timezone.utc)
    ends = [expiry_map.get(field) for field in (f"wildcard:*.{base}", f"wildcard:{base}")]
    if any(exp is UNPARSEABLE_END for exp in ends):
        return True
    saw = False
    for exp in ends:
        if exp is None:
            continue
        saw = True
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp > when:
            return False
    return saw


async def earliest_future_expires_at(
    tenant_id: str = "global",
    *,
    now: datetime | None = None,
) -> datetime | None:
    """Earliest ``expires_at`` still in the future, or None when none remain."""
    when = now or utc_now()
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)
    expiry_map = await _load_rule_expiry_map(tenant_id)
    future = [exp for exp in expiry_map.values() if exp > when]
    if not future:
        return None
    return min(future)


async def _expiry_rebuild_waiter(tenant_id: str) -> None:
    """Sleep until the earliest future ``expires_at``, then rebuild once.

    Bound: ``EDGE_EXPIRY_REBUILD_BOUND``. Does not call the sweep. After the rebuild,
    ``build_edge_policy_snapshot`` re-arms this waiter for the next expiry.

    When ``swg:rule_expiry`` is unreadable (scheduling or the due rebuild), sleep a
    short backoff and retry the read / build — never treat unread meta as \"no future
    expiries\", and never exit on a subsequent ``None`` earliest after a skipped
    ``rule_expiry_unreadable`` build (that would leave a stale timed allow published).
    """
    tid = (tenant_id or "global").strip() or "global"
    try:
        while True:
            try:
                earliest = await earliest_future_expires_at(tid)
            except RuleExpiryUnreadable:
                logger.warning(
                    "Edge expiry rebuild waiter: rule_expiry unreadable tenant=%s; retry in %.1fs",
                    tid,
                    _EXPIRY_META_RETRY_SECONDS,
                )
                await asyncio.sleep(_EXPIRY_META_RETRY_SECONDS)
                continue
            if earliest is None:
                return
            delay = (earliest - utc_now()).total_seconds()
            if delay > 0:
                await asyncio.sleep(delay)
            else:
                # Already due: yield so a build that armed us can release the lock.
                await asyncio.sleep(0)
            # Due: rebuild. If meta is unreadable, retry the build — do not fall through
            # to a None earliest exit while last-good still holds the timed allow.
            while True:
                out = await build_edge_policy_snapshot(tid)
                if isinstance(out, dict) and out.get("reason") == "rule_expiry_unreadable":
                    logger.warning(
                        "Edge expiry rebuild waiter: build skipped rule_expiry_unreadable "
                        "tenant=%s; retry build in %.1fs",
                        tid,
                        _EXPIRY_META_RETRY_SECONDS,
                    )
                    await asyncio.sleep(_EXPIRY_META_RETRY_SECONDS)
                    continue
                break
            # Loop for the next future expiry (expired meta may remain until sweep).
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception("Edge expiry rebuild waiter failed tenant=%s", tid)


def arm_edge_expiry_rebuild(tenant_id: str = "global") -> None:
    """Arm (or refresh) the per-tenant timer that rebuilds when ``expires_at`` passes.

    Cancels a prior waiter unless the current task *is* that waiter (so a rebuild
    triggered by expiry can re-enter without cancelling itself mid-build).
    """
    if not config.EDGE_POLICY_ENABLED:
        return
    tid = (tenant_id or "global").strip() or "global"
    existing = _expiry_rebuild_tasks.get(tid)
    current = asyncio.current_task()
    if existing is not None and not existing.done():
        if existing is current:
            return
        existing.cancel()
    _expiry_rebuild_tasks[tid] = create_tracked_task(
        _expiry_rebuild_waiter(tid),
        name=f"edge_expiry_rebuild:{tid}",
    )


async def _load_override_hosts(tenant_id: str) -> set[str]:
    """Hosts with an operator override (``swg:overrides``). Any verdict wins over lists.

    A Redis error must not be treated as "no overrides" (that would publish a snapshot
    in which the lists beat every override again). Raise ``OverridesUnreadable`` so the
    build skips and the previous snapshot stays live — same fail-closed pattern as
    ``empty_redis_read``.

    Entries past ``expires_at`` are omitted at build time (W3-X r3); the sweep is not
    required for the published snapshot to stop honouring them.

    W11 s07a round 3b: an override whose end does not parse is omitted too unless its
    verdict is ``block`` or ``rbi``. The edge then answers that host from its lists (or
    defers it as any other host), and the sidecar no longer applies the override.
    """
    if database.redis_client is None:
        return set()
    key = get_tenant_key("swg:overrides", tenant_id=tenant_id)
    try:
        raw = await redis_call(database.redis_client.hgetall, key)
    except Exception as exc:
        logger.error("Could not load overrides for edge snapshot tenant=%s: %s", tenant_id, exc)
        raise OverridesUnreadable(str(exc)) from exc
    hosts: set[str] = set()
    if not isinstance(raw, dict):
        return hosts
    # W11 s07a round 3b: each host's verdict, for an end that does not parse (an allow override is left out, a block
    # or rbi one kept). Two fields that normalise to one host with different verdicts: not told, read as an allow.
    verdicts: dict[str, object] = {}
    for field, verdict in raw.items():
        if isinstance(field, (bytes, bytearray)):
            field = field.decode("utf-8", errors="replace")
        if isinstance(verdict, (bytes, bytearray)):
            verdict = verdict.decode("utf-8", errors="replace")
        domain = _normalize_domain(str(field))
        if domain:
            hosts.add(domain)
            verdicts[domain] = verdict if verdicts.get(domain, verdict) == verdict else None
    if not hosts:
        return hosts
    expiry_map = await _load_rule_expiry_map(tenant_id)
    if not expiry_map:
        return hosts
    now = utc_now()
    return {
        h for h in hosts if not _entry_expired(expiry_map, "override", h, now=now, verdict=verdicts.get(h))
    }


def _apply_overrides_to_domain_sets(
    *,
    allow_bloom: list[str],
    block_bloom: list[str],
    exact_allow: list[str],
    exact_block: list[str],
    override_hosts: set[str],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Leave overridden hosts out of list answers so the edge defers to the sidecar.

    Leave overridden hosts out of list answers. They are also written into the
    plugin bundle's ``override_exact`` set (checked first by the Wasm filter) and,
    for older filters, into ``block_bloom`` so a bloom hit still Misses before
    suffix allow. Never ``block_exact`` (that would hard-block).
    """
    if not override_hosts:
        return allow_bloom, block_bloom, exact_allow, exact_block
    allow_bloom = [d for d in allow_bloom if d not in override_hosts]
    block_bloom = [d for d in block_bloom if d not in override_hosts]
    exact_allow = [d for d in exact_allow if d not in override_hosts]
    exact_block = [d for d in exact_block if d not in override_hosts]
    # Legacy deferral marker for filters that lack override_exact (Miss via BlockBloom).
    block_bloom = sorted(set(block_bloom) | override_hosts)
    return allow_bloom, block_bloom, exact_allow, exact_block


async def _load_domain_sets(
    tenant_id: str,
) -> tuple[list[str], list[str], list[str], list[str], dict[str, Any], set[str]]:
    """Load full bloom lists and exact-cap lists without SMEMBERS on huge sets."""
    if database.redis_client is None:
        empty_meta: dict[str, Any] = {
            "allow_total": 0,
            "block_total": 0,
            "allow_bloom_count": 0,
            "block_bloom_count": 0,
            "allow_scanned": 0,
            "block_scanned": 0,
            "snapshot_cap": config.EDGE_POLICY_SNAPSHOT_MAX_DOMAINS,
            "allow_truncated": False,
            "block_truncated": False,
            "override_count": 0,
        }
        return [], [], [], [], empty_meta, set()

    exact_cap = max(1, config.EDGE_POLICY_SNAPSHOT_MAX_DOMAINS)
    allow_key = get_tenant_key("swg:whitelist", tenant_id=tenant_id)
    block_key = get_tenant_key("swg:blocklist", tenant_id=tenant_id)

    allow_bloom, allow_total = await _scan_domain_set(allow_key, max_domains=None)
    block_bloom, block_total = await _scan_domain_set(block_key, max_domains=None)
    allow_exact_src, _ = await _scan_domain_set(allow_key, max_domains=exact_cap)
    block_exact_src, _ = await _scan_domain_set(block_key, max_domains=exact_cap)
    # Truncation is about the Redis scan cap, measured before expiry filtering.
    allow_scanned_raw = len(allow_exact_src)
    block_scanned_raw = len(block_exact_src)

    # W3-X r3: drop members past expires_at before exact caps / override apply.
    expiry_map = await _load_rule_expiry_map(tenant_id)
    if expiry_map:
        now = utc_now()
        allow_bloom = [d for d in allow_bloom if not _entry_expired(expiry_map, "allow", d, now=now)]
        block_bloom = [d for d in block_bloom if not _entry_expired(expiry_map, "block", d, now=now)]
        allow_exact_src = [d for d in allow_exact_src if not _entry_expired(expiry_map, "allow", d, now=now)]
        block_exact_src = [d for d in block_exact_src if not _entry_expired(expiry_map, "block", d, now=now)]

    allow_exact = sorted(allow_exact_src)[: config.EDGE_POLICY_EXACT_MAX]
    block_exact = sorted(block_exact_src)[: config.EDGE_POLICY_EXACT_MAX]

    override_hosts = await _load_override_hosts(tenant_id)
    allow_bloom, block_bloom, allow_exact, block_exact = _apply_overrides_to_domain_sets(
        allow_bloom=allow_bloom,
        block_bloom=block_bloom,
        exact_allow=allow_exact,
        exact_block=block_exact,
        override_hosts=override_hosts,
    )

    meta = {
        "allow_total": allow_total if allow_total is not None else len(allow_bloom),
        "block_total": block_total if block_total is not None else len(block_bloom),
        "allow_bloom_count": len(allow_bloom),
        "block_bloom_count": len(block_bloom),
        "allow_scanned": len(allow_exact_src),
        "block_scanned": len(block_exact_src),
        "snapshot_cap": exact_cap,
        "allow_truncated": allow_total is not None and allow_total > allow_scanned_raw,
        "block_truncated": block_total is not None and block_total > block_scanned_raw,
        "override_count": len(override_hosts),
    }
    return allow_bloom, block_bloom, allow_exact, block_exact, meta, override_hosts

def _write_bytes_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _tenant_policy_dir(tenant_id: str) -> Path:
    """Isolate non-global tenant artifacts under a subdirectory."""
    tid = (tenant_id or "global").strip() or "global"
    base = _policy_dir()
    if tid == "global":
        return base
    return base / "tenants" / tid


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    _write_bytes_atomic(path, json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def _live_snapshot_outranks(
    disk: dict[str, Any],
    *,
    generation: int | None,
    version: int,
) -> bool:
    """True when on-disk live pointers are strictly newer than this candidate.

    Newer means a higher ``policy_generation``, or the same generation with a
    higher ``version``. A disk that already carries a ``policy_generation`` also
    outranks a candidate whose generation is unknown (``None``), so a failed
    generation read cannot roll the live pointer backwards (W2-PF26 round 5).
    Used under the snapshot-dir fcntl lock so a stale builder cannot publish
    backwards over a newer writer (W2-PF26 round 3).
    """
    if not disk:
        return False
    raw_gen = disk.get("policy_generation")
    raw_ver = disk.get("version")
    try:
        disk_ver = int(raw_ver) if raw_ver is not None else 0
    except (TypeError, ValueError):
        disk_ver = 0
    try:
        disk_gen = int(raw_gen) if raw_gen is not None else None
    except (TypeError, ValueError):
        disk_gen = None
    if generation is not None and disk_gen is not None:
        if disk_gen > generation:
            return True
        if disk_gen == generation and disk_ver > version:
            return True
        return False
    # Known disk generation must not be replaced by an unknown-generation write.
    if disk_gen is not None and generation is None:
        return True
    return disk_ver > version


@contextmanager
def _snapshot_dir_lock(out_dir: Path) -> Iterator[None]:
    """Exclusive fcntl lock for live pointer writes in the snapshot directory."""
    out_dir.mkdir(parents=True, exist_ok=True)
    lock_path = out_dir / ".publish.lock"
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _read_live_manifest_unlocked(out_dir: Path) -> dict[str, Any]:
    current = out_dir / "current.json"
    if not current.is_file():
        return {}
    try:
        data = json.loads(current.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _bundle_size_skip(
    tid: str, version: int, bundle_bytes: int, floor_bytes: int | None = None
) -> dict[str, Any] | None:
    """W11-S05 round 2 (F5): the skip answer for a bundle over the filter's fetch limit, else None.

    Like every skipped build (counter, error log), the previous snapshot stays live; the change it carried stays
    uncovered, so ``swg_edge_snapshot_change_lag_seconds`` rises and EdgePolicyChangeLag reaches the inbox. From
    ``BUNDLE_SIZE_WARN_FRACTION`` of the limit on, a warning names the margin left. W11 s05b: allows were left out
    before this check when that was enough; ``floor_bytes`` is the size with every allow entry left out (blocks and
    the scoped set alone), when the build was still over.
    """
    limit = wasm_bundle.MAX_BUNDLE_FETCH_BODY
    swg_edge_bundle_bytes.set(bundle_bytes)
    if bundle_bytes > limit:
        swg_edge_bundle_over_limit_total.inc()
        status = read_snapshot_status(tid)
        floor = "" if floor_bytes is None else f"; with every allow entry left out it is still {floor_bytes} bytes"
        logger.error(
            "Skipping edge snapshot publish — bundle_over_limit: %s bytes, over the Wasm filter's %s byte fetch "
            "limit (tenant=%s v%s)%s; the previous snapshot stays live",
            bundle_bytes,
            limit,
            tid,
            version,
            floor,
        )
        skip = {
            "skipped": True,
            "reason": "bundle_over_limit",
            "version": version,
            "previous_version": status.get("version"),
            "bundle_bytes": bundle_bytes,
            "limit_bytes": limit,
        }
        if floor_bytes is not None:
            skip["floor_bytes"] = floor_bytes
        return skip
    if bundle_bytes >= wasm_bundle.BUNDLE_SIZE_WARN_FRACTION * limit:
        logger.warning(
            "Edge snapshot bundle is %s bytes, %.1f%% of the Wasm filter's %s byte fetch limit (tenant=%s v%s); "
            "builds over the limit are not published",
            bundle_bytes,
            100.0 * bundle_bytes / limit,
            limit,
            tid,
            version,
        )
    return None


def _try_publish_live_snapshot_files(
    out_dir: Path,
    *,
    manifest: dict[str, Any],
    version: int,
    content_hash: str,
    l1_payload: Any,
    generation: int | None,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    """Publish live pointers under the dir lock; refuse if disk already outranks us."""
    with _snapshot_dir_lock(out_dir):
        disk = _read_live_manifest_unlocked(out_dir)
        if _live_snapshot_outranks(disk, generation=generation, version=version):
            return False, None
        live = _publish_live_snapshot_files(
            out_dir,
            manifest=manifest,
            version=version,
            content_hash=content_hash,
            l1_payload=l1_payload,
            allow_expires=allow_expires,
            scoped_fields=scoped_fields,
            suffix_allow_expires=suffix_allow_expires,
        )
        return True, live


def _try_heartbeat_current_json(
    out_dir: Path,
    heartbeat: dict[str, Any],
    *,
    generation: int | None,
    version: int,
) -> bool:
    """Write a content_unchanged heartbeat under the dir lock; refuse if disk outranks."""
    with _snapshot_dir_lock(out_dir):
        disk = _read_live_manifest_unlocked(out_dir)
        if _live_snapshot_outranks(disk, generation=generation, version=version):
            return False
        _write_json_atomic(out_dir / "current.json", heartbeat)
        return True


async def _acquire_snapshot_build_lock(tenant_id: str) -> bool:
    """Cluster-wide lock so only one worker writes ``EDGE_POLICY_DIR`` at a time."""
    if database.redis_client is None:
        return True
    key = f"{_SNAPSHOT_BUILD_LOCK_PREFIX}{tenant_id}"
    holder = f"{database.background_leader_value or 'sidecar'}:{os.getpid()}"
    try:
        acquired = await redis_call(
            database.redis_client.set,
            key,
            holder,
            nx=True,
            ex=max(1, int(_SNAPSHOT_BUILD_LOCK_TTL_SECONDS)),
        )
        if acquired:
            _snapshot_lock_holders[tenant_id] = holder
        return bool(acquired)
    except Exception as exc:
        logger.warning("Edge snapshot build lock acquire failed tenant=%s: %s", tenant_id, exc)
        return False


async def _renew_snapshot_build_lock(tenant_id: str) -> bool:
    """Extend the lock TTL while this process still holds it (compare-and-expire)."""
    if database.redis_client is None:
        return True
    holder = _snapshot_lock_holders.get(tenant_id)
    if not holder:
        return False
    key = f"{_SNAPSHOT_BUILD_LOCK_PREFIX}{tenant_id}"
    try:
        # Redis EXPIRE is whole seconds; keep at least 1 s so a renew never zeros the key.
        ttl = max(1, int(_SNAPSHOT_BUILD_LOCK_TTL_SECONDS))
        renewed = await redis_call(
            database.redis_client.eval,
            _SNAPSHOT_RENEW_LUA,
            1,
            key,
            holder,
            str(ttl),
        )
        return bool(renewed)
    except Exception:
        logger.warning("Edge snapshot build lock renew failed tenant=%s", tenant_id, exc_info=True)
        return False


async def _holds_snapshot_build_lock(tenant_id: str) -> bool:
    """True when this process's token still owns the cluster build lock (fence before publish)."""
    if database.redis_client is None:
        return True
    holder = _snapshot_lock_holders.get(tenant_id)
    if not holder:
        return False
    key = f"{_SNAPSHOT_BUILD_LOCK_PREFIX}{tenant_id}"
    try:
        held = await redis_call(
            database.redis_client.eval,
            _SNAPSHOT_HOLD_LUA,
            1,
            key,
            holder,
        )
        return bool(held)
    except Exception:
        logger.warning("Edge snapshot build lock hold-check failed tenant=%s", tenant_id, exc_info=True)
        return False


async def _renew_snapshot_build_lock_loop(tenant_id: str, stop: asyncio.Event) -> None:
    """Renew the build lock until ``stop`` is set or this process no longer holds it."""
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=_SNAPSHOT_BUILD_LOCK_RENEW_SECONDS)
            return
        except asyncio.TimeoutError:
            pass
        if not await _renew_snapshot_build_lock(tenant_id):
            return


async def _release_snapshot_build_lock(tenant_id: str) -> None:
    if database.redis_client is None:
        _snapshot_lock_holders.pop(tenant_id, None)
        return
    holder = _snapshot_lock_holders.pop(tenant_id, None)
    if not holder:
        return
    key = f"{_SNAPSHOT_BUILD_LOCK_PREFIX}{tenant_id}"
    try:
        await redis_call(database.redis_client.eval, _SNAPSHOT_RELEASE_LUA, 1, key, holder)
    except Exception:
        logger.warning("Edge snapshot build lock release failed tenant=%s", tenant_id, exc_info=True)


def _strip_premium_from_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Remove premium-only manifest sections when no valid enterprise license is active."""
    for key in ("premium", "category_blocking", "msp_fleet", "shadow_it"):
        manifest.pop(key, None)
    premium_files = manifest.get("files") or {}
    if isinstance(premium_files, dict):
        for k in list(premium_files.keys()):
            if str(k).startswith("premium_"):
                premium_files.pop(k, None)
    return manifest


def _allow_expires_ms_map(
    expiry_map: dict[str, datetime],
    domains: list[str],
    *,
    now: datetime,
) -> dict[str, int]:
    """Future ``allow:<domain>`` expiries as unix ms for the edge clock (W4-H)."""
    from ..rule_expiry import _alias_candidates, _field

    when = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    when = when.astimezone(timezone.utc)
    out: dict[str, int] = {}
    for domain in domains:
        for candidate in _alias_candidates("allow", domain):
            exp = expiry_map.get(_field("allow", candidate))
            if exp is None:
                continue
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            else:
                exp = exp.astimezone(timezone.utc)
            if exp <= when:
                continue
            out[candidate] = int(exp.timestamp() * 1000)
            break
    return out


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _suffix_allow_expires_ms_map(expiry_map: dict[str, datetime], tenant_bases: set[str]) -> dict[str, int]:
    """W11 s07a: tenant wildcard base -> its end time as unix ms (UTC; a naive time is UTC), for the edge clock.

    One entry per base the suffix table carries as a tenant allow (``static_suffix_rules`` as compiled: the PSL
    guard drops a base, a dedicated suffix wins over it) that has an end time. With both ``wildcard:*.base`` and
    ``wildcard:base``, the earlier, so the edge never allows past either. The caller has already left ended bases
    out (``_wildcard_base_expired``); one kept by its other field keeps an end in the past, so the edge stops at once.
    """
    if not expiry_map or not tenant_bases:
        return {}
    valid = [r for r in static_suffix_rules(tenant_bases) if is_valid_suffix_rule(normalize_suffix(r.suffix))]
    out: dict[str, int] = {}
    for rule in merge_suffix_rules(valid):
        if rule.verdict != VERDICT_ALLOW or rule.cdn_class != CDN_CLASS_TENANT:
            continue
        ends = []
        for field in (f"wildcard:*.{rule.suffix}", f"wildcard:{rule.suffix}"):
            exp = expiry_map.get(field)
            if exp is None:
                continue
            exp = exp.replace(tzinfo=timezone.utc) if exp.tzinfo is None else exp.astimezone(timezone.utc)
            ends.append((exp - _EPOCH) // timedelta(milliseconds=1))
        if ends:
            out[rule.suffix] = min(ends)
    return dict(sorted(out.items()))


def _compile_and_write_snapshot_files(
    *,
    tid: str,
    version: int,
    content_hash: str,
    prefix: str,
    out_dir: Path,
    allow_bloom_domains: list[str],
    block_bloom_domains: list[str],
    exact_allow: list[str],
    exact_block: list[str],
    scan_meta: dict[str, Any],
    tenant_wildcard_bases: set[str],
    premium_meta: dict[str, Any] | None = None,
    policy_generation: int | None = None,
    override_hosts: set[str] | None = None,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> dict[str, Any]:
    """CPU/disk-heavy bloom build and atomic file writes (runs off the event loop).

    Writes versioned artifacts only. Live pointers (``current.json`` /
    ``wasm_plugin_config.json``) are published by the caller via
    ``_try_publish_live_snapshot_files`` after the lock fence check — there is no
    unfenced publish path from this helper (W2-PF26 round 5).

    W11 s05b: a bundle over the Wasm filter's fetch limit leaves allow entries out (``bundle_trim``); the files
    written here are the trimmed ones, and ``bundle_trim`` in the manifest says how many went. W11 s07a: the tenant
    bases' end times (``suffix_allow_expires``) are never left out; the trim measures them.
    """
    out_dir.mkdir(parents=True, exist_ok=True)

    suffix_rules = static_suffix_rules(tenant_wildcard_bases)
    l1_payload = compile_l1_wasm_payload(
        suffix_rules=suffix_rules,
        allow_exact_domains=exact_allow,
        block_exact_domains=exact_block,
        allow_bloom_domains=allow_bloom_domains,
        block_bloom_domains=block_bloom_domains,
        bloom_bits=config.EDGE_POLICY_BLOOM_BITS,
        bloom_hashes=config.EDGE_POLICY_BLOOM_HASHES,
        override_exact_domains=sorted(override_hosts or ()),
    )
    # W11 s05b: over the filter's fetch limit, allow entries are left out; never a block or a scoped entry.
    trim = bundle_trim.trim_allows_to_fit(
        wasm_bundle.l1_payload_bundle_kwargs(
            l1_payload,
            version=version,
            allow_expires=allow_expires,
            scoped_fields=scoped_fields,
            suffix_allow_expires=suffix_allow_expires,
        ),
        limit=wasm_bundle.MAX_BUNDLE_FETCH_BODY,
        exact_allow=exact_allow,
        allow_bloom_domains=allow_bloom_domains,
        allow_expires=allow_expires,
    )
    if trim.allows:
        exact_allow, allow_bloom_domains = trim.exact_allow, trim.allow_bloom_domains
        allow_expires = trim.allow_expires
        l1_payload = bundle_trim.payload_with_allows(
            l1_payload, exact_allow=exact_allow, allow_bloom_domains=allow_bloom_domains
        )
        scan_meta = {**scan_meta, "allow_bloom_count": len(allow_bloom_domains)}
    suffix_meta = l1_payload.suffix_meta

    exact_payload: dict[str, Any] = {
        "tenant_id": tid,
        "version": version,
        "allow": exact_allow,
        "block": exact_block,
    }
    # W4-H: edge wall-clock expiry so timed allows stop without a sidecar rebuild.
    if allow_expires:
        exact_payload["allow_expires"] = dict(allow_expires)
    # W11 s07a: and each timed tenant wildcard base's, checked for the base that matched.
    if suffix_allow_expires:
        exact_payload["suffix_allow_expires"] = dict(suffix_allow_expires)
    manifest = {
        "tenant_id": tid,
        "version": version,
        "content_hash": content_hash,
        # W2-PF12: the policy generation this snapshot was built under (read before the lists).
        "policy_generation": policy_generation,
        "built_at": utc_now().isoformat(),
        "allow_count": scan_meta["allow_total"],
        "block_count": scan_meta["block_total"],
        "allow_bloom_count": scan_meta["allow_bloom_count"],
        "block_bloom_count": scan_meta["block_bloom_count"],
        "allow_scanned": scan_meta["allow_scanned"],
        "block_scanned": scan_meta["block_scanned"],
        "snapshot_cap": scan_meta["snapshot_cap"],
        "allow_truncated": scan_meta["allow_truncated"],
        "block_truncated": scan_meta["block_truncated"],
        "exact_allow_count": len(exact_allow),
        "exact_block_count": len(exact_block),
        "bloom_bits": config.EDGE_POLICY_BLOOM_BITS,
        "bloom_hashes": config.EDGE_POLICY_BLOOM_HASHES,
        "files": {
            "exact": f"{prefix}.exact.json",
            "allow_exact_bin": f"{prefix}.allow.exact.bin",
            "block_exact_bin": f"{prefix}.block.exact.bin",
            "allow_bloom": f"{prefix}.allow.bloom",
            "block_bloom": f"{prefix}.block.bloom",
            "suffix": f"{prefix}.suffix.bin",
            # W2-PF23-r2: disk path must load the same override set as the plugin bundle.
            "override_exact_bin": f"{prefix}.override.exact.bin",
        },
        "suffix": {
            "format": "swg-suffix-v1",
            "count": suffix_meta["count"],
            "allow_dedicated": suffix_meta["allow_dedicated"],
            "allow_tenant": suffix_meta["allow_tenant"],
            "allow_shared": suffix_meta["allow_shared"],
            "block": suffix_meta["block"],
            "dropped_psl": suffix_meta["dropped_psl"],
        },
        "bundle_trim": trim.record(),
        # W11 s05b round 2: the fail mode published with this version (wasm_plugin_config.json), per version.
        "fail_open": bool(config.fail_open_on_degraded(wasm=True)),
    }
    if premium_meta:
        manifest["premium"] = premium_meta
    else:
        _strip_premium_from_manifest(manifest)

    _write_json_atomic(out_dir / f"{prefix}.exact.json", exact_payload)
    _write_bytes_atomic(out_dir / f"{prefix}.allow.exact.bin", l1_payload.allow_exact_bytes)
    _write_bytes_atomic(out_dir / f"{prefix}.block.exact.bin", l1_payload.block_exact_bytes)
    _write_bytes_atomic(out_dir / f"{prefix}.allow.bloom", l1_payload.allow_bloom_bytes)
    _write_bytes_atomic(out_dir / f"{prefix}.block.bloom", l1_payload.block_bloom_bytes)
    _write_bytes_atomic(out_dir / f"{prefix}.suffix.bin", l1_payload.suffix_bytes)
    _write_bytes_atomic(out_dir / f"{prefix}.override.exact.bin", l1_payload.override_exact_bytes)
    _write_json_atomic(out_dir / f"{prefix}.json", manifest)
    # Stash bytes needed for the live publish after the async fence check.
    manifest["_l1_suffix_bytes"] = l1_payload.suffix_bytes
    manifest["_l1_payload"] = l1_payload
    # W4-H: same map written into exact.json, embedded in the Wasm policy_bundle.
    manifest["_allow_expires"] = dict(allow_expires or {})
    # W11 s07a: never trimmed; stashed beside it for the same publish.
    manifest["_suffix_allow_expires"] = dict(suffix_allow_expires or {})
    if not trim.fits:
        manifest["_bundle_floor_bytes"] = trim.floor_bytes
    return manifest


def _publish_live_snapshot_files(
    out_dir: Path,
    *,
    manifest: dict[str, Any],
    version: int,
    content_hash: str,
    l1_payload: Any,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Write the live pointers ``current.json`` / ``wasm_plugin_config.json`` (fence already held)."""
    live = {k: v for k, v in manifest.items() if not str(k).startswith("_")}
    _write_json_atomic(out_dir / "current.json", live)
    write_wasm_plugin_config(
        out_dir,
        version=version,
        suffix_bytes=l1_payload.suffix_bytes,
        l1_payload=l1_payload,
        content_hash=content_hash,
        policy_generation=live.get("policy_generation"),
        allow_expires=allow_expires,
        scoped_fields=scoped_fields,
        fail_open=live.get("fail_open"),
        suffix_allow_expires=suffix_allow_expires,
    )
    live["wasm_plugin_config"] = "wasm_plugin_config.json"
    suffix_table.reload_from_disk()
    return live


HTTP_ALWAYS_PORTS: tuple[int, ...] = (80, 443)


async def effective_connect_ports() -> list[int] | None:
    """Ports CONNECT may use (443 plus the admin list). Unlike ``effective_http_ports``, 80 is not implicit (P4-1)."""
    from .. import connect_policy

    if database.redis_client is None:
        logger.warning("edge policy bundle: CONNECT port list left out (no Redis client)")
        return None
    try:
        members = await redis_call(database.redis_client.smembers, connect_policy.PORTS_KEY)
    except Exception as exc:  # noqa: BLE001
        logger.warning("edge policy bundle: CONNECT port list left out (%s)", type(exc).__name__)
        return None
    extra = connect_policy.ports_from_members(members)
    return sorted(set(connect_policy.ALWAYS_PORTS) | extra)


async def effective_http_ports() -> list[int] | None:
    """The port list the Wasm filter applies to plain HTTP and upgrades (W2-B1, review P3-4): 80, 443 and the
    admin's CONNECT ports (``PUT /admin/network/connect-ports``). Read live on every bundle refresh, so an admin
    change needs no snapshot rebuild. None when Redis cannot be read: the bundle leaves the list out and the
    filter keeps the one it has (never a shorter list because of a blip)."""
    from .. import connect_policy

    if database.redis_client is None:
        logger.warning("edge policy bundle: port list left out (no Redis client)")
        return None
    try:
        members = await redis_call(database.redis_client.smembers, connect_policy.PORTS_KEY)
    except Exception as exc:  # noqa: BLE001 - the bundle never fails because of the port list
        logger.warning("edge policy bundle: port list left out (%s)", type(exc).__name__)
        return None
    extra = connect_policy.ports_from_members(members)
    return sorted(set(HTTP_ALWAYS_PORTS) | set(connect_policy.ALWAYS_PORTS) | extra)


def read_snapshot_status(tenant_id: str = "global") -> dict[str, Any]:
    """Return on-disk snapshot manifest if present (per tenant)."""
    tid = (tenant_id or "global").strip() or "global"
    current = _tenant_policy_dir(tid) / "current.json"
    if not current.is_file():
        return {"ready": False, "reason": "current.json missing", "dir": str(_tenant_policy_dir(tid))}
    try:
        manifest = json.loads(current.read_text(encoding="utf-8"))
        manifest["ready"] = True
        manifest["dir"] = str(_tenant_policy_dir(tid))
        return manifest
    except Exception as exc:
        return {"ready": False, "reason": str(exc)[:200], "dir": str(_tenant_policy_dir(tid))}


def trimmed_allows_of(record: Any) -> int | None:
    """``bundle_trim.allows`` of a manifest; 0 for one written before trimming existed; None when unreadable."""
    if record is None:
        return 0
    if not isinstance(record, dict):
        return None
    n = record.get("allows")
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        return None
    return n


def read_version_manifest(version: int | None, tenant_id: str = "global") -> dict[str, Any] | None:
    """The versioned manifest ``{tenant}-v{version}.json`` the builder wrote for ``version``; None when unreadable."""
    if version is None:
        return None
    tid = (tenant_id or "global").strip() or "global"
    path = _tenant_policy_dir(tid) / f"{tid}-v{int(version)}.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return manifest if isinstance(manifest, dict) else None


def read_bundle_trimmed_allows(version: int | None, tenant_id: str = "global") -> int | None:
    """W11 s05b: allow entries left out of bundle ``version`` (its versioned manifest); None when not known."""
    manifest = read_version_manifest(version, tenant_id)
    return None if manifest is None else trimmed_allows_of(manifest.get("bundle_trim"))


def read_bundle_fail_open(version: int | None, tenant_id: str = "global") -> bool | None:
    """W11 s05b round 2: the fail mode published with bundle ``version``; None when not recorded (never a default)."""
    manifest = read_version_manifest(version, tenant_id)
    value = None if manifest is None else manifest.get("fail_open")
    return value if isinstance(value, bool) else None


def _record_published_trim(tid: str, version: int, record: Any) -> None:
    """W11 s05b: the gauge follows the published bundle; each trimmed publish counts and logs a warning."""
    n = trimmed_allows_of(record)
    if n is None:
        return
    swg_edge_bundle_trimmed_allows.set(n)
    if n:
        swg_edge_bundle_trimmed_total.inc()
        logger.warning(
            "Edge snapshot v%s tenant=%s: %s allow entries left out of the bundle (%s timed, %s exact) to fit the "
            "Wasm filter's %s byte fetch limit (whole lists: %s bytes); the sidecar decides those hosts, no block "
            "is left out",
            version,
            tid,
            n,
            record.get("timed"),
            record.get("exact"),
            wasm_bundle.MAX_BUNDLE_FETCH_BODY,
            record.get("untrimmed_bytes"),
        )


# W11 M6 (FINDING W11-SCOPED-BUILD-SKIPPED-NOT-SHOWN): why a tenant's edge builds are skipped while its scoped-host
# set cannot be read or carried, for the inbox item edge.build_skipped. Beside current.json, never in it: a skip leaves
# the live snapshot as it was (s05). A reason code and the rule revision, never a host; a good build removes it.
SCOPED_SKIP_FILE = "scoped_skip.json"
SCOPED_SKIP_REASONS = frozenset({"scoped_set_unreadable", "scoped_set_invalid"})
# The rule revision is read once per skip, bounded so the record never holds a skip up for long.
_SCOPED_SKIP_REV_TIMEOUT_SECONDS = 1.0


def _scoped_skip_of(record: Any) -> dict[str, Any] | None:
    """``record`` when it is a skip record (a known reason, rev an int >= 0 or None, an ISO ``since``), else None."""
    if not isinstance(record, dict) or set(record) != {"reason", "rev", "since"}:
        return None
    rev = record["rev"]
    if rev is not None and (isinstance(rev, bool) or not isinstance(rev, int) or rev < 0):
        return None
    if record["reason"] not in SCOPED_SKIP_REASONS or parse_iso_utc(record["since"]) is None:
        return None
    return dict(record)


def read_scoped_skip(tenant_id: str = "global") -> tuple[bool, dict[str, Any] | None]:
    """``(True, record)`` while the tenant's edge builds are skipped for the scoped set, ``(True, None)`` when they are
    not, ``(False, None)`` when the record cannot be read (not known)."""
    tid = (tenant_id or "global").strip() or "global"
    try:
        raw = (_tenant_policy_dir(tid) / SCOPED_SKIP_FILE).read_text(encoding="utf-8")
    except FileNotFoundError:
        return True, None
    except OSError:
        return False, None
    try:
        record = _scoped_skip_of(json.loads(raw))
    except ValueError:
        return False, None
    return (False, None) if record is None else (True, record)


def _write_scoped_skip(out_dir: Path, reason: str, rev: int | None) -> bool:
    """Write the record under the snapshot dir lock, only when its reason or rev moved; ``since`` is kept while the
    builds stay skipped. False: nothing to write."""
    path = out_dir / SCOPED_SKIP_FILE
    with _snapshot_dir_lock(out_dir):
        try:
            old = _scoped_skip_of(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            old = None
        if old is not None and (old["reason"], old["rev"]) == (reason, rev):
            return False
        since = old["since"] if old is not None else utc_now().isoformat()
        _write_json_atomic(path, {"reason": reason, "rev": rev, "since": since})
        return True


def _remove_scoped_skip(out_dir: Path) -> bool:
    path = out_dir / SCOPED_SKIP_FILE
    if not path.exists():
        return False
    with _snapshot_dir_lock(out_dir):
        path.unlink(missing_ok=True)
    return True


async def _scoped_skip_rev(tid: str) -> int | None:
    """The rule revision (``identity_rules``' counter, the scoped set's ``rev``) at the skip; None when not known."""
    from ..identity import rules as identity_rules

    try:
        rev = await asyncio.wait_for(identity_rules.read_rules_rev(tid), _SCOPED_SKIP_REV_TIMEOUT_SECONDS)
    except (identity_rules.IdentityRulesUnreadable, asyncio.TimeoutError) as exc:
        logger.info("Edge build skip record: rule revision not known (tenant=%s): %s", tid, type(exc).__name__)
        return None
    except Exception:  # noqa: BLE001 - the skip stays a skip; the record says the revision is not known
        logger.warning("Could not read the rule revision for the skipped edge build (tenant=%s)", tid, exc_info=True)
        return None
    return rev if isinstance(rev, int) and not isinstance(rev, bool) and rev >= 0 else None


async def _record_scoped_skip(tid: str, reason: str) -> None:
    """Record why the build is skipped. Never raises: a record that cannot be written is logged, the skip stays."""
    try:
        rev = await _scoped_skip_rev(tid)
        await run_blocking(_write_scoped_skip, _tenant_policy_dir(tid), reason, rev)
    except Exception:  # noqa: BLE001 - the build's answer never depends on its status record
        logger.warning(
            "Could not record why the edge build was skipped (tenant=%s reason=%s)", tid, reason, exc_info=True
        )


async def _clear_scoped_skip(tid: str) -> None:
    """A good build (published or content_unchanged) removes the record. Never raises: a failure is logged."""
    try:
        await run_blocking(_remove_scoped_skip, _tenant_policy_dir(tid))
    except Exception:  # noqa: BLE001 - the build's answer never depends on its status record
        logger.warning(
            "Could not remove the edge build skip record (tenant=%s); the bell cannot tell until it is gone",
            tid,
            exc_info=True,
        )


async def _read_policy_generation(tenant_id: str) -> int | None:
    """The tenant's policy generation (W2-C's ``swg:policy_generation``); None when it cannot be read."""
    from ..classify_inflight import _generation_key, _parse_generation

    if database.redis_client is None:
        return None
    try:
        raw = await database.redis_client.get(_generation_key(tenant_id))
    except Exception:
        logger.warning("Edge policy build: policy generation unreadable (tenant=%s)", tenant_id, exc_info=True)
        return None
    return _parse_generation(raw)


async def _allocate_monotonic_version(tenant_id: str) -> int:
    """A version that only ever increases for this tenant (F-106): shared Redis, restarts and ABA safe."""
    tid = (tenant_id or "global").strip() or "global"
    previous = read_snapshot_status(tid)
    floor = int(previous.get("version") or 0)
    key = f"{_VERSION_COUNTER_PREFIX}{tid}"
    if database.redis_client is None:
        return floor + 1
    try:
        n = await redis_call(database.redis_client.incr, key)
        if n <= floor:
            n = floor + 1
            await redis_call(database.redis_client.set, key, str(n))
        return n
    except Exception as exc:  # noqa: BLE001 — publish must still bump the version
        logger.warning("edge policy version counter unreadable (%s); using floor+1", exc)
        return floor + 1


async def build_edge_policy_snapshot(tenant_id: str = "global") -> dict[str, Any]:
    """Read Redis sets, write bloom + exact files, update ``current.json`` atomically."""
    global _last_version
    if not config.EDGE_POLICY_ENABLED:
        return {"skipped": True, "reason": "EDGE_POLICY_ENABLED=false"}

    tid = (tenant_id or "global").strip() or "global"
    async with _rebuild_lock:
        if not await _acquire_snapshot_build_lock(tid):
            return {"skipped": True, "reason": "snapshot_build_lock_held"}
        stop_renew = asyncio.Event()
        renew_task = asyncio.create_task(
            _renew_snapshot_build_lock_loop(tid, stop_renew),
            name=f"edge_snapshot_lock_renew:{tid}",
        )
        try:
            lic_ctx = await get_license_context()
            # Same decision as the category routes (W2-PF28 / N23): what the console offers
            # is enforced at the edge. Community Lite includes categories without a payload.
            category_licensed = feature_entitled(lic_ctx, Feature.CATEGORY_BLOCKING)
            premium_meta: dict[str, Any] | None = None
            category_domains: list[str] = []
            # W2-PF12: read before the lists, so a change during this build always leads to another version.
            policy_generation = await _read_policy_generation(tid)

            try:
                (
                    allow_bloom_domains,
                    block_bloom_domains,
                    exact_allow,
                    exact_block,
                    scan_meta,
                    override_hosts,
                ) = await _load_domain_sets(tid)
            except OverridesUnreadable as exc:
                status = read_snapshot_status(tid)
                logger.error(
                    "Skipping edge snapshot rebuild — overrides unreadable (tenant=%s): %s",
                    tid,
                    exc,
                )
                # Do not heartbeat built_at: age gauge keeps rising → EdgePolicySnapshotStale
                # (same visibility as empty_redis_read leaving the previous manifest untouched).
                return {
                    "skipped": True,
                    "reason": "overrides_unreadable",
                    "previous_version": status.get("version"),
                    "error": str(exc)[:200],
                }
            except RuleExpiryUnreadable as exc:
                status = read_snapshot_status(tid)
                logger.error(
                    "Skipping edge snapshot rebuild — rule_expiry unreadable (tenant=%s): %s",
                    tid,
                    exc,
                )
                # Do not heartbeat built_at; previous snapshot (with expiry filtering) stays live.
                # Generation waiters retry on normal backoff; expiry waiter short-retries.
                return {
                    "skipped": True,
                    "reason": "rule_expiry_unreadable",
                    "previous_version": status.get("version"),
                    "error": str(exc)[:200],
                }

            if category_licensed:
                from ..categories import service as category_service

                category_domains, cat_meta = await category_service.load_all_category_block_domains(tid)
                if category_domains:
                    # Overrides still win: never re-add an overridden host via category blocks.
                    category_domains = [d for d in category_domains if d not in override_hosts]
                    cat_set = set(category_domains)
                    # W3 pf15-D / attempt16 item5: an allow-listed category target must leave
                    # AllowBloom / allow exact. Otherwise Wasm keeps local=Allow hit=AllowBloom
                    # and CONNECT defers to sidecar classify (~+5 s after bundle load) instead
                    # of L1 BlockExact on the new bundle.
                    allow_bloom_domains = [d for d in allow_bloom_domains if d not in cat_set]
                    exact_allow = [d for d in exact_allow if d not in cat_set]
                    block_bloom_domains = sorted(set(block_bloom_domains) | cat_set)
                    exact_block = sorted(set(exact_block) | cat_set)
                    scan_meta = dict(scan_meta)
                    scan_meta["allow_bloom_count"] = len(allow_bloom_domains)
                    scan_meta["category_block_count"] = len(category_domains)
                    scan_meta["category_l2_exact_count"] = len(category_domains)
                premium_meta = {"category_blocking": cat_meta}
            else:
                logger.info(
                    "Stripping premium snapshot data — category_blocking not in this edition (tenant=%s status=%s)",
                    tid,
                    lic_ctx.status.value,
                )

            tenant_bases = await load_tenant_wildcard_bases(tid)
            # W11 s07a: the end time of each timed tenant base the suffix table carries (none: field absent).
            suffix_allow_expires: dict[str, int] = {}
            # W3-X r3: omit expired appeal/tenant wildcards from L1 suffix rules.
            if tenant_bases:
                try:
                    wc_expiry = await _load_rule_expiry_map(tid)
                except RuleExpiryUnreadable as exc:
                    status = read_snapshot_status(tid)
                    logger.error(
                        "Skipping edge snapshot rebuild — rule_expiry unreadable "
                        "for wildcards (tenant=%s): %s",
                        tid,
                        exc,
                    )
                    return {
                        "skipped": True,
                        "reason": "rule_expiry_unreadable",
                        "previous_version": status.get("version"),
                        "error": str(exc)[:200],
                    }
                if wc_expiry:
                    wc_now = utc_now()
                    tenant_bases = {
                        b
                        for b in tenant_bases
                        if not _wildcard_base_expired(wc_expiry, b, now=wc_now)
                    }
                    # The edge stops a kept base at its end time, even while no build runs (FINDING
                    # W11-SUFFIX-EXPIRY-EDGE).
                    suffix_allow_expires = _suffix_allow_expires_ms_map(wc_expiry, tenant_bases)
            # W11-S05: hosts with a person or group rule. Unreadable is never "none": skip, the previous
            # snapshot (and its scoped set) stays live, as for unreadable overrides.
            try:
                scoped_fields = await scoped_set.load_scoped_bundle_fields(tid)
            except scoped_set.ScopedSetUnreadable as exc:
                status = read_snapshot_status(tid)
                swg_edge_scoped_set_unreadable_total.inc()
                logger.error(
                    "Skipping edge snapshot rebuild — scoped-host set unreadable (tenant=%s): %s",
                    tid,
                    exc,
                )
                # FINDING W11-SCOPED-BUILD-SKIPPED-NOT-SHOWN: why, for the bell (a reason code, never the host text).
                await _record_scoped_skip(
                    tid,
                    "scoped_set_invalid" if isinstance(exc, scoped_set.ScopedSetInvalid) else "scoped_set_unreadable",
                )
                return {
                    "skipped": True,
                    "reason": "scoped_set_unreadable",
                    "previous_version": status.get("version"),
                    "error": str(exc)[:200],
                }
            content_hash = compute_policy_content_hash(
                tenant_id=tid,
                allow_bloom_domains=allow_bloom_domains,
                block_bloom_domains=block_bloom_domains,
                exact_allow=exact_allow,
                exact_block=exact_block,
                tenant_wildcard_bases=tenant_bases,
                category_licensed=category_licensed,
                override_hosts=override_hosts,
                scoped=scoped_fields or None,
                suffix_allow_expires=suffix_allow_expires or None,
            )
            previous = read_snapshot_status(tid)
            if not publish_new_version(previous, content_hash, policy_generation):
                logger.info(
                    "Edge policy unchanged content_hash=%s — skip rebuild/patch/drain",
                    content_hash[:16],
                )
                # Redis token check immediately before the live write (plus fcntl + disk fence).
                if not await _holds_snapshot_build_lock(tid):
                    return {"skipped": True, "reason": "snapshot_build_lock_lost"}
                # Verified unchanged against Redis: treat snapshot as fresh (do not age from old built_at).
                heartbeat = dict(previous)
                heartbeat["built_at"] = utc_now().isoformat()
                prev_version = int(previous.get("version") or 0)
                wrote = await run_blocking(
                    _try_heartbeat_current_json,
                    _tenant_policy_dir(tid),
                    heartbeat,
                    generation=policy_generation,
                    version=prev_version,
                )
                if not wrote:
                    logger.warning(
                        "Skipping edge snapshot heartbeat — disk already has a newer snapshot "
                        "(tenant=%s gen=%s v%s)",
                        tid,
                        policy_generation,
                        prev_version,
                    )
                    return {"skipped": True, "reason": "stale_behind_disk"}
                swg_edge_snapshot_age_seconds.set(0.0)
                await _clear_scoped_skip(tid)  # the scoped set was read and the live bundle carries it
                # W11 s05b: the live bundle is unchanged; its trim count is the gauge (also after a restart).
                unchanged_trim = trimmed_allows_of(previous.get("bundle_trim"))
                if unchanged_trim is not None:
                    swg_edge_bundle_trimmed_allows.set(unchanged_trim)
                # content_unchanged covers the change number this build read.
                # Schedule-before-raise: a waiter that wakes on covered>=N and INCRs gen
                # must not make this build leave edge_policy_debounce (pf15-category-r3 / n22b).
                await _schedule_rebuild_if_generation_moved(tid, policy_generation)
                await raise_covered_change_number(tid, policy_generation)
                # The filter's runtime token lives in wasm_plugin_config.json and, copied from
                # it, in listeners.yaml. With an unchanged policy nothing else rewrites them, so
                # it is renewed here; without that it ran out 15 minutes after the last policy
                # change and the sidecar refused that filter config's decision batches (401).
                # A listeners.yaml that missed an earlier renewal (failed patch) is caught up.
                try:
                    tdir = _tenant_policy_dir(tid)
                    renewed = await run_blocking(renew_classify_jwt_in_wasm_plugin_config, tdir)
                    behind = not await run_blocking(
                        listeners_carry_classify_jwt_of, tdir / "wasm_plugin_config.json"
                    )
                    if renewed or behind:
                        await apply_wasm_plugin_envoy_patch(version=previous.get("version"))
                except Exception:
                    logger.warning("Renewing the filter's classify token failed (tenant=%s)", tid, exc_info=True)
                return {
                    "skipped": True,
                    "reason": "content_unchanged",
                    "content_hash": content_hash,
                    "version": previous.get("version"),
                    "built_at": heartbeat["built_at"],
                    "change_number": policy_generation,
                }

            if scan_meta["allow_total"] == 0 and scan_meta["block_total"] == 0 and not category_domains:
                status = read_snapshot_status(tid)
                if status.get("ready"):
                    logger.warning(
                        "Skipping empty edge snapshot rebuild — Redis returned no domains (tenant=%s)",
                        tid,
                    )
                    return {
                        "skipped": True,
                        "reason": "empty_redis_read",
                        "previous_version": status.get("version"),
                    }
            # W11 s07a round 2 (F7): the edge end times. Unreadable skips the build as the first read does (counter,
            # error log, no built_at heartbeat: EdgePolicySnapshotStale), before a version number is taken, so a skip
            # leaves nothing behind; an empty map would publish timed allows without their end times.
            try:
                _exp_map_for_edge = await _load_rule_expiry_map(tid)
            except RuleExpiryUnreadable as exc:
                status = read_snapshot_status(tid)
                logger.error(
                    "Skipping edge snapshot rebuild — rule_expiry unreadable for the edge end times (tenant=%s): %s",
                    tid,
                    exc,
                )
                return {
                    "skipped": True,
                    "reason": "rule_expiry_unreadable",
                    "previous_version": status.get("version"),
                    "error": str(exc)[:200],
                }
            allow_expires = _allow_expires_ms_map(
                _exp_map_for_edge,
                list(exact_allow) + list(allow_bloom_domains),
                now=utc_now(),
            )
            version = await _allocate_monotonic_version(tid)
            _last_version = version
            prefix = f"{tid}-v{version}"
            out_dir = _tenant_policy_dir(tid)

            # Compile versioned artifacts off-loop; publish live pointers only after a fence check
            # so a lock lost mid-build cannot overwrite current.json / wasm_plugin_config.json.
            compiled = await run_blocking(
                _compile_and_write_snapshot_files,
                tid=tid,
                version=version,
                content_hash=content_hash,
                prefix=prefix,
                out_dir=out_dir,
                allow_bloom_domains=allow_bloom_domains,
                block_bloom_domains=block_bloom_domains,
                exact_allow=exact_allow,
                exact_block=exact_block,
                scan_meta=scan_meta,
                tenant_wildcard_bases=tenant_bases,
                premium_meta=premium_meta,
                policy_generation=policy_generation,
                override_hosts=override_hosts,
                allow_expires=allow_expires,
                scoped_fields=scoped_fields,
                suffix_allow_expires=suffix_allow_expires,
            )
            # Redis token check immediately before the live write (plus fcntl + disk fence).
            if not await _holds_snapshot_build_lock(tid):
                logger.warning(
                    "Skipping edge snapshot publish — build lock lost mid-build (tenant=%s v%s)",
                    tid,
                    version,
                )
                return {"skipped": True, "reason": "snapshot_build_lock_lost", "version": version}

            l1_payload = compiled.pop("_l1_payload", None)
            compiled.pop("_l1_suffix_bytes", None)
            # W11 s05b: an empty map is a trim that left every timed allow out, not "use the whole map".
            published_allow_expires = compiled.pop("_allow_expires", allow_expires)
            published_suffix_allow_expires = compiled.pop("_suffix_allow_expires", suffix_allow_expires)
            floor_bytes = compiled.pop("_bundle_floor_bytes", None)
            if l1_payload is None:
                return {"skipped": True, "reason": "compile_incomplete", "version": version}
            # W11-S05 round 2 (F5): never publish a bundle the filter cannot read whole.
            bundle_bytes = await run_blocking(
                wasm_bundle.served_bundle_bytes_for_l1_payload,
                l1_payload,
                version=version,
                allow_expires=published_allow_expires,
                scoped_fields=scoped_fields,
                suffix_allow_expires=published_suffix_allow_expires,
            )
            over_limit = _bundle_size_skip(tid, version, bundle_bytes, floor_bytes)
            if over_limit is not None:
                return over_limit
            published, manifest = await run_blocking(
                _try_publish_live_snapshot_files,
                out_dir,
                manifest=compiled,
                version=version,
                content_hash=content_hash,
                l1_payload=l1_payload,
                generation=policy_generation,
                allow_expires=published_allow_expires,
                scoped_fields=scoped_fields,
                suffix_allow_expires=published_suffix_allow_expires,
            )
            if not published or manifest is None:
                logger.warning(
                    "Skipping edge snapshot publish — disk already has a newer snapshot "
                    "(tenant=%s gen=%s v%s)",
                    tid,
                    policy_generation,
                    version,
                )
                return {
                    "skipped": True,
                    "reason": "stale_behind_disk",
                    "version": version,
                    "change_number": policy_generation,
                }
            await _clear_scoped_skip(tid)
            if not category_licensed:
                manifest = _strip_premium_from_manifest(manifest)

            suffix_info = manifest.get("suffix") or {}
            logger.info(
                "Edge policy snapshot v%s tenant=%s allow_total=%s block_total=%s "
                "scanned=%s/%s suffix_rules=%s (dedicated=%s) dir=%s",
                version,
                tid,
                manifest["allow_count"],
                manifest["block_count"],
                scan_meta["allow_scanned"],
                scan_meta["block_scanned"],
                suffix_info.get("count", 0),
                suffix_info.get("allow_dedicated", 0),
                out_dir,
            )
            _update_snapshot_age_from_manifest(manifest)
            _record_published_trim(tid, version, manifest.get("bundle_trim"))
            # Schedule-before-raise: check for an uncovered newer gen while covered is
            # still the pre-publish watermark, then publish coverage (pf15-category-r3 / n22b).
            await _schedule_rebuild_if_generation_moved(tid, policy_generation)
            await raise_covered_change_number(tid, policy_generation)
            try:
                patch_result = await apply_wasm_plugin_envoy_patch(version=version)
                manifest["envoy_wasm_patch"] = patch_result
            except Exception as exc:
                logger.warning(
                    "Wasm Envoy auto-patch failed after snapshot v%s tenant=%s: %s",
                    version,
                    tid,
                    exc,
                    exc_info=True,
                )
                manifest["envoy_wasm_patch"] = {"ok": False, "error": str(exc)[:200]}
            manifest["change_number"] = policy_generation
            return manifest
        finally:
            # Arm rebuild for the next expires_at (independent of the leader sweep).
            try:
                arm_edge_expiry_rebuild(tid)
            except Exception:
                logger.debug(
                    "Could not arm edge expiry rebuild tenant=%s", tid, exc_info=True
                )
            stop_renew.set()
            renew_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await renew_task
            await _release_snapshot_build_lock(tid)


# ---------------------------------------------------------------------------------------------------------
# W11 (b) round 3 (FINDING W11-AGE-FREEZES-WHEN-UNREADABLE): the age the /metrics scrape sets (main.py).
# Appended at the end of the file so the line cites above (snapshot_builder.py:1993 in applied.py) stay valid.
#
# U, the seconds since this sidecar process started: psutil's create time of the process that imports this
# module, read once at import. main imports it at the top (through workers/edge_policy_snapshot.py), so under
# gunicorn preload_app (gunicorn_conf.py) that is the master's start, which every worker it forks keeps (also
# those --max-requests re-forks: a worker's own start would reset U and could keep it under the alert's 15
# minutes for good). Without preload it is the worker's own start. Never the first scrape.


def _process_start_time() -> float:
    try:
        import psutil

        return float(psutil.Process().create_time())
    except Exception as exc:  # noqa: BLE001 - the import time instead, the nearest later stamp
        logger.warning(
            "edge_policy_snapshot: process start time not readable (%s); counting from now", type(exc).__name__
        )
        return time.time()


_PROCESS_STARTED_AT = _process_start_time()
_age_unreadable_reason: str | None = None  # set while the age of current.json cannot be read (one warning)


def process_uptime_seconds() -> float:
    """Seconds since this sidecar process started (``_PROCESS_STARTED_AT``); never raises."""
    return max(0.0, time.time() - _PROCESS_STARTED_AT)


def _readable_snapshot_age() -> tuple[float | None, str]:
    """``(now - built_at, "")`` of the global ``current.json``, or ``(None, why)`` when it cannot be read:
    missing, not ready, no built_at, unparseable built_at, or the exception's type. Never the file's content."""
    try:
        status = read_snapshot_status()
        if not status.get("ready"):
            return None, "missing" if status.get("reason") == "current.json missing" else "not ready"
        built_at = status.get("built_at")
        if not built_at:
            return None, "no built_at"
        ts = parse_iso_utc(str(built_at))
        if ts is None:
            return None, "unparseable built_at"
        return max(0.0, (utc_now() - ts).total_seconds()), ""
    except Exception as exc:  # noqa: BLE001 - an age that cannot be read is not an age
        return None, type(exc).__name__


def refresh_snapshot_age_at_scrape() -> None:
    """Set ``swg_edge_snapshot_age_seconds`` to min(A, U) for the /metrics scrape. Reading never raises.

    A is the age of ``current.json`` when it reads ready with a parseable ``built_at``, else infinite; U is
    ``process_uptime_seconds()``. So an age that cannot be read reads U: after a long uptime it is large and
    EdgePolicySnapshotStale fires, never the last value kept; right after a start it counts from the start,
    so a box whose leader builds within the alert's 15 minutes does not alert. One warning per unreadable
    streak, naming the reason. The builder's own ``.set()`` calls are unchanged.
    """
    global _age_unreadable_reason
    uptime = process_uptime_seconds()
    age, why = _readable_snapshot_age()
    if age is None:
        if _age_unreadable_reason is None:
            logger.warning(
                "edge_policy_snapshot: swg_edge_snapshot_age_seconds: the age of current.json cannot be read (%s); "
                "the gauge reads the process uptime (%.0f s) until it can (logged once until it reads)",
                why,
                uptime,
            )
        _age_unreadable_reason = why
        swg_edge_snapshot_age_seconds.set(uptime)
        return
    _age_unreadable_reason = None
    swg_edge_snapshot_age_seconds.set(min(age, uptime))
