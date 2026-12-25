"""Policy exception expiry (W3-X / F-053 part).

Allow, block, override and appeal-wildcard entries may carry ``expires_at``. A
leader job removes expired entries through the normal remove paths so the admin
trail and policy-generation bump match a manual removal.

Decision path (W3-X r2): readers must call ``is_rule_active`` / ``is_expired_sync``
so an entry past ``expires_at`` stops applying immediately, independent of the
sweep and of the Redis leader. The sweep stays cleanup only.

W3-X r4: when ``swg:rule_expiry`` cannot be read, allows (and wildcards) fail
closed — they must not apply. Blocks and overrides may stay. Edge snapshot
builds must not publish on the same unread-meta condition.

W11 s07a round 3: a stored end time that is there but does not parse is read the
same way (``RuleExpiryUnparseable``), never as permanent. The edge snapshot
builder leaves such an allow out and still publishes.

W11 s07a round 3b (CTO): an override whose verdict is allow (or a verdict the reader
cannot tell) fails closed on such an end too; a block or rbi override stays. The
write parser's no-end words (``NO_END_WORDS``) are permanent on the read side as
well. The warning for a value that does not parse is logged once per kind and field
per process (bounded memo); the counter counts every read.

Setting knobs (unowned ``config.py``): ``RULE_EXPIRY_POLL_SECONDS`` (default 30).
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from prometheus_client import Counter

from . import database
from .auth import Identity, get_tenant_key
from .util.timezone import parse_iso_utc, utc_now

logger = logging.getLogger(__name__)

Kind = Literal["allow", "block", "override", "wildcard"]
KINDS: tuple[Kind, ...] = ("allow", "block", "override", "wildcard")

# Kinds that must not apply when expiry meta is unreadable (fail closed).
_FAIL_CLOSED_KINDS: frozenset[Kind] = frozenset({"allow", "wildcard"})

# W11 s07a round 3b (CTO): override verdicts that may stay on an end that cannot be read or does not parse. An allow
# override fails closed like an allow; a verdict the reader cannot tell (none given, missing, any other text) is read
# as an allow. ``rbi`` (open in isolation) is not an allow verdict, so it stays as a block does (W3-X r4).
_OVERRIDE_VERDICTS_THAT_STAY: frozenset[str] = frozenset({"block", "rbi"})

# W11 s07a round 3b: the words the write parser (``parse_expires_at``) takes for "no end time", matched after strip,
# case-insensitively. Every reader of ``swg:rule_expiry`` uses the same set through ``is_no_end_text``, so such a
# stored value is permanent on both sides; any other text that is not a time stays unparseable.
NO_END_WORDS: frozenset[str] = frozenset({"never", "none", "null"})

# W11 s07a round 3b: the warning for a stored end that does not parse is logged once per (site, kind, field) per
# process. The memo is bounded: past the cap it is cleared, so a field may be logged again. The counters count every
# read.
UNPARSEABLE_WARN_MEMO_CAP = 1024
_unparseable_warned: set[tuple[str, str, str]] = set()

# W11 s07a round 3: what the process overlay (and the snapshot builder's map) keeps for a stored end time that does
# not parse, told apart by identity (``is``). It is an end long past, so a reader that only compares times stops an
# allow; the readers here check for it first (``get_rule_expiry``, ``is_expired_sync``,
# ``repository.tenant_suffix_allow_state``, ``snapshot_builder._entry_expired``), so a block or an override stays.
UNPARSEABLE_END = datetime(1970, 1, 1, tzinfo=timezone.utc)

swg_rule_expiry_unparseable_total = Counter(
    "swg_rule_expiry_unparseable_total",
    "Stored policy end times (swg:rule_expiry) read on the sidecar that do not parse, by kind",
    ["kind"],
)


class RuleExpiryUnreadable(Exception):
    """Redis ``swg:rule_expiry`` could not be read.

    Decision path: allows/wildcards must not apply. Snapshot builder: do not publish.
    """


class RuleExpiryUnparseable(RuleExpiryUnreadable):
    """A stored ``swg:rule_expiry`` value is there but is not a time (W11 s07a round 3).

    Read as the unreadable case: allows/wildcards must not apply, blocks/overrides may stay; never permanent. The
    snapshot builder never raises it: it leaves such an allow out of the bundle and publishes.
    """


def is_no_end_text(text: str) -> bool:
    """True for a stored or written ``expires_at`` that is one of ``NO_END_WORDS`` (W11 s07a round 3b)."""
    return text.strip().lower() in NO_END_WORDS


def _fails_closed(kind: str, verdict: object = None) -> bool:
    """Whether a rule of ``kind`` must stop applying when its end cannot be read or does not parse.

    Allows and wildcards always (W3-X r4). An override unless its verdict is one of ``_OVERRIDE_VERDICTS_THAT_STAY``
    (W11 s07a round 3b): an allow override, or one whose verdict is not given or cannot be told, fails closed.
    """
    if kind in _FAIL_CLOSED_KINDS:
        return True
    if kind == "override":
        if isinstance(verdict, (bytes, bytearray)):
            verdict = verdict.decode("utf-8", errors="replace")
        return verdict not in _OVERRIDE_VERDICTS_THAT_STAY
    return False


def _first_unparseable_warning(site: str, kind: str, field: str) -> bool:
    """True the first time this process sees ``(site, kind, field)`` (W11 s07a round 3b); bounded memo."""
    key = (site, kind, field)
    if key in _unparseable_warned:
        return False
    if len(_unparseable_warned) >= UNPARSEABLE_WARN_MEMO_CAP:
        _unparseable_warned.clear()
    _unparseable_warned.add(key)
    return True


def _note_unparseable(kind: str, field: str) -> None:
    """Count one stored end time that does not parse, and log it once per kind and field (W11 s07a rounds 3, 3b).

    The counter has the kind only and counts every read.
    """
    swg_rule_expiry_unparseable_total.labels(kind=kind if kind in KINDS else "other").inc()
    if _first_unparseable_warning("sidecar", kind, field):
        logger.warning(
            "Rule end time does not parse kind=%s field=%s; read as unreadable, not permanent "
            "(logged once per field; swg_rule_expiry_unparseable_total counts every read)",
            kind,
            field,
        )


# Appeal-queue approvals default to seven days (brief W3-X).
APPEAL_DEFAULT_EXPIRY = timedelta(days=7)

# Bound for decision-time expiry (tests and report). Not the leader sweep.
DECISION_TIME_BOUND = "next policy lookup (≤ one Redis HGET of swg:rule_expiry)"

# Process-local overlay so sync replica checks (whitelist_local / blocklist_local)
# honour expiry without an await. Updated by set/clear and by async reads.
_local_expiry: dict[str, dict[str, datetime]] = {}

_SYSTEM = Identity(
    user_id="system",
    tenant_id="global",
    claims={"system": True},
    roles=["superadmin", "admin", "policy_editor"],
)


def _poll_seconds() -> int:
    raw = (os.getenv("RULE_EXPIRY_POLL_SECONDS") or "30").strip()
    try:
        return max(5, min(3600, int(raw)))
    except ValueError:
        return 30


def _meta_key(tenant_id: str) -> str:
    return get_tenant_key("swg:rule_expiry", tenant_id=tenant_id)


def _field(kind: Kind, domain: str) -> str:
    return f"{kind}:{domain}"


def parse_expires_at(value: str | datetime | None) -> datetime | None:
    """Parse an ISO-8601 expiry; ``None`` / empty / one of ``NO_END_WORDS`` means never."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text or is_no_end_text(text):
            return None
        dt = parse_iso_utc(text)
        if dt is None:
            raise ValueError(f"invalid expires_at: {text!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _cache_put(tenant_id: str, kind: Kind, domain: str, expires_at: datetime | None) -> None:
    tid = (tenant_id or "global").strip() or "global"
    field = _field(kind, domain)
    bucket = _local_expiry.setdefault(tid, {})
    if expires_at is None:
        bucket.pop(field, None)
        if not bucket:
            _local_expiry.pop(tid, None)
        return
    bucket[field] = expires_at


def _alias_candidates(kind: Kind, domain: str) -> list[str]:
    """Hosts whose expiry meta applies to ``domain`` (www aliases share one rule)."""
    d = (domain or "").lower().strip().rstrip(".")
    if not d:
        return []
    if kind == "wildcard":
        return [d]
    from .classifier_utils import www_alias_hosts

    return list(www_alias_hosts(d))


def is_expired_sync(
    tenant_id: str,
    kind: Kind,
    domain: str,
    *,
    now: datetime | None = None,
) -> bool:
    """True when the process-local overlay says ``expires_at`` is at or before ``now``.

    Missing overlay entry means permanent (not expired). Callers that only have the
    Redis set membership must use ``is_rule_active`` (async) so a cold process still
    consults ``swg:rule_expiry``. Www aliases share the stored host's expiry.

    W11 s07a round 3: an end time that did not parse (``UNPARSEABLE_END``) on any alias
    reads as ``is_rule_active`` reads it: an allow or wildcard has ended, a block has
    not. An override has ended too (round 3b): this reader has no verdict, so it reads
    it as an allow override.
    """
    tid = (tenant_id or "global").strip() or "global"
    when = now or utc_now()
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)
    bucket = _local_expiry.get(tid) or {}
    ends = [bucket.get(_field(kind, candidate)) for candidate in _alias_candidates(kind, domain)]
    if any(exp is UNPARSEABLE_END for exp in ends):
        return _fails_closed(kind)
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


async def is_rule_active(
    tenant_id: str,
    kind: Kind,
    domain: str,
    *,
    now: datetime | None = None,
    verdict: str | bytes | None = None,
) -> bool:
    """False when ``expires_at`` is at or before ``now``; True when permanent or unexpired.

    Independent of the leader sweep: reads ``swg:rule_expiry`` (or the local overlay
    populated by ``set_rule_expiry`` / prior reads). Bound: ``DECISION_TIME_BOUND``.
    Www aliases share the stored host's expiry so a bare ``example.com`` expiry also
    stops ``www.example.com`` from counting as a permanent allow.

    When ``swg:rule_expiry`` cannot be read (W3-X r4): allows and wildcards return
    False (fail closed); blocks and overrides return True (may stay).

    W11 s07a round 3: a stored end time that does not parse (``RuleExpiryUnparseable``)
    is read the same way, never as permanent. Every alias is read before the answer,
    so a live end on one alias never hides one that does not parse on the other.

    W11 s07a round 3b: ``verdict`` is the override's verdict, read by the caller from
    ``swg:overrides``. On an end that cannot be read or does not parse, an override
    stays only when that verdict is ``block`` or ``rbi``; an allow override, or one
    called without a verdict, returns False (``_fails_closed``).
    """
    when = now or utc_now()
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)
    try:
        saw_expiry = False
        active = False
        for candidate in _alias_candidates(kind, domain):
            exp = await get_rule_expiry(tenant_id, kind, candidate)
            if exp is None:
                continue
            saw_expiry = True
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp > when:
                active = True
        return active or not saw_expiry
    except RuleExpiryUnparseable:
        # get_rule_expiry counted and logged the read; the answer is the unreadable one.
        return not _fails_closed(kind, verdict)
    except RuleExpiryUnreadable:
        if _fails_closed(kind, verdict):
            logger.warning(
                "Rule expiry unreadable; refusing %s for %s (fail closed)",
                kind,
                domain,
            )
            return False
        logger.warning(
            "Rule expiry unreadable; keeping %s for %s (blocks/overrides may stay)",
            kind,
            domain,
        )
        return True


async def set_rule_expiry(
    tenant_id: str,
    kind: Kind,
    domain: str,
    expires_at: datetime | str | None,
) -> None:
    """Store or clear expiry for one policy entry."""
    key = _meta_key(tenant_id)
    field = _field(kind, domain)
    parsed = parse_expires_at(expires_at) if expires_at is not None else None
    _cache_put(tenant_id, kind, domain, parsed)
    if database.redis_client is None:
        return
    if parsed is None:
        await database.redis_client.hdel(key, field)
        return
    await database.redis_client.hset(key, field, parsed.isoformat())
    await ensure_rule_expiry_loop()


async def get_rule_expiry(tenant_id: str, kind: Kind, domain: str) -> datetime | None:
    """The stored end time of one entry, or None when it has none.

    Raises ``RuleExpiryUnreadable`` when ``swg:rule_expiry`` cannot be read, and
    ``RuleExpiryUnparseable`` (W11 s07a round 3) when a value is there but does not
    parse. That value is never cached as None (permanent): the overlay keeps
    ``UNPARSEABLE_END``, so a later read without Redis raises the same.
    """
    cached = (_local_expiry.get((tenant_id or "global").strip() or "global") or {}).get(
        _field(kind, domain)
    )
    if database.redis_client is None:
        if cached is UNPARSEABLE_END:
            raise RuleExpiryUnparseable(_field(kind, domain))
        return cached
    try:
        raw = await database.redis_client.hget(_meta_key(tenant_id), _field(kind, domain))
    except Exception as exc:
        logger.warning(
            "Could not read rule expiry kind=%s domain=%s: %s",
            kind,
            domain,
            exc,
            exc_info=True,
        )
        raise RuleExpiryUnreadable(str(exc)) from exc
    if not raw:
        _cache_put(tenant_id, kind, domain, None)
        return None
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    if is_no_end_text(text):
        # W11 s07a round 3b: one of the write parser's no-end words: no end time (permanent), as the writer reads it.
        _cache_put(tenant_id, kind, domain, None)
        return None
    exp = parse_iso_utc(text)
    if exp is None:
        _note_unparseable(kind, _field(kind, domain))
        _cache_put(tenant_id, kind, domain, UNPARSEABLE_END)
        raise RuleExpiryUnparseable(_field(kind, domain))
    _cache_put(tenant_id, kind, domain, exp)
    return exp


async def clear_rule_expiry(tenant_id: str, kind: Kind, domain: str) -> None:
    _cache_put(tenant_id, kind, domain, None)
    if database.redis_client is None:
        return
    await database.redis_client.hdel(_meta_key(tenant_id), _field(kind, domain))


def _parse_field(field: str) -> tuple[Kind, str] | None:
    if ":" not in field:
        return None
    kind, _, domain = field.partition(":")
    if kind not in KINDS or not domain:
        return None
    return kind, domain  # type: ignore[return-value]


async def _remove_one(kind: Kind, domain: str, tenant_id: str) -> None:
    """Invoke the normal remove path (trail + generation bump)."""
    principal = Identity(
        user_id="system",
        tenant_id=tenant_id,
        claims={"system": True, "reason": "rule_expiry"},
        roles=["superadmin", "admin", "policy_editor"],
    )
    if kind == "allow":
        from . import admin_whitelist
        from .models import DomainRequest

        await admin_whitelist.remove_whitelist(DomainRequest(domain=domain), principal)
    elif kind == "block":
        from . import admin
        from .models import DomainRequest

        await admin.remove_blocklist(DomainRequest(domain=domain), principal)
    elif kind == "override":
        from . import admin
        from .models import OverrideRemoveRequest

        await admin.remove_override(OverrideRemoveRequest(url=domain), principal)
    elif kind == "wildcard":
        from . import admin_wildcards
        from .models import DomainRequest

        await admin_wildcards.wildcards_remove(DomainRequest(domain=domain), principal)
    await clear_rule_expiry(tenant_id, kind, domain)


async def sweep_expired_rules(
    *,
    now: datetime | None = None,
    tenant_id: str = "global",
) -> list[dict[str, Any]]:
    """Remove every entry whose ``expires_at`` is at or before ``now``.

    Returns the list of removals ``{kind, domain, expires_at}``.

    W11 s07a round 3: an allow or wildcard whose stored end does not parse is removed
    too (``expires_at`` None in its row); a block with one stays. Each is counted
    (``swg_rule_expiry_unparseable_total``). Round 3b: an override with one is removed
    unless its verdict in ``swg:overrides`` is ``block`` or ``rbi`` (a missing verdict
    reads as an allow); when that verdict cannot be read this run, it is left for the
    next run. A no-end word (``NO_END_WORDS``) is no end time: kept, not counted.
    """
    if database.redis_client is None:
        return []
    when = now or utc_now()
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)

    raw = await database.redis_client.hgetall(_meta_key(tenant_id))
    if not raw:
        return []

    removed: list[dict[str, Any]] = []
    for field, value in raw.items():
        ftext = field.decode("utf-8", errors="replace") if isinstance(field, (bytes, bytearray)) else str(field)
        vtext = value.decode("utf-8", errors="replace") if isinstance(value, (bytes, bytearray)) else str(value)
        parsed = _parse_field(ftext)
        if not parsed:
            continue
        kind, domain = parsed
        exp = parse_iso_utc(vtext)
        if exp is None:
            if not vtext or is_no_end_text(vtext):
                continue
            # W11 s07a round 3 (UPDATE 1): an end that does not parse is counted; on an allow or wildcard it is
            # swept as ended (it no longer applies on the decision path either), a block stays. Round 3b: an
            # override by its verdict.
            _note_unparseable(kind, ftext)
            verdict = None
            if kind == "override":
                try:
                    verdict = await database.redis_client.hget(
                        get_tenant_key("swg:overrides", tenant_id=tenant_id), domain
                    )
                except Exception:
                    # Removal cannot be undone; the decision path reads the verdict itself and fails closed.
                    logger.warning(
                        "Rule expiry sweep: override verdict unreadable for %s; left for the next run",
                        domain,
                        exc_info=True,
                    )
                    continue
            if not _fails_closed(kind, verdict):
                continue
        else:
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp > when:
                continue
        try:
            await _remove_one(kind, domain, tenant_id)
            removed.append({"kind": kind, "domain": domain, "expires_at": exp.isoformat() if exp else None})
        except Exception:
            logger.exception("rule expiry remove failed kind=%s domain=%s", kind, domain)
    return removed


async def rule_expiry_task() -> None:
    """Leader-only poll loop; exits when background leadership is lost."""
    while True:
        if not database.background_leader:
            logger.info("Rule expiry task exiting (leadership lost)")
            break
        try:
            await sweep_expired_rules()
        except Exception:
            logger.exception("Rule expiry sweep error")
        try:
            # W4-H: audit timed_exception.expiry when a grant's end time has passed.
            from .identity.timed_exceptions import reconcile_expired_timed_exceptions

            await reconcile_expired_timed_exceptions()
        except Exception:
            logger.exception("Timed exception expiry reconcile error")
        if not await database.sleep_with_leader_check(_poll_seconds()):
            logger.info("Rule expiry task exiting during sleep (leadership lost)")
            break


_loop_started = False


async def ensure_rule_expiry_loop() -> None:
    """Start the leader poll loop once when this worker holds the lock."""
    global _loop_started
    if _loop_started or not database.background_leader:
        return
    from .async_runtime import create_tracked_task

    create_tracked_task(rule_expiry_task(), name="rule_expiry")
    _loop_started = True
