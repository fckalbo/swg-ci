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

Setting knobs (unowned ``config.py``): ``RULE_EXPIRY_POLL_SECONDS`` (default 30).
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from . import database
from .auth import Identity, get_tenant_key
from .util.timezone import parse_iso_utc, utc_now

logger = logging.getLogger(__name__)

Kind = Literal["allow", "block", "override", "wildcard"]
KINDS: tuple[Kind, ...] = ("allow", "block", "override", "wildcard")

# Kinds that must not apply when expiry meta is unreadable (fail closed).
_FAIL_CLOSED_KINDS: frozenset[Kind] = frozenset({"allow", "wildcard"})


class RuleExpiryUnreadable(Exception):
    """Redis ``swg:rule_expiry`` could not be read.

    Decision path: allows/wildcards must not apply. Snapshot builder: do not publish.
    """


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
    """Parse an ISO-8601 expiry; ``None`` / empty means never."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text or text.lower() in {"never", "none", "null"}:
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
    """
    tid = (tenant_id or "global").strip() or "global"
    when = now or utc_now()
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)
    bucket = _local_expiry.get(tid) or {}
    saw_expiry = False
    for candidate in _alias_candidates(kind, domain):
        exp = bucket.get(_field(kind, candidate))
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
) -> bool:
    """False when ``expires_at`` is at or before ``now``; True when permanent or unexpired.

    Independent of the leader sweep: reads ``swg:rule_expiry`` (or the local overlay
    populated by ``set_rule_expiry`` / prior reads). Bound: ``DECISION_TIME_BOUND``.
    Www aliases share the stored host's expiry so a bare ``example.com`` expiry also
    stops ``www.example.com`` from counting as a permanent allow.

    When ``swg:rule_expiry`` cannot be read (W3-X r4): allows and wildcards return
    False (fail closed); blocks and overrides return True (may stay).
    """
    when = now or utc_now()
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)
    try:
        saw_expiry = False
        for candidate in _alias_candidates(kind, domain):
            exp = await get_rule_expiry(tenant_id, kind, candidate)
            if exp is None:
                continue
            saw_expiry = True
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp > when:
                return True
        return not saw_expiry
    except RuleExpiryUnreadable:
        if kind in _FAIL_CLOSED_KINDS:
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
    cached = (_local_expiry.get((tenant_id or "global").strip() or "global") or {}).get(
        _field(kind, domain)
    )
    if database.redis_client is None:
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
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
    exp = parse_iso_utc(text)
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
        ftext = field.decode("utf-8") if isinstance(field, (bytes, bytearray)) else str(field)
        vtext = value.decode("utf-8") if isinstance(value, (bytes, bytearray)) else str(value)
        parsed = _parse_field(ftext)
        if not parsed:
            continue
        kind, domain = parsed
        exp = parse_iso_utc(vtext)
        if exp is None:
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp > when:
            continue
        try:
            await _remove_one(kind, domain, tenant_id)
            removed.append({"kind": kind, "domain": domain, "expires_at": exp.isoformat()})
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
