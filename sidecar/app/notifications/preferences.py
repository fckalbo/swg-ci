"""Per-admin notification preferences (P4-a, founder pack doc 21 §2).

Each admin chooses, per category, how often they hear about it: immediate, hourly, daily, weekly or
off. The **System** category (anything that touches the appliance itself: protection down, disk,
database, remote browser, critical certificate, licence expired, alert delivery failing, directory
sync held) is locked to immediate: the server enforces it whatever the client sends.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from .. import database

_COLLECTION = "notification_prefs"

FREQUENCIES = ("immediate", "hourly", "daily", "weekly", "off")
LANGUAGES = ("en", "fr")
SHARED_PREFIX = "shared:"
CHANNELS = ("email",)
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

# category id -> (default frequency, locked)
CATEGORIES: dict[str, tuple[str, bool]] = {
    "system": ("immediate", True),
    "security": ("immediate", False),
    "licence": ("daily", False),
    "identity": ("daily", False),
    "devices": ("daily", False),
    "reports": ("weekly", False),
    # W8 bell: data leak flags (count only); its own category so a security analyst's bell can be scoped to it.
    "dlp": ("daily", False),
    # W11 s4 (D1): a person given more than their group. Admin and superadmin only (ROLE_ONLY_CATEGORIES).
    "rules": ("immediate", False),
}
# Categories only some roles may see: the bell (scope.hidden_for) and e-mail (normalize) read this one map.
ROLE_ONLY_CATEGORIES: dict[str, frozenset[str]] = {"rules": frozenset({"admin", "superadmin"})}

# CTO 2b Q4 (b): the roles behind rules e-mail are refreshed on GET /preferences and on the bell summary.
# They expire 7 days after the last refresh (rules mail then stops); a write happens only on a change or once a day.
ROLES_TTL = timedelta(days=7)
ROLES_REWRITE_AFTER = timedelta(days=1)
_ROLES_MEMO_SECONDS = 3600.0
_ROLES_MEMO_MAX = 10_000  # W8: bounded; past it the memo starts again (it only saves database round trips)
_ROLES_WRITE_TIMEOUT_SECONDS = 1.0
_ROLES_BACKOFF_SECONDS = 60.0  # lead, 25 Dec: after a failed or timed-out refresh, no new attempt for 60 s
_roles_memo: dict[str, tuple[tuple[str, ...], float]] = {}
_roles_backoff_until = 0.0  # one value for the worker: a database outage is not per person

# notification name -> category. Unknown names: critical -> system, otherwise security.
_NAME_CATEGORY: dict[str, str] = {
    **dict.fromkeys(
        (
            "HostDiskSpaceCritical", "HostDiskSpaceLow", "HostDiskWillFillIn6h",
            "MongoReplicaSetNoPrimary", "MongoReplicaSetMemberDown",
            "NoHealthySidecar", "SidecarDown", "EnvoyDown", "EnvoyRestarted", "EdgePolicyChangeLag",
            # W11 (b): the gateways' policy is not being checked (availability, like EdgePolicyChangeLag).
            "EdgePolicySnapshotStale",
            "SyntheticGatewayDown", "HighTritonTimeoutRate", "AiChecksFailing", "AiPageModelBusy",
            "InternetUnreachable", "InternetDnsNotAnswering", "InternetCheckNotRunning",

            "CircuitBreakerOpen", "CertificateExpiryCritical", "CertRenewalFailing", "CertRotatorDown",
            "DeviceControlPlaneCertificateExpiryWarning", "DeviceControlPlaneCertificateExpiryCritical",
            "DeviceControlPlaneCertificateUnreadable",
            "InspectionCertificateUnreadable", "cert.leaf_unreadable", "RbiHopUnreachable",
            "BlockyDown", "ClamAVDown", "dataplane.envoy_not_ready", "cert.leaf_critical",
            "rbi.unavailable", "licence.expired", "licence.invalid", "identity.sync_held",
            "alert.delivery_failing", "alert.dispatch_crashing", "system.selftest_failed",
            "alert.chat_failing", "alert.snmp_failing",
            # W11 s05b: allow entries left out of the proxy's policy bundle (availability, like EdgePolicyChangeLag).
            "edge.bundle_trimmed",
            # W9 rule 7 notices: a delivery that stopped, as alert.chat_failing (immediate mail + chat).
            "siem.delivery_failing", "metrics.push_failing",
            # The management egress is closed: SIEM, PagerDuty / Slack / webhook, chat and relay mail are held.
            "siem.export_path_not_ready", "alerts.notify_path_not_ready",
        ),
        "system",
    ),
    "edge.build_skipped": "system",
    **dict.fromkeys(("CertificateExpiryWarning", "cert.leaf_expiring"), "system"),
    # W6F-LABA-ALERTS: outages of the appliance itself (alert-rules-w6f-outage.yml).
    **dict.fromkeys(
        ("MongoDBDown", "KeycloakDown", "ApplianceRestarted", "ApplianceClockSetBack", "MonitoringNotRecording"),
        "system",
    ),
    **dict.fromkeys(
        ("licence.grace", "licence.expiring", "licence.seats_full", "licence.seats_high", "licence.clock_behind"),
        "licence",
    ),
    **dict.fromkeys(
        (
            "identity.ldap_unreachable",
            "identity.kerberos_unhealthy",
            "identity.sync_failed",
            "identity.directory_drift",
            # W11 slice 3 round 3 / 3b: the directory group list items.
            "identity.groups_kept_previous",
            "identity.groups_stale",
            # Round 4: the directory is above the member index envelope.
            "identity.directory_over_envelope",
            # Round 5: no group index could be built or loaded.
            "identity.group_index_not_loaded",
        ),
        "identity",
    ),
    "endpoint.unreachable": "devices",
    **dict.fromkeys(("licence.unverified", "licence.clock_reset"), "system"),  # W6F LABA-12 round 3
    "agent.not_checked_in": "devices",
    "dlp.files_flagged": "dlp",
    "security.lookalike_blocked": "security",
    "mail.sync_failed": "security",
    "SwgAlertDeliveryDrill": "system",
    "SwgNotifyEmailDrill": "system",
    "system.directory_unreachable": "system",  # LABA-11: reaches chat (dispatch.CHAT_CATEGORIES)
    **dict.fromkeys(("rules.more_than_group", "rules.more_than_group.import"), "rules"),  # W11 s4 D1
    # W7 rule 7: endpoint activity rows turned off but still stored, a lost trail row, a retention not applied.
    **dict.fromkeys(
        ("endpoint_activity.wipe_overdue", "endpoint_activity.trail_lost", "endpoint_activity.retention_failing"),
        "system",
    ),
}


def category_for(name: str, severity: str = "warning") -> str:
    if name in _NAME_CATEGORY:
        return _NAME_CATEGORY[name]
    return "system" if severity == "critical" else "security"


def default_prefs(email: str = "") -> dict[str, Any]:
    return {
        "email": email,
        "categories": {
            cid: {"frequency": freq, "channels": ["email"], "locked": locked}
            for cid, (freq, locked) in CATEGORIES.items()
        },
        "daily_time": "08:00",
        "weekly_day": "mon",
        "lang": "en",
        "quiet_hours": {"enabled": False, "start": "20:00", "end": "07:00"},
    }


def _valid_hhmm(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 5 or value[2] != ":":
        return False
    hh, mm = value[:2], value[3:]
    return hh.isdigit() and mm.isdigit() and int(hh) < 24 and int(mm) < 60


def normalize(
    raw: dict[str, Any] | None,
    *,
    email_fallback: str = "",
    lock_email_to_fallback: bool = False,
    console_roles: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Merge user input onto defaults; enforce the System lock and valid values. Never raises.

    ``lock_email_to_fallback`` (P-g): when True, ignore a foreign address and keep the account email.
    ``console_roles`` (W11 s4): a role-only category without its role is off and locked. None reads the
    server-written roles of a stored personal row (:func:`recorded_roles`); a shared mailbox never has any.
    """
    raw = raw if isinstance(raw, dict) else {}
    out = default_prefs(email_fallback)
    email = str(raw.get("email") or "").strip()
    if lock_email_to_fallback and email_fallback:
        out["email"] = email_fallback
    elif email and "@" in email and len(email) <= 254 and " " not in email:
        out["email"] = email
    cats = raw.get("categories") if isinstance(raw.get("categories"), dict) else {}
    for cid, (_default, locked) in CATEGORIES.items():
        want = cats.get(cid) if isinstance(cats.get(cid), dict) else {}
        freq = str(want.get("frequency") or out["categories"][cid]["frequency"])
        channels = [c for c in (want.get("channels") or ["email"]) if c in CHANNELS]
        if locked:
            freq = "immediate"  # founder rule: appliance problems are never slowed down or muted
            channels = channels or ["email"]
        elif freq not in FREQUENCIES:
            freq = out["categories"][cid]["frequency"]
        out["categories"][cid] = {"frequency": freq, "channels": channels, "locked": locked}
    if console_roles is None:
        roles = recorded_roles(raw)
    else:
        roles = {str(r).strip() for r in console_roles if isinstance(r, str) and str(r).strip()}
    for cid, allowed in ROLE_ONLY_CATEGORIES.items():
        if not roles & allowed:
            out["categories"][cid] = {"frequency": "off", "channels": [], "locked": True}
    if _valid_hhmm(raw.get("daily_time")):
        out["daily_time"] = raw["daily_time"]
    if str(raw.get("weekly_day") or "") in WEEKDAYS:
        out["weekly_day"] = raw["weekly_day"]
    if str(raw.get("lang") or "") in LANGUAGES:
        out["lang"] = raw["lang"]
    q = raw.get("quiet_hours") if isinstance(raw.get("quiet_hours"), dict) else {}
    out["quiet_hours"] = {
        "enabled": bool(q.get("enabled", False)),
        "start": q.get("start") if _valid_hhmm(q.get("start")) else "20:00",
        "end": q.get("end") if _valid_hhmm(q.get("end")) else "07:00",
    }
    return out


def _coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[_COLLECTION]


def recorded_roles(raw: dict[str, Any], *, now: datetime | None = None) -> set[str]:
    """The roles a stored personal row may use for a role-only category. None for a shared mailbox, none without
    a refresh time, none 7 days after the last refresh (fail closed)."""
    if raw.get("kind") == "shared" or str(raw.get("_id") or "").startswith(SHARED_PREFIX):
        return set()
    at, roles = raw.get("console_roles_at"), raw.get("console_roles")
    if not isinstance(at, datetime) or not isinstance(roles, list):
        return set()
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    if (now or datetime.now(UTC)) - at > ROLES_TTL:
        return set()
    return {r for r in roles if isinstance(r, str)}


async def refresh_console_roles(user_id: str, roles: Iterable[str], *, now: datetime | None = None) -> bool:
    """Record this session's console roles on its existing row; never creates one (no row, no mail).

    Bounded to 1 s. A failure or the bound raises, and no new attempt is made on this worker for 60 s, so a
    database outage adds the bound at most once a minute (the roles only age out meanwhile: fail closed).
    """
    global _roles_backoff_until
    wanted = sorted({str(r).strip() for r in roles if str(r).strip()})
    if not user_id or user_id.startswith(SHARED_PREFIX):
        return False
    memo = _roles_memo.get(user_id)
    if memo and memo[0] == tuple(wanted) and time.monotonic() - memo[1] < _ROLES_MEMO_SECONDS:
        return False  # this worker checked within the hour: no database round trip
    if time.monotonic() < _roles_backoff_until:
        return False  # a refresh failed under 60 s ago: no new attempt
    coll = _coll()
    if coll is None:
        return False
    now = now or datetime.now(UTC)
    try:
        res = await asyncio.wait_for(
            coll.update_one(
                {"_id": user_id, "$or": [{"console_roles": {"$ne": wanted}},
                                         {"console_roles_at": {"$not": {"$gte": now - ROLES_REWRITE_AFTER}}}]},
                {"$set": {"console_roles": wanted, "console_roles_at": now}},
            ),
            _ROLES_WRITE_TIMEOUT_SECONDS,
        )
    except Exception:
        _roles_backoff_until = time.monotonic() + _ROLES_BACKOFF_SECONDS
        raise  # the route logs it
    if len(_roles_memo) >= _ROLES_MEMO_MAX:
        _roles_memo.clear()
    _roles_memo[user_id] = (tuple(wanted), time.monotonic())
    return getattr(res, "modified_count", 0) == 1


async def get_prefs(
    user_id: str, *, email_fallback: str = "", console_roles: Iterable[str] | None = None
) -> dict[str, Any]:
    coll = _coll()
    doc = await coll.find_one({"_id": user_id}) if coll is not None else None
    return normalize(doc or {}, email_fallback=email_fallback, console_roles=console_roles)


async def save_prefs(
    user_id: str,
    raw: dict[str, Any],
    *,
    email_fallback: str = "",
    lock_email_to_fallback: bool = False,
    console_roles: Iterable[str] | None = None,
) -> dict[str, Any]:
    """``console_roles``: the session's roles, recorded for rules e-mail (W11 s4); a client never sends them."""
    roles = None if console_roles is None else sorted({str(r).strip() for r in console_roles if str(r).strip()})
    prefs = normalize(
        raw,
        email_fallback=email_fallback,
        lock_email_to_fallback=lock_email_to_fallback,
        console_roles=() if roles is None else roles,
    )
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: preferences not saved")
    now = datetime.now(UTC)
    recorded = {} if roles is None else {"console_roles": roles, "console_roles_at": now}
    await coll.update_one(
        {"_id": user_id}, {"$set": {**prefs, "updated_at": now, **recorded}}, upsert=True
    )
    return prefs


# ---- Shared recipients (superadmin): a team mailbox that gets notifications like an admin does ----
# Stored in the same collection with _id "shared:<email>" so the dispatcher treats them the same.


def valid_email(v: str) -> bool:
    v = (v or "").strip()
    return bool(v) and "@" in v and len(v) <= 254 and not any(c in v for c in " \r\n,;<>")


async def list_shared() -> list[dict[str, Any]]:
    coll = _coll()
    if coll is None:
        return []
    rows = await coll.find({"_id": {"$regex": "^shared:"}}).to_list(length=100)
    return [{**normalize(r), "id": r["_id"]} for r in rows]


async def save_shared(raw: dict[str, Any], *, actor: str) -> dict[str, Any]:
    email = str(raw.get("email") or "").strip().lower()
    if not valid_email(email):
        raise ValueError("a valid email address is required")
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: recipient not saved")
    prefs = normalize({**raw, "email": email}, console_roles=())
    doc_id = f"{SHARED_PREFIX}{email}"
    await coll.update_one(
        {"_id": doc_id},
        {"$set": {**prefs, "kind": "shared", "updated_at": datetime.now(UTC), "updated_by": actor}},
        upsert=True,
    )
    return {**prefs, "id": doc_id}


async def delete_shared(doc_id: str) -> bool:
    if not doc_id.startswith(SHARED_PREFIX):
        return False
    coll = _coll()
    if coll is None:
        return False
    res = await coll.delete_one({"_id": doc_id})
    return res.deleted_count == 1
