"""Per-admin notification preferences (P4-a, founder pack doc 21 §2).

Each admin chooses, per category, how often they hear about it: immediate, hourly, daily, weekly or
off. The **System** category (anything that touches the appliance itself: protection down, disk,
database, remote browser, critical certificate, licence expired, alert delivery failing, directory
sync held) is locked to immediate: the server enforces it whatever the client sends.
"""

from __future__ import annotations

from datetime import UTC, datetime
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
}

# notification name -> category. Unknown names: critical -> system, otherwise security.
_NAME_CATEGORY: dict[str, str] = {
    **dict.fromkeys(
        (
            "HostDiskSpaceCritical", "HostDiskSpaceLow", "HostDiskWillFillIn6h",
            "MongoReplicaSetNoPrimary", "MongoReplicaSetMemberDown",
            "NoHealthySidecar", "SidecarDown", "EnvoyDown", "EnvoyRestarted", "EdgePolicyChangeLag",
            "SyntheticGatewayDown", "HighTritonTimeoutRate", "AiChecksFailing", "AiPageModelBusy",
            "InternetUnreachable", "InternetDnsNotAnswering", "InternetCheckNotRunning",

            "CircuitBreakerOpen", "CertificateExpiryCritical", "CertRenewalFailing", "CertRotatorDown",
            "DeviceControlPlaneCertificateExpiryWarning", "DeviceControlPlaneCertificateExpiryCritical",
            "DeviceControlPlaneCertificateUnreadable",
            "InspectionCertificateUnreadable", "cert.leaf_unreadable", "Goblin hopUnreachable",
            "BlockyDown", "ClamAVDown", "dataplane.envoy_not_ready", "cert.leaf_critical",
            "rbi.unavailable", "licence.expired", "licence.invalid", "identity.sync_held",
            "alert.delivery_failing", "alert.dispatch_crashing", "system.selftest_failed",
            "alert.chat_failing", "alert.snmp_failing",
            # W11 s05b: allow entries left out of the proxy's policy bundle (availability, like EdgePolicyChangeLag).
            "edge.bundle_trimmed",
        ),
        "system",
    ),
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
) -> dict[str, Any]:
    """Merge user input onto defaults; enforce the System lock and valid values. Never raises.

    ``lock_email_to_fallback`` (P-g): when True, ignore a foreign address and keep the account email.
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


async def get_prefs(user_id: str, *, email_fallback: str = "") -> dict[str, Any]:
    coll = _coll()
    doc = await coll.find_one({"_id": user_id}) if coll is not None else None
    return normalize(doc or {}, email_fallback=email_fallback)


async def save_prefs(
    user_id: str,
    raw: dict[str, Any],
    *,
    email_fallback: str = "",
    lock_email_to_fallback: bool = False,
) -> dict[str, Any]:
    prefs = normalize(
        raw,
        email_fallback=email_fallback,
        lock_email_to_fallback=lock_email_to_fallback,
    )
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: preferences not saved")
    await coll.update_one(
        {"_id": user_id}, {"$set": {**prefs, "updated_at": datetime.now(UTC)}}, upsert=True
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
    prefs = normalize({**raw, "email": email})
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
