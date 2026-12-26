"""Endpoint activity sensor rules (W7 AS-1; design §3.8, §4.1, §4.6).

The switches, in order; each must be on:
1. install flag ``AMASTAN_ACTIVITY_SENSOR_ALLOWED`` (``config``; default off; the console cannot override);
2. box switch (superadmin; default off; audited) — ``activity.box.on`` in the endpoint switch document;
3. licence feature ``endpoint_activity`` (in every minted pack; no licence or an expired one reads off);
4. group switch, per directory group (default off) — ``activity.groups.<group key>.on``;
5. the session gate on the PC (agent side).

Who is in a group: directory group members, matched by SID; a directory user without a SID is matched
by ``NETBIOS\\sAMAccountName`` instead (never a local account of the PC). With no directory sync the
sensor cannot be turned on. There is no "everyone on the box" switch.

This module reads ``endpoint_switches`` (key ``activity``) and never owns the document.

W7 AS-2: the retention is the ``endpoint_activity`` store of Settings > Retention (default 30, range
7–90, clamped here), and who is enabled comes through the desired-state cache (``cache``).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

from .. import config
from .. import endpoint_switches
from . import cache
from ..licensing.entitlements import effective_enabled_features
from ..licensing.schema import Feature
from ..licensing.store import resolve_license_context

logger = logging.getLogger(__name__)

KEY = "activity"
BLOCK_VERSION = 1
FEATURE = Feature.ENDPOINT_ACTIVITY
KINDS = ("program_start", "file_usb_write", "file_sync_write")
LANGS = ("en", "fr", "ar")
# "expired": no authenticated answer for 24 h; the PC records nothing new and keeps its spool.
ACTIVITY_STATES = ("off", "armed", "notice_pending", "collecting", "expired")
# Optional per-session state (contract v1 additive amendment, CTO ruling on AS-4).
SESSION_USER_STATES = ("not_listed", "notice_pending", "collecting", "tray_closed")
SENSOR_FIELDS = ("etw_lost", "dropped_full", "dropped_age", "deleted_on_off", "storm_collapsed", "source_restarts")
# D14: 30 days by default, admin range 7–90 (Settings > Retention, store ``endpoint_activity``).
RETENTION_STORE_ID = "endpoint_activity"
RETENTION_DEFAULT_DAYS = 30
RETENTION_MIN_DAYS = 7
RETENTION_MAX_DAYS = 90

MAX_SESSION_USERS = 64
MAX_ACCOUNT = 256
_SID_RE = re.compile(r"^S-1-\d+(-\d+){1,15}$", re.IGNORECASE)
# Service accounts (contract heartbeat rule): SYSTEM, LOCAL SERVICE, NETWORK SERVICE, NT SERVICE\*,
# window-manager and font-driver accounts.
_SERVICE_SIDS = frozenset({"s-1-5-18", "s-1-5-19", "s-1-5-20"})
_SERVICE_SID_PREFIXES = ("s-1-5-80-", "s-1-5-90-", "s-1-5-96-")
_SERVICE_DOMAINS = frozenset({"nt authority", "nt service", "window manager", "font driver host", "builtin"})

NEEDS_DIRECTORY_SYNC = (
    "Endpoint activity needs directory sync with groups. Turn on group sync in the directory sync "
    "settings, run a sync, then try again."
)
INSTALL_FLAG_OFF = "This box was installed with endpoint activity off. It cannot be turned on here."
NOT_LICENSED = "The licence on this box does not include endpoint activity."


def off_block() -> dict[str, Any]:
    """The only off form: exactly ``{"v": 1, "on": false}``."""
    return {"v": BLOCK_VERSION, "on": False}


def install_allowed() -> bool:
    return bool(getattr(config, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False) is True)


def licensed(ctx: Any) -> bool:
    """The edition's effective features include ``endpoint_activity``: only a valid licence that lists it
    (no licence file and an expired licence read off). Not opened by ``SWG_LICENSE_ENFORCE=0``: this
    switch is an off switch first."""
    try:
        return FEATURE.value in effective_enabled_features(ctx)
    except Exception as exc:  # noqa: BLE001 - an unreadable licence context is off
        logger.warning("endpoint activity licence check failed, reading off: %s", type(exc).__name__)
        return False


async def licensed_now() -> bool:
    try:
        ctx = await resolve_license_context()
    except Exception as exc:  # noqa: BLE001 - licence store down is off
        logger.warning("endpoint activity licence unreadable, reading off: %s", type(exc).__name__)
        return False
    return licensed(ctx)


def clamp_retention_days(days: Any) -> int:
    """7–90 (founder D14). A value that is not a day count is the default."""
    if isinstance(days, bool) or not isinstance(days, int):
        days = RETENTION_DEFAULT_DAYS
    return max(RETENTION_MIN_DAYS, min(RETENTION_MAX_DAYS, int(days)))


async def retention_days_now() -> int:
    """The saved Endpoint activity retention, clamped to 7–90. Raises when the saved value cannot be
    read (the desired state then reads off, the ingest answers 503). Without a Redis client there is
    no saved value: the default."""
    from .. import database, retention_settings

    if database.redis_client is None:
        return clamp_retention_days(retention_settings.install_days(RETENTION_STORE_ID))
    return clamp_retention_days(await retention_settings.effective_days(RETENTION_STORE_ID))


# ---------------------------------------------------------------- the activity key of the switch document


@dataclass
class ActivitySettings:
    box_on: bool = False
    groups_on: list[str] = field(default_factory=list)
    notice: dict[str, Any] = field(default_factory=lambda: {"version": 1, "contact": "", "lang": "en"})
    changed_at: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    rev: int = 0


def parse_settings(raw: dict[str, Any] | None, *, rev: int = 0) -> ActivitySettings:
    """Read the ``activity`` block. Anything that is not exactly ``true`` is off; unknown keys ignored."""
    if not isinstance(raw, dict):
        return ActivitySettings()
    box = raw.get("box") if isinstance(raw.get("box"), dict) else {}
    groups = raw.get("groups") if isinstance(raw.get("groups"), dict) else {}
    on = [str(k) for k, g in groups.items() if isinstance(g, dict) and g.get("on") is True]
    notice_raw = raw.get("notice") if isinstance(raw.get("notice"), dict) else {}
    version = notice_raw.get("version")
    lang = notice_raw.get("lang")
    notice = {
        "version": version if isinstance(version, int) and not isinstance(version, bool) and version > 0 else 1,
        "contact": str(notice_raw.get("contact") or "")[:200],
        "lang": lang if lang in LANGS else "en",
    }
    changed = raw.get("changed_at")
    return ActivitySettings(
        box_on=box.get("on") is True,
        groups_on=on,
        notice=notice,
        changed_at=changed if isinstance(changed, str) else "",
        raw=raw,
        rev=rev,
    )


async def load_settings(tenant_id: str) -> ActivitySettings:
    """Off (defaults) when the document is missing, of an unknown ``v``, or unreadable."""
    doc = await endpoint_switches.read_document(tenant_id)
    block = (doc or {}).get(KEY)
    return parse_settings(block if isinstance(block, dict) else None, rev=endpoint_switches.revision(doc))


async def session_users_storable(tenant_id: str) -> bool:
    """Heartbeat ``session_users`` are kept only while the install flag and the box switch are on."""
    if not install_allowed():
        return False
    return (await load_settings(tenant_id)).box_on


# ---------------------------------------------------------------- session users (heartbeat, desired state)


def is_service_sid(sid: str) -> bool:
    low = (sid or "").strip().lower()
    return low in _SERVICE_SIDS or low.startswith(_SERVICE_SID_PREFIXES)


def clean_session_users(raw: Any) -> list[dict[str, Any]]:
    """Interactive users only: a SID that parses and is not a service account, session id ≥ 1.

    The contract fields (``sid``, ``account``, ``session_id``, and ``state`` when it is one of
    ``SESSION_USER_STATES``); at most 64; one per (SID, session). Anything else is dropped, never stored."""
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for item in raw:
        if len(out) >= MAX_SESSION_USERS:
            break
        if not isinstance(item, dict):
            continue
        sid, account, session = item.get("sid"), item.get("account"), item.get("session_id")
        if not isinstance(sid, str) or not _SID_RE.match(sid.strip()) or is_service_sid(sid):
            continue
        if not isinstance(session, int) or isinstance(session, bool) or session < 1:
            continue
        account_text = account.strip()[:MAX_ACCOUNT] if isinstance(account, str) else ""
        domain = account_text.split("\\", 1)[0].strip().lower() if "\\" in account_text else ""
        if domain in _SERVICE_DOMAINS:
            continue
        key = (sid.strip().lower(), session)
        if key in seen:
            continue
        seen.add(key)
        row: dict[str, Any] = {"sid": sid.strip(), "account": account_text, "session_id": session}
        state = item.get("state")
        if isinstance(state, str) and state in SESSION_USER_STATES:
            row["state"] = state
        out.append(row)
    return out


def heartbeat_fields(raw: Any, *, storable: bool) -> dict[str, Any]:
    """Endpoint fields from a heartbeat body (contract ``heartbeat``). A value of ``None`` means unset.

    ``activity_state`` and ``activity_sensor`` are not personal and are kept when valid. ``session_users``
    is kept only when ``storable`` (box switch on); otherwise, and when the PC stopped sending it, the
    stored list is removed."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    state = raw.get("activity_state")
    if isinstance(state, str) and state in ACTIVITY_STATES:
        out["activity_state"] = state
    sensor = raw.get("activity_sensor")
    if isinstance(sensor, dict):
        counters = {
            k: sensor[k]
            for k in SENSOR_FIELDS
            if isinstance(sensor.get(k), int) and not isinstance(sensor.get(k), bool) and 0 <= sensor[k] < 2**53
        }
        if counters:
            out["activity_sensor"] = counters
    users = clean_session_users(raw.get("session_users")) if storable else []
    out["activity_session_users"] = users if users else None
    return out


# ---------------------------------------------------------------- who is enabled


def group_key(group: Any) -> str:
    """The switch key of a directory group: its SID, else its objectGUID (never a DN: it may hold dots)."""
    return str(getattr(group, "sid", "") or getattr(group, "object_guid", "") or "").strip()


@dataclass
class EnabledPeople:
    sids: set[str] = field(default_factory=set)
    sam_names: set[str] = field(default_factory=set)  # directory users without a SID (fallback)

    def matches(self, user: dict[str, Any], *, hostname: str = "") -> bool:
        sid = str(user.get("sid") or "").strip().lower()
        if sid and sid in self.sids:
            return True
        account = str(user.get("account") or "")
        if "\\" not in account:
            return False
        domain, sam = (part.strip().lower() for part in account.split("\\", 1))
        host = (hostname or "").strip().split(".")[0].lower()
        if not domain or domain == "." or domain in _SERVICE_DOMAINS or (host and domain in (host, host[:15])):
            return False  # a local account of the PC is not the directory person
        if not host:
            return False  # hostname unknown: a local account cannot be told apart, so a name never matches
        return bool(sam) and sam in self.sam_names


async def directory_ready(tenant_id: str) -> bool:
    """Directory sync has brought groups and users onto the box."""
    from ..directory_sync import store as dstore

    groups = await dstore.list_groups(tenant_id, members=False, limit=1)  # rows only: do groups exist
    if not groups:
        return False
    snap = await dstore.load_snapshot(tenant_id)
    return bool(snap is not None and snap.users)


async def find_group(tenant_id: str, key: str) -> Any | None:
    from ..directory_sync import store as dstore

    want = (key or "").strip().lower()
    for group in await dstore.list_groups(tenant_id, members=False, limit=2000):  # rows only: key match
        if want and group_key(group).lower() == want:
            return group
    return None


async def enabled_people(tenant_id: str, group_keys: list[str]) -> EnabledPeople:
    """Members of the switched-on groups that are not disabled in the directory."""
    return await _members(tenant_id, group_keys, include_disabled=False)


async def group_people(tenant_id: str, group_key_: str) -> EnabledPeople:
    """Every member of one group, disabled accounts included (a deletion reaches all of them)."""
    return await _members(tenant_id, [group_key_], include_disabled=True)


async def people_now(tenant_id: str, settings: ActivitySettings) -> EnabledPeople:
    """Enabled people of the switched-on groups, through the desired-state cache. Raises when the
    directory, the cache key or the cache entry cannot be read (the caller reads off)."""
    return await cache.cached(
        tenant_id,
        rev=settings.rev,
        groups=settings.groups_on,
        compute=lambda: enabled_people(tenant_id, settings.groups_on),
        valid=lambda value: isinstance(value, EnabledPeople),
    )


async def _members(tenant_id: str, group_keys: list[str], *, include_disabled: bool) -> EnabledPeople:
    from ..directory_sync import store as dstore

    people = EnabledPeople()
    wanted = {k.strip().lower() for k in group_keys if k and k.strip()}
    if not wanted:
        return people
    member_guids: set[str] = set()
    # W11 round 5: member lists come from Mongo only; when they cannot be read this raises
    # (GroupMembersUnreadable) and every caller reads off or keeps a deletion asked for, never "no one".
    for group in await dstore.list_groups(tenant_id, members=True, limit=2000):
        if group_key(group).lower() in wanted:
            member_guids.update(str(g).lower() for g in group.member_user_guids)
    if not member_guids:
        return people
    snap = await dstore.load_snapshot(tenant_id)
    for user in snap.users if snap is not None else []:
        if user.kind != "user" or (user.disabled and not include_disabled):
            continue
        if str(user.object_guid).lower() not in member_guids:
            continue
        if user.sid:
            people.sids.add(user.sid.strip().lower())
        elif user.name:
            people.sam_names.add(user.name.strip().lower())
    return people


# ---------------------------------------------------------------- the desired-state block


async def desired_block(tenant_id: str, device_doc: dict[str, Any] | None, ctx: Any) -> dict[str, Any]:
    """``activity`` for this PC: on only when every appliance switch is on, listing only the users this
    PC reported in ``session_users`` that are enabled now. Any failure reads off."""
    try:
        if not install_allowed() or not licensed(ctx):
            return off_block()
        settings = await load_settings(tenant_id)
        if not settings.box_on or not settings.groups_on or not settings.changed_at:
            return off_block()
        doc = device_doc if isinstance(device_doc, dict) else {}
        people = await people_now(tenant_id, settings)
        retention = await retention_days_now()
        hostname = str(doc.get("hostname") or "")
        users: list[dict[str, str]] = []
        listed: set[str] = set()
        for user in clean_session_users(doc.get("activity_session_users")):
            sid = user["sid"].lower()
            if sid in listed or not people.matches(user, hostname=hostname):
                continue
            listed.add(sid)
            users.append({"sid": user["sid"], "account": user["account"]})
        return {
            "v": BLOCK_VERSION,
            "on": True,
            "users": users,
            "kinds": list(KINDS),
            "retention_days": retention,
            "notice": dict(settings.notice),
            "changed_at": settings.changed_at,
        }
    except Exception as exc:  # noqa: BLE001 - fail towards privacy, said in the log
        logger.warning("endpoint activity block reads off (%s)", type(exc).__name__)
        return off_block()
