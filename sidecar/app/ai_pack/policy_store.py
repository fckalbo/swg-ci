"""Stored AI policy: persistence (one Mongo document), the merge into Policy JSON v2, the 5 s cache.

The guard pulls ``current_policy()``. Nothing here logs a phrase; audit details carry counts only.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import time
from collections.abc import Mapping, Sequence
from typing import Any

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from .. import database
from ..audit_chain import write_audit_entry
from ..directory_sync import store as directory_store
from ..redis_call import redis_call
from .catalogue import Catalogue, load_catalogue
from .policy_model import BUILTIN_ACTIONS, StoredPolicy, login_of

logger = logging.getLogger(__name__)

COLLECTION = "ai_guard_policy"
DOC_ID = "singleton"
VERSION_KEY = "ai:policy:version"
CHANGED_AT_KEY = "ai:policy:changed_at"
# The stored revision the version key was built from: _publish_version compares and sets against it. Short-lived:
# it only has to outlast a build in flight (READ_TIMEOUT_S), and a revision that starts again from 0 (a fresh
# database) must not be locked out of the version key for long.
REVISION_KEY = "ai:policy:revision"
REVISION_TTL_S = 60
PUBLISH_TRIES = 4
BODY_CAP_BYTES = 1048576
CACHE_TTL_S = 5.0
READ_TIMEOUT_S = 1.5  # the guard's client gives up at 3 s

_cache: tuple[float, dict] | None = None


class StoreUnreadable(Exception):
    """The stored policy cannot be read (down, timed out, or invalid). Never answered as defaults."""


class GroupTruncated(Exception):
    """A directory group has more members than the mirror keeps: its exception would miss people."""


class StaleRevision(Exception):
    """Another admin saved first; nothing was changed."""


DIRECTORY_TENANT = "global"


async def groups_available() -> bool:
    """Group exceptions need the directory sync to mirror groups, and at least one group mirrored."""
    try:
        sync = await directory_store.load_policy(DIRECTORY_TENANT)
        return bool(sync.include_groups) and await directory_store.groups_count(DIRECTORY_TENANT) > 0
    except Exception:  # noqa: BLE001 - an unreadable directory means no group exceptions
        return False


GROUP_GONE, GROUP_TRUNCATED, GROUP_EMPTY, DIRECTORY_UNREADABLE = "group_gone", "group_truncated", "group_empty", "directory_unreadable"
_dropped_groups: dict[str, str] = {}      # group guid -> why the last policy build left its exception out


def dropped_groups() -> dict[str, str]:
    """Group exceptions the last build left out, with the reason code (the admin must not see them as active)."""
    return dict(_dropped_groups)


async def _expand(group_guids: Sequence[str]) -> dict[str, tuple[list[str], str | None]]:
    """One groups read and one user snapshot read for all `group_guids`: {guid: (logins, why not usable)}.
    Raises whatever the directory store raises when it cannot be read (W11 round 5: GroupMembersUnreadable
    when the member lists, kept in Mongo only, cannot be read; never an empty list instead)."""
    wanted = set(group_guids)
    groups = {g.object_guid: g for g in await directory_store.list_groups(DIRECTORY_TENANT, members=True,
                                                                         include_deleted=False, limit=2000)
              if g.object_guid in wanted}
    usable = [g for g in groups.values() if not g.truncated]
    by_guid: dict[str, str] = {}
    if usable:
        snap = await directory_store.load_snapshot(DIRECTORY_TENANT)
        by_guid = {u.object_guid: u.name for u in (snap.users if snap else [])
                   if u.kind == "user" and u.object_guid and not u.disabled}
    out: dict[str, tuple[list[str], str | None]] = {}
    for guid in wanted:
        g = groups.get(guid)
        if g is None:
            out[guid] = ([], GROUP_GONE)
        elif g.truncated:
            out[guid] = ([], GROUP_TRUNCATED)
        else:
            logins = sorted({lg for m in g.member_user_guids if (lg := login_of(by_guid.get(m, "")))})
            out[guid] = (logins, None if logins else GROUP_EMPTY)
    return out


async def group_logins(group_guids: Sequence[str]) -> dict[str, list[str]]:
    """{group guid: sorted casefolded logins of its enabled members}. A guid with no mirrored group is left
    out. A truncated group raises GroupTruncated (a partial member list would silently exclude people);
    member lists that cannot be read raise GroupMembersUnreadable the same way."""
    res = await _expand(group_guids)
    if any(why == GROUP_TRUNCATED for _, why in res.values()):
        raise GroupTruncated(f"{sum(why == GROUP_TRUNCATED for _, why in res.values())} group(s)")
    return {guid: logins for guid, (logins, why) in res.items() if why != GROUP_GONE}


async def _logins_for_stored(stored: StoredPolicy, now: float, budget: float) -> dict[str, list[str]]:
    """Logins of each group a live exception names, in one bounded pass (`budget` seconds). A group that is
    truncated, gone, empty, or a directory that is slow or unreadable, leaves its exception out (fail closed:
    exceptions only loosen) and the policy is still served, so a deletion or narrowing always reaches the
    guard. Counts only in the log."""
    guids = sorted({e.subject for e in stored.exceptions if e.kind == "group" and e.expires_at > now})
    _dropped_groups.clear()
    if not guids:
        return {}
    try:
        res = await asyncio.wait_for(_expand(guids), max(budget, 0.0))
    except Exception as exc:  # noqa: BLE001 - includes the timeout
        _dropped_groups.update({g: DIRECTORY_UNREADABLE for g in guids})
        logger.warning("ai policy: %d group exception(s) left out (directory %s)", len(guids),
                       "too slow" if isinstance(exc, asyncio.TimeoutError) else "unreadable")
        return {}
    for guid, (_, why) in res.items():
        if why:
            _dropped_groups[guid] = why
    if _dropped_groups:
        logger.warning("ai policy: %d group exception(s) left out (group truncated, gone or empty)", len(_dropped_groups))
    return {guid: logins for guid, (logins, why) in res.items() if not why}


def build_policy(cat: Catalogue | None = None, stored: StoredPolicy | None = None, *,
                 group_logins: Mapping[str, Sequence[str]] | None = None, now: float | None = None) -> dict:
    cat = cat or load_catalogue()
    stored = stored or StoredPolicy()
    now = time.time() if now is None else now
    apps = []
    for a in cat.apps:
        s = stored.apps.get(a.id)
        apps.append({
            "id": a.id, "class": a.app_class, "hosts": list(a.hosts),
            "mode": (s.mode if s and s.mode else a.mode),
            "fail_mode": (s.fail_mode if s and s.fail_mode else a.fail_mode),
            "warn_level": s.warn_level if s else "record",
            "cannot_check": s.cannot_check if s else "block",
            "actions": dict(s.actions) if s else {},
        })
    actions = {c: {**t, **stored.actions.get(c, {})} for c, t in copy.deepcopy(BUILTIN_ACTIONS).items()}
    keywords = [{"id": k.id, "phrases": list(k.phrases), "action": k.action, "mode": k.state} for k in stored.keywords]
    exceptions = []
    for e in stored.exceptions:
        if e.expires_at <= now:
            continue
        users: list[str] = []
        pcs: list[str] = []
        if e.kind == "user":
            users = [login_of(e.subject)]
        elif e.kind == "pc":
            pcs = [e.subject.strip().casefold()]
        else:
            users = sorted({login_of(u) for u in (group_logins or {}).get(e.subject, ())})
        # An empty name would match an agent that reports no user: never let one through.
        users = [u for u in users if u]
        pcs = [p for p in pcs if p]
        if not users and not pcs:
            continue
        exceptions.append({"id": e.id, "users": users, "pcs": pcs, "reasons": list(e.reasons), "expires_at": e.expires_at})
    body = {
        "enabled": True, "cannot_check": "block", "body_cap_bytes": BODY_CAP_BYTES,
        "apps": apps, "actions": actions, "keywords": keywords, "exceptions": exceptions,
    }
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"version": digest[:12], **body}


def _coll():
    coll = database.authenticated_collection(COLLECTION)
    if coll is None:
        raise RuntimeError("policy store unavailable")
    return coll


async def load_stored() -> StoredPolicy:
    """``StoredPolicy()`` only when the document is positively absent; any failure is StoreUnreadable."""
    try:
        doc = await _coll().find_one({"_id": DOC_ID})
        if not doc:
            return StoredPolicy()
        doc.pop("_id", None)
        return StoredPolicy.model_validate(doc)
    except Exception as exc:  # noqa: BLE001
        raise StoreUnreadable(type(exc).__name__) from exc


async def save_stored(new: StoredPolicy, *, expected_revision: int, user_id: str, action: str, details: dict) -> StoredPolicy:
    """Audit first (the repo's convention, admin.py _write_audit_before): a save the audit chain cannot record is
    not made, so the caller's "nothing was changed" is true and no change is ever unaudited. A stale revision is
    refused before the audit row; only a save that loses the race in between (two edits at the same moment)
    leaves an audit row for an attempt that changed nothing."""
    global _cache
    out = StoredPolicy.model_validate({**new.model_dump(), "revision": expected_revision + 1,
                                       "updated_at": time.time(), "updated_by": user_id})
    doc = {"_id": DOC_ID, **out.model_dump(mode="json")}
    if (await load_stored()).revision != expected_revision:
        raise StaleRevision(f"revision {expected_revision} is no longer current")
    await write_audit_entry(
        database.admin_audit_collection, database.admin_audit_meta_collection,
        {"user_id": user_id, "tenant_id": "global", "action": f"ai_guard.{action}", "details": details})
    try:
        # Atomic compare-and-swap on the revision. The first save (revision 0) upserts; if the
        # document exists at another revision the upsert collides on _id and counts as stale.
        res = await _coll().find_one_and_replace(
            {"_id": DOC_ID, "revision": expected_revision}, doc,
            upsert=expected_revision == 0, return_document=ReturnDocument.AFTER)
    except DuplicateKeyError as exc:
        raise StaleRevision(f"revision {expected_revision} is no longer current") from exc
    if res is None:
        raise StaleRevision(f"revision {expected_revision} is no longer current")
    _cache = None
    try:
        await current_policy()  # writes VERSION_KEY
    except Exception as exc:  # noqa: BLE001 - saved; the guard's next pull converges
        logger.warning("ai policy: version key not refreshed (%s)", type(exc).__name__)
    return out


def _text(raw: Any) -> str | None:
    return raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw


async def _publish_version(version: str, revision: int) -> None:
    """Compare and set (WATCH/MULTI): the key moves to ``version`` unless it already holds it, or it was set from a
    newer stored revision. Each gunicorn worker builds and caches the policy on its own, so a worker whose build
    read the store before a save must not put the older version back after another worker published the new one
    (the doctor's policy row and the guard's pull-on-change read this key). Never raises."""
    from redis.exceptions import WatchError

    async def _tx() -> None:
        for _ in range(PUBLISH_TRIES):
            async with database.redis_client.pipeline(transaction=True) as pipe:
                try:
                    await pipe.watch(VERSION_KEY, REVISION_KEY)
                    old = _text(await pipe.get(VERSION_KEY))
                    try:
                        old_rev: int | None = int(_text(await pipe.get(REVISION_KEY)) or "")
                    except ValueError:
                        old_rev = None
                    if old == version or (old_rev is not None and revision < old_rev):
                        return              # leaving the block resets the pipeline (UNWATCH)
                    pipe.multi()
                    pipe.set(VERSION_KEY, version)
                    pipe.set(REVISION_KEY, str(revision), ex=REVISION_TTL_S)
                    pipe.set(CHANGED_AT_KEY, str(time.time()))
                    await pipe.execute()
                    return
                except WatchError:
                    continue
        raise WatchError("version key kept changing")

    try:
        await redis_call(_tx)
    except Exception as exc:  # noqa: BLE001
        logger.warning("ai policy: version key write failed (%s)", type(exc).__name__)


async def current_policy() -> dict:
    """The policy the guard pulls. Raises StoreUnreadable (route answers 503) when the store cannot be read."""
    global _cache
    now = time.monotonic()
    if _cache and now - _cache[0] < CACHE_TTL_S:
        return copy.deepcopy(_cache[1])
    cat = load_catalogue()
    started = time.monotonic()
    try:
        stored = await asyncio.wait_for(load_stored(), READ_TIMEOUT_S)
    except asyncio.TimeoutError as exc:
        raise StoreUnreadable("timeout") from exc
    # The group expansion shares the policy read's bound (the guard's client gives up at 3 s and keeps its old policy).
    logins = await _logins_for_stored(stored, time.time(), READ_TIMEOUT_S - (time.monotonic() - started))
    body = build_policy(cat, stored, group_logins=logins)
    _cache = (now, body)
    await _publish_version(body["version"], stored.revision)
    return copy.deepcopy(body)


def export_for_backup(stored: StoredPolicy) -> dict:
    return stored.model_dump(mode="json")


async def restore_from_backup(doc: dict, *, user_id: str) -> None:
    restored = StoredPolicy.model_validate(doc)
    current = await load_stored()
    await save_stored(restored, expected_revision=current.revision, user_id=user_id, action="backup.restore",
                      details={"keywords": len(restored.keywords), "exceptions": len(restored.exceptions),
                               "apps": len(restored.apps)})
