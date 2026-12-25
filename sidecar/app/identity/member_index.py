"""Directory member index: which AD groups a person is in, for group and person rules (W8 slice 3).

Plan §3.3. The background leader builds it after each directory sync, under the leader lock, and
publishes it to Redis under a generation number:

* ``swg:identity:member_index:{tenant}:{gen}``: the index, v2 (W11 round 4, CTO RULING W11 S3 F6
  DIRECTORY ENVELOPE): one JSON header line, then a zlib-compressed binary body (base64, because the
  shared Redis client decodes every value as text). The body holds the tables (``groups``: id, name, dn,
  flags and counts, ``synced_at``; ``people``: guid, sam, domain index, disabled; ``domains`` and
  ``netbios_to_dns``), each sorted so the same input gives the same bytes, and for each group its members'
  person integers, delta-coded as varints. There is no allow list: a membership grants allows only when
  the group and every nested group are untruncated and the person is not disabled, worked out at lookup.
* ``swg:identity:member_index:{tenant}:current``: the pointer to the published generation, with its
  ``index_version`` (round 5: a pointer without it, or naming a document that does not read as v2, is
  rebuilt by the leader without waiting for a sync).
* ``swg:identity:member_index:{tenant}:not_loaded``: set while the leader could not build an index from
  readable inputs, or no readable v2 index exists (``NOT_LOADED_REASONS``); ``status()`` serves it as
  ``not_loaded_reason`` and ``identity.group_index_not_loaded`` is open. Cleared by the next publish.
* ``swg:identity:member_index:{tenant}:envelope``: set while the directory is above the envelope
  (10,000 people, 2,000 groups, 500,000 memberships, 8 MB per value): nothing new is published, the
  last good generation stays (its allows go stale after ``GROUP_POLICY_MAX_STALE_HOURS``).

Every worker keeps the current generation in process memory and swaps it on a pub/sub message or a
poll every ``POLL_SECONDS``; ``lookup_person`` / ``lookup_group`` / ``resolve_sam`` read memory only.

Fail closed for allows, never for blocks:

* no index loaded (Redis down at start-up, nothing imported yet): everyone is "not in directory";
* Redis down later: the last good generation keeps serving;
* last good sync older than ``GROUP_POLICY_MAX_STALE_HOURS``: ``allows_apply`` / ``allows_grant`` are
  False, the member lists stay (blocks still apply);
* mass-removal hold (``identity.sync_held``) set or unreadable: no new generation is published;
* truncated group: its allows grant nobody; its known members are listed for blocks;
* in-chain members of a picked group (read for every person, in the OUs or not): the group always
  blocks them; it allows them only when it has no truncation, its own or nested (W11 round 3);
* disabled account: kept with its known groups (blocks), no allows (``reason="disabled"``);
* a NetBIOS login resolves only through the crossRef map; without it, "not in directory".

The index never uses the CN fallback of ``access/resolve.py``: a member is known by GUID or not at all.
This module reports data; verdicts belong to the decision path (slice 6).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import itertools
import json
import logging
import time
import zlib
from array import array
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import redis.exceptions
from prometheus_client import Counter, Gauge

from .. import config, database
from ..async_runtime import create_tracked_task
from ..redis_call import REDIS_OUTAGE_ERRORS, redis_call, redis_call_or_none

logger = logging.getLogger(__name__)

INDEX_VERSION = 2
_INDEX_KEY = "swg:identity:member_index:{tenant}:{gen}"
_CURRENT_KEY = "swg:identity:member_index:{tenant}:current"
_SEQ_KEY = "swg:identity:member_index:{tenant}:seq"
# Round 4 item 0 (d): the only values ``partial_reason`` can hold (a console test reads this line).
PARTIAL_REASONS = ("truncated", "nested_truncated", "members_unresolved", "nested_groups_not_covered")
# Round 5: the only values ``not_loaded_reason`` can hold (one line: a console test may read it).
NOT_LOADED_REASONS = ("members_unreadable", "snapshot_unreadable", "document_unreadable")
_NOT_LOADED_KEY = "swg:identity:member_index:{tenant}:not_loaded"
_ENVELOPE_KEY = "swg:identity:member_index:{tenant}:envelope"
# CTO RULING W11 S3 F6 DIRECTORY ENVELOPE: 10,000 people × 2,000 groups × 50 groups per person. Above any
# of these, or an encoded index or a directory snapshot over ENVELOPE_BYTES, nothing new is published.
ENVELOPE_PEOPLE = 10_000
ENVELOPE_GROUPS = 2_000
ENVELOPE_MEMBERSHIPS = 500_000
ENVELOPE_BYTES = 8_000_000  # 8 MB (decimal, the stricter reading)
_BODY_FORMAT = "zlib+base64"
# tenant → directory synced_at the leader should build (written by each real sync).
_WANT_KEY = "swg:identity:member_index:want"
CHANNEL = "swg:identity:member_index:events"

# Worker generation poll (plan: ≤ 30 s); the pub/sub message is the fast path.
POLL_SECONDS = 30
# Leader: how often it looks for a sync to index, and how long before it retries one it skipped.
BUILD_POLL_SECONDS = 10
_BUILD_RETRY_SECONDS = 60
# A superseded generation stays readable this long for a worker that read the old pointer.
OLD_GENERATION_TTL_SECONDS = 600
_HOLD_READ_TIMEOUT_SECONDS = 5.0


def _tenant(raw: str | None) -> str:
    return (raw or "global").strip() or "global"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(value: str | None) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _decode(raw: Any) -> Any:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except ValueError:
        return None


def dns_domain_of(dn: str) -> str:
    """``OU=Staff,DC=corp,DC=example`` → ``corp.example`` (casefolded); empty without DC= parts."""
    from ..directory_sync.ldap_browse import split_rdns

    labels = []
    for part in split_rdns(dn or ""):
        attr, _, value = part.partition("=")
        if attr.strip().upper() == "DC" and value.strip():
            labels.append(value.strip())
    return ".".join(labels).casefold()


def _group_id(group: Any) -> str:
    """Stable id: SID, else object GUID. Never the DN (a rename changes it, E-08)."""
    return str(group.sid or group.object_guid or "").strip()


def _place_members(
    group: Any, *, people: set[str], person_by_dn: dict[str, str], group_dns: set[str]
) -> tuple[set[str], int, list[str]]:
    """(indexed people among the group's members, member DNs that are neither a person nor a group,
    member DNs that are groups the box did not import).

    People are known by the GUIDs the group read resolved, or by DN for people read through a picked
    group (Q3). An imported group is placed through the nested walk. Round 3b: a DN the DN-only group
    read found to be a group (``nested_group_dns_not_imported``) is never unresolved. Anything else is
    unresolved (F3): a person outside the imported OUs, a computer, a contact, a foreign principal, or a
    DN the box could not classify (then the record says the count is not exact).
    """
    found = set(group.member_user_guids) & people
    not_imported = {d.casefold() for d in getattr(group, "nested_group_dns_not_imported", None) or []}
    placed_groups = 0
    subgroups: list[str] = []
    for member in group.member_dns:
        key = member.casefold()
        if key in group_dns:
            placed_groups += 1
        elif key in not_imported:
            subgroups.append(key)
        elif person_by_dn.get(key) in people:
            found.add(person_by_dn[key])
    return found, max(0, len(group.member_dns) - placed_groups - len(subgroups) - len(found)), subgroups


# Round 3b: the per-group count fields, in the index, the group mirror and the preview's picked groups.
COUNT_FIELDS = (
    "members_unresolved",
    "nested_groups_not_imported",
    "nested_groups_covered",
    "members_unresolved_exact",
    "members_unresolved_inexact_reason",
)


def group_member_counts(users: list[Any], groups: list[Any], *, synced_at: str | None = None) -> dict[str, dict[str, Any]]:
    """The index's ``COUNT_FIELDS`` for one import, by casefolded group DN (the mirror and the preview
    use these, so they never differ from what the index serves). ``synced_at``: this sync's time."""
    snapshot = _Import(users=list(users), synced_at=synced_at)
    doc = build_index_doc("global", snapshot, list(groups), generation=0, built_at="")
    return {
        str(meta["dn"]).casefold(): {k: meta[k] for k in COUNT_FIELDS}
        for meta in doc["groups"]
        if meta.get("dn")
    }


@dataclass
class _Import:
    users: list[Any]
    synced_at: str | None
    netbios_to_dns: dict[str, str] = field(default_factory=dict)


# --- build (leader) -------------------------------------------------------------------------------


def build_index_doc(tenant: str, snapshot: Any, groups: list[Any], *, generation: int, built_at: str) -> dict:
    """Pure: the index document (v2 tables, before ``encode_index``) for one snapshot and its group mirrors.

    ``groups`` and ``deleted_groups`` are sorted by group id, ``people`` by GUID and ``domains`` by name;
    ``members[i]`` is group i's sorted person integers (positions in ``people``).
    """
    users = [
        u
        for u in (snapshot.users if snapshot else [])
        if getattr(u, "kind", "user") == "user" and (u.object_guid or "").strip()
    ]
    in_directory = {u.object_guid for u in users}
    # F2: a disabled account keeps its known groups (blocks) and gets no allows.
    disabled = {u.object_guid for u in users if u.disabled}
    # Q3: everyone a picked group holds in chain carries that pick (``picked_by``); people read only
    # through a pick also carry their DN, so their groups can place them.
    person_by_dn = {u.dn.casefold(): u.object_guid for u in users if getattr(u, "dn", "")}
    held_by_pick: dict[str, set[str]] = {}
    for u in users:
        for gdn in getattr(u, "picked_by", None) or []:
            held_by_pick.setdefault(gdn.casefold(), set()).add(u.object_guid)

    # The people table: one row per GUID (its first record's login; disabled when any record says so).
    # Workers rebuild the login map from it, an ambiguous login (one sam, two GUIDs, one domain) included.
    first: dict[str, Any] = {}
    for u in users:
        first.setdefault(u.object_guid, u)
    domains = sorted({dns_domain_of(u.ou_dn) for u in first.values()} - {""})
    domain_pos = {d: i for i, d in enumerate(domains)}
    people_guids = sorted(in_directory)
    person_pos = {guid: i for i, guid in enumerate(people_guids)}
    people_rows = []
    for guid in people_guids:
        u = first[guid]
        sam = (getattr(u, "samaccountname", "") or "").strip().casefold()
        domain = dns_domain_of(u.ou_dn)
        people_rows.append({"guid": guid, "sam": sam, "domain": domain_pos[domain] if domain else -1,
                            "disabled": guid in disabled})

    live = {}
    deleted = {}
    for g in groups:
        gid = _group_id(g)
        if not gid:
            continue
        if g.deleted_in_ad_at:
            deleted.setdefault(gid, g)
        else:
            live[gid] = g
    for gid in live:
        deleted.pop(gid, None)

    by_dn = {g.dn.casefold(): gid for gid, g in live.items() if g.dn}
    group_dns = set(by_dn)
    placed = {
        gid: _place_members(g, people=in_directory, person_by_dn=person_by_dn, group_dns=group_dns)
        for gid, g in live.items()
    }
    direct = {gid: found for gid, (found, _unresolved, _subgroups) in placed.items()}
    # In-chain members (the DC's answer: every nesting level, imported groups or not) of a picked group,
    # and (round 4, DIRECTORY_IN_CHAIN_ALL_GROUPS) of an OU-imported group whose own in-chain read completed.
    # A GUID the box did not import is not a person of the index (no rule can name it).
    in_chain = {
        gid: held_by_pick.get(g.dn.casefold(), set())
        | (set(getattr(g, "in_chain_user_guids", None) or ()) & in_directory)
        for gid, g in live.items()
    }
    children = {
        gid: [by_dn[dn.casefold()] for dn in g.member_dns if by_dn.get(dn.casefold()) not in (None, gid)]
        for gid, g in live.items()
    }
    reach: dict[str, set[str]] = {}

    def _reach(gid: str) -> set[str]:
        """The group and every imported group nested in it (cycle-safe)."""
        if gid not in reach:
            seen: set[str] = set()
            todo = [gid]
            while todo:
                node = todo.pop()
                if node not in seen:
                    seen.add(node)
                    todo.extend(children[node])
            reach[gid] = seen
        return reach[gid]

    sync_time = (snapshot.synced_at if snapshot else None) or None

    def _chain_read(gid: str) -> bool:
        """Its in-chain read covers it: picked for this snapshot (its in-chain read found people, or its
        record comes from this sync's group read, so its ``picked`` is this policy's; a kept list's flag may
        be older and alone never counts), or (round 4) its own OU in-chain read completed."""
        g = live[gid]
        fresh = bool(sync_time) and getattr(g, "synced_at", None) == sync_time
        return (bool(in_chain[gid]) or getattr(g, "in_chain_user_guids", None) is not None
                or (fresh and getattr(g, "picked", False) is True))

    def _covered(gid: str) -> bool | None:
        """Round 4 item 0 (c) ``nested_groups_covered``: True when the group's in-chain read covers every
        level (it is picked, or round 4's setting read it); False when not and its walk reaches no such
        group (its unimported subgroups' people are not reached); None when its walk reaches one (some may be)."""
        if _chain_read(gid):
            return True
        return None if any(_chain_read(node) for node in _reach(gid) if node != gid) else False

    group_rows: list[dict[str, Any]] = []
    members: list[list[int]] = []
    for root in sorted(live):
        g = live[root]
        known: set[str] = set()
        nested_truncated = False
        for node in _reach(root):
            known |= direct[node] | in_chain[node]
            if node != root and live[node].truncated:
                nested_truncated = True
        # W11 round 3 (Q3 = full membership): an in-chain member is a member, so the group blocks them.
        # Round 3b (CTO: allows apply only when the group and every nested group are untruncated): one
        # rule for every member, placed through the walk or the in-chain read. A truncated list, its own
        # or a nested one, means the group allows nobody; blocks are unchanged. A disabled account never
        # gets an allow. Round 4: the index keeps the members and these flags; lookups apply the rule.
        members.append(sorted(person_pos[guid] for guid in known))
        unresolved = placed[root][1]
        # Nothing unresolved is exact; otherwise the group read says (a mirror from before round 3b: not).
        exact = unresolved == 0 or getattr(g, "members_unresolved_exact", None) is True
        group_rows.append({
            "id": root,
            "name": g.cn or g.samaccountname or g.dn,
            "sid": g.sid,
            "object_guid": g.object_guid,
            "dn": g.dn,
            "picked": bool(getattr(g, "picked", False)),
            "truncated": bool(g.truncated),
            "nested_truncated": nested_truncated and not g.truncated,
            "member_count": int(g.member_count),
            "members_known": len(g.member_dns),
            "members_unresolved": unresolved,
            "nested_groups_not_imported": len(placed[root][2]),
            "nested_groups_covered": _covered(root),
            "members_unresolved_exact": exact,
            "members_unresolved_inexact_reason": None if exact else (
                getattr(g, "members_unresolved_inexact_reason", None) or "other"),
            "synced_at": g.synced_at,
        })

    return {
        "version": INDEX_VERSION,
        "tenant": _tenant(tenant),
        "generation": int(generation),
        "built_at": built_at,
        "directory_synced_at": (snapshot.synced_at if snapshot else None) or None,
        "domains": domains,
        "netbios_to_dns": {
            str(k).casefold(): str(v).casefold()
            for k, v in sorted((getattr(snapshot, "netbios_to_dns", None) or {}).items())
        },
        "groups": group_rows,
        "deleted_groups": [
            {
                "id": gid,
                "name": g.cn or g.samaccountname or g.dn,
                "sid": g.sid,
                "object_guid": g.object_guid,
                "dn": g.dn,
                "deleted_in_ad_at": g.deleted_in_ad_at,
            }
            for gid, g in sorted(deleted.items())
        ],
        "people": people_rows,
        "people_through_picked_groups": sum(1 for u in users if getattr(u, "source", "ou") == "picked_group"),
        "members": members,
    }


# --- encoding (v2) ------------------------------------------------------------------------------------


def _varint(n: int, out: bytearray) -> None:
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)


def _delta_varints(values: Any) -> bytes:
    """Sorted, distinct person integers as LEB128 varints of their deltas (the first one from 0)."""
    out = bytearray()
    prev = 0
    for v in values:
        _varint(v - prev, out)
        prev = v
    return bytes(out)


def _read_varint(body: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        if pos >= len(body):
            raise ValueError("member index body is cut")
        b = body[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            raise ValueError("member index body is not readable")


def _undelta(chunk: bytes) -> array:
    """The inverse of ``_delta_varints``, as ``array('I')``."""
    if not chunk or max(chunk) < 0x80:  # every delta fits one byte (the usual case)
        return array("I", itertools.accumulate(chunk))
    out = array("I")
    pos, prev = 0, 0
    while pos < len(chunk):
        delta, pos = _read_varint(chunk, pos)
        prev += delta
        out.append(prev)
    return out


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


_HEADER_KEYS = ("version", "tenant", "generation", "built_at", "directory_synced_at")
_TABLE_KEYS = ("domains", "netbios_to_dns", "groups", "deleted_groups", "people", "people_through_picked_groups")


def memberships_of(doc: dict) -> int:
    return sum(len(m) for m in doc.get("members") or [])


def encode_index(doc: dict) -> str:
    """The Redis value: a JSON header line, then the body (tables + per-group varints), zlib, base64.

    Deterministic: the same document gives the same bytes (sorted tables, canonical JSON, fixed level).
    """
    tables = _canonical({k: doc[k] for k in _TABLE_KEYS})
    body = bytearray()
    _varint(len(tables), body)
    body += tables
    for group_members in doc["members"]:
        blob = _delta_varints(group_members)
        _varint(len(blob), body)
        body += blob
    header = {k: doc.get(k) for k in _HEADER_KEYS}
    header.update(body=_BODY_FORMAT, body_bytes=len(body), people=len(doc["people"]), groups=len(doc["groups"]),
                  memberships=memberships_of(doc))
    packed = base64.b64encode(zlib.compress(bytes(body), 6)).decode("ascii")
    return _canonical(header).decode("utf-8") + "\n" + packed


def decode_index(raw: Any) -> dict:
    """The document ``encode_index`` wrote (``members`` as ``array('I')``). ValueError when it is not a v2
    index (a v1 JSON document included), or is cut, inconsistent or not readable."""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8")
    if not isinstance(raw, str):
        raise ValueError("member index not readable")
    head, sep, packed = raw.partition("\n")
    header = json.loads(head)
    if not isinstance(header, dict) or header.get("version") != INDEX_VERSION:
        raise ValueError("member index version not supported")
    if not sep or header.get("body") != _BODY_FORMAT:
        raise ValueError("member index body format not supported")
    size = int(header["body_bytes"])
    if not 0 < size <= 8 * ENVELOPE_BYTES:
        raise ValueError("member index body size not supported")
    try:
        inflate = zlib.decompressobj()
        body = inflate.decompress(base64.b64decode(packed, validate=True), size + 1)
    except zlib.error as exc:
        raise ValueError(f"member index body not readable ({exc})") from exc
    if len(body) != size or not inflate.eof:
        raise ValueError("member index body is cut")
    length, pos = _read_varint(body, 0)
    tables = json.loads(body[pos:pos + length].decode("utf-8"))
    pos += length
    members: list[array] = []
    for _ in range(len(tables["groups"])):
        length, pos = _read_varint(body, pos)
        if pos + length > len(body):
            raise ValueError("member index body is cut")
        members.append(_undelta(body[pos:pos + length]))
        pos += length
    if pos != len(body):
        raise ValueError("member index body has trailing bytes")
    doc = {k: header.get(k) for k in _HEADER_KEYS}
    doc.update({k: tables[k] for k in _TABLE_KEYS}, members=members)
    if (len(doc["people"]), len(doc["groups"]), memberships_of(doc)) != (
            header.get("people"), header.get("groups"), header.get("memberships")):
        raise ValueError("member index counts do not match its header")
    return doc


async def _sync_held() -> bool | None:
    """Mass-removal hold (inbox row ``evt:identity.sync_held``). None when it could not be read."""
    try:
        from ..notifications import inbox

        coll = inbox._coll()  # noqa: SLF001 — the collection upsert_firing writes (as ztna.routes reads it)
        if coll is None:
            return None
        doc = await asyncio.wait_for(
            coll.find_one({"_id": "evt:identity.sync_held"}, {"state": 1}),
            timeout=_HOLD_READ_TIMEOUT_SECONDS,
        )
    except Exception:
        logger.warning("member index: sync hold state unreadable", exc_info=True)
        return None
    if not doc:
        return False
    return doc.get("state") in (inbox.OPEN, inbox.ACKED)


async def _read_pointer(tid: str) -> dict[str, Any] | None:
    pointer = _decode(await redis_call(database.redis_client.get, _CURRENT_KEY.format(tenant=tid)))
    if not isinstance(pointer, dict):
        return None
    try:
        pointer["generation"] = int(pointer["generation"])
    except (KeyError, TypeError, ValueError):
        return None
    return pointer


async def build_and_publish(tenant: str) -> int | None:
    """Leader only: build the index from the saved snapshot and publish a new generation.

    Returns the generation, or None when nothing was published (not the leader, sync held or hold
    unknown, nothing imported, inputs not readable). Redis errors propagate; the published generation is
    then unchanged.
    """
    generation, _reason = await _build_and_publish(tenant)
    return generation


async def _has_import(tid: str) -> bool:
    """The tenant has had an import: a published pointer, or a sync that asked for an index."""
    if await _read_pointer(tid) is not None:
        return True
    want = await redis_call(database.redis_client.hgetall, _WANT_KEY) or {}
    return any(_tenant(k.decode() if isinstance(k, (bytes, bytearray)) else str(k)) == tid for k in want)


async def _build_and_publish(tenant: str) -> tuple[int | None, str | None]:
    """``build_and_publish``, plus the ``NOT_LOADED_REASONS`` value it reported when its inputs could
    not be read (None otherwise). Round 5: such a build is never silent (``report_not_loaded``)."""
    from ..directory_sync import store as dir_store

    tid = _tenant(tenant)
    if not database.background_leader:
        return None, None
    held = await _sync_held()
    if held is not False:
        logger.info("member index: sync held (%s); keeping the last good generation", held)
        return None, None
    client = database.redis_client
    if client is None:
        return None, None
    try:
        snapshot = await dir_store.load_snapshot(tid)
    except REDIS_OUTAGE_ERRORS:
        raise
    except Exception as exc:
        logger.error("member index for %s: the saved snapshot is not readable (%s)", tid, type(exc).__name__)
        snapshot, unreadable = None, True
    else:
        unreadable = False
    if snapshot is None:
        if unreadable or await _has_import(tid):  # an import exists, so a missing snapshot is unreadable
            await report_not_loaded(tid, "snapshot_unreadable")
            return None, "snapshot_unreadable"
        return None, None  # nothing imported yet
    try:
        groups = await dir_store.list_groups(tid, members=True, include_deleted=True, unbounded=True)
    except dir_store.GroupMembersUnreadable:
        # Round 5 (CTO (B)): the member lists live in Mongo only. Never build empty groups: nothing is
        # published and the last good generation stays (its allows go stale on its own clock).
        await report_not_loaded(tid, "members_unreadable")
        return None, "members_unreadable"
    generation = int(await redis_call(client.incr, _SEQ_KEY.format(tenant=tid)))
    doc = build_index_doc(tid, snapshot, groups, generation=generation, built_at=_iso(_utcnow()))
    value = encode_index(doc)
    counts = envelope_counts(people=len(doc["people"]), groups=len(doc["groups"]),
                             memberships=memberships_of(doc), index_bytes=len(value.encode("utf-8")))
    if counts["exceeded"]:
        # Above the envelope: nothing new. The last good generation keeps its blocks; its allows go stale.
        await report_over_envelope(tid, counts)
        return None, None
    index = MemberIndex.from_value(value)  # what every worker will decode
    if not database.background_leader:  # demoted while building: the new leader publishes
        return None, None
    previous = await _read_pointer(tid)
    await redis_call(client.set, _INDEX_KEY.format(tenant=tid, gen=generation), value)
    pointer = {
        "tenant": tid,
        "generation": generation,
        "index_version": INDEX_VERSION,  # round 5: a pointer without it is rebuilt
        "built_at": doc["built_at"],
        "directory_synced_at": doc["directory_synced_at"],
    }
    await redis_call(client.set, _CURRENT_KEY.format(tenant=tid), json.dumps(pointer))
    _cache[tid] = index
    _verified[tid] = generation
    _tenants.add(tid)
    await report_groups_stale(tid)
    await clear_over_envelope(tid)
    await clear_not_loaded(tid)
    if previous and previous["generation"] != generation:
        await redis_call_or_none(
            client.expire, _INDEX_KEY.format(tenant=tid, gen=previous["generation"]), OLD_GENERATION_TTL_SECONDS
        )
    await redis_call_or_none(client.publish, CHANNEL, json.dumps({"tenant": tid, "generation": generation}))
    logger.info(
        "member index: published generation %s for %s (%s people, %s groups, %s memberships, %s bytes)",
        generation,
        tid,
        counts["people"],
        counts["groups"],
        counts["memberships"],
        counts["bytes"],
    )
    return generation, None


# --- above the envelope -------------------------------------------------------------------------------

OVER_ENVELOPE_GAUGE = Gauge(
    "swg_identity_member_index_over_envelope",
    "1 while the directory is above the member index envelope (nothing new is published)",
    ["tenant"],
)
OVER_ENVELOPE_REFUSALS = Counter(
    "swg_identity_member_index_over_envelope_refusals_total",
    "Index builds and syncs refused because the directory is above the envelope",
    ["tenant"],
)


def envelope_counts(*, people: int, groups: int, memberships: int | None = None, index_bytes: int | None = None,
                    snapshot_bytes: int | None = None) -> dict[str, Any]:
    """The envelope check. ``exceeded`` names every limit passed (people, groups, memberships, index_bytes,
    snapshot_bytes); ``bytes`` is the measured size the check used (the snapshot's when it is given)."""
    exceeded = [name for name, value, limit in (
        ("people", people, ENVELOPE_PEOPLE),
        ("groups", groups, ENVELOPE_GROUPS),
        ("memberships", memberships, ENVELOPE_MEMBERSHIPS),
        ("index_bytes", index_bytes, ENVELOPE_BYTES),
        ("snapshot_bytes", snapshot_bytes, ENVELOPE_BYTES),
    ) if value is not None and value > limit]
    return {"people": people, "groups": groups, "memberships": memberships,
            "bytes": snapshot_bytes if snapshot_bytes is not None else index_bytes, "exceeded": exceeded}


_over_state: dict[str, dict[str, Any] | None] = {}  # tenant → the counts while over, None when it fits
_over_reported: dict[str, tuple] = {}


def _apply_over_state(tid: str, state: dict[str, Any] | None) -> None:
    _over_state[tid] = state
    OVER_ENVELOPE_GAUGE.labels(tenant=tid).set(1 if state else 0)


async def report_over_envelope(tenant: str, counts: dict[str, Any]) -> None:
    """Above the envelope (an index build, or a sync whose snapshot is too big): the gauge and counter, an
    error log with the counts, ``identity.directory_over_envelope``, and the state ``status()`` serves on
    every worker. A failed Redis write or notification is logged; the refusal stands either way."""
    tid = _tenant(tenant)
    state = {k: counts.get(k) for k in ("people", "groups", "memberships", "bytes", "exceeded")}
    OVER_ENVELOPE_REFUSALS.labels(tenant=tid).inc()
    _apply_over_state(tid, state)
    logger.error("member index for %s is above the envelope (%s): %s people, %s groups, %s memberships, %s bytes;"
                 " nothing new is published", tid, ", ".join(state["exceeded"]), state["people"], state["groups"],
                 state["memberships"], state["bytes"])
    client = database.redis_client
    if client is not None:
        try:
            await redis_call(client.set, _ENVELOPE_KEY.format(tenant=tid), json.dumps(state))
            await redis_call_or_none(client.publish, CHANNEL, json.dumps({"tenant": tid, "over_envelope": state}))
        except Exception:
            logger.warning("member index: over-envelope state not stored", exc_info=True)
    key = tuple(sorted((k, tuple(v) if isinstance(v, list) else v) for k, v in state.items()))
    if _over_reported.get(tid) == key:
        return
    try:
        await _publish("identity.directory_over_envelope", active=True, **state)
    except Exception:
        logger.warning("member index: directory_over_envelope notification failed", exc_info=True)
        return
    _over_reported[tid] = key


async def clear_over_envelope(tenant: str) -> None:
    """A build that fits: clear the gauge, the shared state and the inbox item. Once per leader process
    while it stays clear (so an item an earlier leader left open clears too); a failure is tried again."""
    tid = _tenant(tenant)
    _apply_over_state(tid, None)
    if _over_reported.get(tid) == ("clear",):
        return
    client = database.redis_client
    try:
        if client is not None:
            await redis_call(client.delete, _ENVELOPE_KEY.format(tenant=tid))
            await redis_call_or_none(client.publish, CHANNEL, json.dumps({"tenant": tid, "over_envelope": None}))
        await _publish("identity.directory_over_envelope", active=False, people=0, groups=0, memberships=0, bytes=0,
                       exceeded=[])
    except Exception:
        logger.warning("member index: over-envelope state not cleared (tried again on the next build)", exc_info=True)
        return
    _over_reported[tid] = ("clear",)


async def _read_over_state(tid: str) -> None:
    """Every worker, on each poll: the shared over-envelope state (kept as is while Redis is down)."""
    if database.redis_client is None:
        return
    raw = _decode(await redis_call(database.redis_client.get, _ENVELOPE_KEY.format(tenant=tid)))
    _apply_over_state(tid, raw if isinstance(raw, dict) else None)


# --- group index not loaded (round 5) -------------------------------------------------------------------

_not_loaded_state: dict[str, str | None] = {}  # tenant → the NOT_LOADED_REASONS value, None when loaded
_not_loaded_reported: dict[str, str] = {}


async def report_not_loaded(tenant: str, reason: str) -> None:
    """Leader: no index could be built from readable inputs, or no readable v2 index exists. Never silent:
    an error log, the state ``status()`` serves on every worker (``not_loaded_reason``), and
    ``identity.group_index_not_loaded`` with ``reason``. Nothing is published; a last good generation
    keeps serving (its allows go stale on its own clock). A failed Redis write or notification is logged."""
    tid = _tenant(tenant)
    if reason not in NOT_LOADED_REASONS:
        raise ValueError(f"not a not-loaded reason: {reason!r}")
    _not_loaded_state[tid] = reason
    logger.error("member index for %s not loaded (%s); nothing new is published", tid, reason)
    client = database.redis_client
    if client is not None:
        try:
            await redis_call(client.set, _NOT_LOADED_KEY.format(tenant=tid), json.dumps({"reason": reason}))
            await redis_call_or_none(client.publish, CHANNEL, json.dumps({"tenant": tid, "not_loaded_reason": reason}))
        except Exception:
            logger.warning("member index: not-loaded state not stored", exc_info=True)
    if _not_loaded_reported.get(tid) == reason:
        return
    try:
        await _publish("identity.group_index_not_loaded", active=True, reason=reason)
    except Exception:
        logger.warning("member index: group_index_not_loaded notification failed", exc_info=True)
        return
    _not_loaded_reported[tid] = reason


async def clear_not_loaded(tenant: str) -> None:
    """A v2 index was published: clear the state and close ``identity.group_index_not_loaded``. On every
    publish (as ``identity.groups_kept_previous`` closes on every good group read), so an item an earlier
    leader opened closes too. A failure is logged and tried again on the next publish."""
    tid = _tenant(tenant)
    _not_loaded_state[tid] = None
    _not_loaded_reported.pop(tid, None)
    client = database.redis_client
    try:
        if client is not None:
            await redis_call(client.delete, _NOT_LOADED_KEY.format(tenant=tid))
            await redis_call_or_none(client.publish, CHANNEL, json.dumps({"tenant": tid, "not_loaded_reason": None}))
    except Exception:
        logger.warning("member index: not-loaded state not cleared", exc_info=True)
    try:
        await _publish("identity.group_index_not_loaded", active=False)
    except Exception:
        logger.warning("member index: group_index_not_loaded clear failed", exc_info=True)


def _apply_not_loaded(tid: str, raw: Any) -> None:
    reason = raw.get("reason") if isinstance(raw, dict) else raw
    _not_loaded_state[tid] = reason if reason in NOT_LOADED_REASONS else None


async def _read_not_loaded_state(tid: str) -> None:
    """Every worker, on each poll: the leader's not-loaded state (kept as is while Redis is down)."""
    if database.redis_client is None:
        return
    _apply_not_loaded(tid, _decode(await redis_call(database.redis_client.get, _NOT_LOADED_KEY.format(tenant=tid))))


async def request_rebuild(tenant: str, *, synced_at: str) -> bool:
    """After a real sync saved its snapshot: ask the leader to index it. False when Redis is not there.

    The next sync asks again; a missed request only delays the index (staleness then fails closed).
    """
    if database.redis_client is None:
        return False
    try:
        await redis_call(database.redis_client.hset, _WANT_KEY, _tenant(tenant), synced_at)
    except (*REDIS_OUTAGE_ERRORS, redis.exceptions.RedisError) as exc:
        # The sync has saved its snapshot already; it must not fail on this request.
        logger.warning("member index: rebuild request not stored (%s)", type(exc).__name__)
        return False
    return True


_build_attempts: dict[str, tuple[str | None, float]] = {}
_verified: dict[str, int] = {}  # leader: tenant → the generation whose document it read as v2


async def _published_state(tid: str, pointer: dict[str, Any]) -> str:
    """Round 5: ``ok``; ``old_pointer`` (a readable v2 document, a pointer without ``index_version``); or
    ``unreadable`` (the document is missing, v1, cut, or anything ``MemberIndex.from_value`` refuses).
    Each generation is decoded once per leader; after that only its key is checked."""
    client = database.redis_client
    gen = pointer["generation"]
    key = _INDEX_KEY.format(tenant=tid, gen=gen)
    if _verified.get(tid) == gen:
        readable = bool(await redis_call(client.exists, key))
    else:
        raw = await redis_call(client.get, key)
        try:
            index = MemberIndex.from_value(raw) if raw is not None else None
        except (KeyError, TypeError, ValueError) as exc:
            logger.warning("member index for %s: generation %s does not read as v%s (%s)", tid, gen, INDEX_VERSION, exc)
            index = None
        readable = index is not None and index.generation == gen and index.tenant == tid
    if not readable:
        _verified.pop(tid, None)
        return "unreadable"
    _verified[tid] = gen
    return "ok" if pointer.get("index_version") == INDEX_VERSION else "old_pointer"


async def leader_tick() -> list[tuple[str, int]]:
    """One leader pass: build every tenant whose saved sync is not the published one, and (round 5) every
    tenant whose pointer has no ``index_version`` 2 or names a document that does not read as v2, without
    waiting for a sync. A build that keeps failing is tried once per ``_BUILD_RETRY_SECONDS``."""
    if not database.background_leader or database.redis_client is None:
        return []
    raw = await redis_call(database.redis_client.hgetall, _WANT_KEY) or {}
    want: dict[str, str] = {}
    for k, v in raw.items():
        key = k.decode() if isinstance(k, (bytes, bytearray)) else str(k)
        val = v.decode() if isinstance(v, (bytes, bytearray)) else str(v)
        want[_tenant(key)] = val
    built: list[tuple[str, int]] = []
    for tid in sorted({"global", *want}):
        pointer = await _read_pointer(tid)
        wanted = want.get(tid)
        state = None if pointer is None else await _published_state(tid, pointer)
        if state == "ok" and (not wanted or wanted == pointer.get("directory_synced_at")):
            continue
        last = _build_attempts.get(tid)
        if last and last[0] == wanted and time.monotonic() - last[1] < _BUILD_RETRY_SECONDS:
            continue
        _build_attempts[tid] = (wanted, time.monotonic())
        gen, reason = await _build_and_publish(tid)
        if gen is not None:
            built.append((tid, gen))
        elif reason is None and state == "unreadable" and database.background_leader:
            # Not rebuilt (sync held, above the envelope): no worker can load an index for this tenant.
            await report_not_loaded(tid, "document_unreadable")
    return built


def _shutting_down() -> bool:
    ev = database.shutdown_event
    return ev is not None and ev.is_set()


async def member_index_leader_task() -> None:
    """Leader-only loop (cancelled with the other leader jobs on demotion)."""
    while database.background_leader and not _shutting_down():
        try:
            await leader_tick()
        except asyncio.CancelledError:
            raise
        except REDIS_OUTAGE_ERRORS as exc:
            logger.info("member index build waits for Redis (%s)", type(exc).__name__)
        except Exception:
            logger.warning("member index build failed", exc_info=True)
        try:
            await stale_groups_tick()  # round 3b: identity.groups_stale follows the clock, not only syncs
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("member index: stale group check failed", exc_info=True)
        await asyncio.sleep(BUILD_POLL_SECONDS)


# --- in-memory generation (every worker) ------------------------------------------------------------


@dataclass(frozen=True)
class MemberIndex:
    """One generation in worker memory (v2): the tables, per group its members' person integers
    (``array('I')``) and per person its group integers (``array('H')``, built once at load)."""

    tenant: str
    generation: int
    built_at: str
    directory_synced_at: str | None
    groups: dict[str, dict[str, Any]]  # group id → its row of the groups table
    deleted_groups: dict[str, dict[str, Any]]
    group_ids: tuple[str, ...]  # group integer → id (sorted)
    people: tuple[str, ...]  # person integer → GUID (sorted)
    person_pos: dict[str, int]
    disabled_flags: bytes  # person integer → 1 for a disabled account
    group_members: tuple[array, ...]  # group integer → its members' person integers
    person_groups: tuple[array, ...]  # person integer → its group integers
    sam_by_domain: dict[str, dict[str, str]]
    sam_ambiguous: dict[str, frozenset[str]]
    alias: dict[str, str]
    netbios_to_dns: dict[str, str] = field(default_factory=dict)
    people_through_picked_groups: int = 0
    # Round 3b: each group's last good read (row ``synced_at``), parsed once; None when unreadable.
    group_read_at: dict[str, datetime | None] = field(default_factory=dict)

    @classmethod
    def from_value(cls, raw: Any) -> MemberIndex:
        """A Redis value ``encode_index`` wrote. ValueError for anything else (a v1 document included)."""
        return cls.from_doc(decode_index(raw))

    @classmethod
    def from_doc(cls, doc: Any) -> MemberIndex:
        if not isinstance(doc, dict) or doc.get("version") != INDEX_VERSION:
            raise ValueError("member index version not supported")
        generation = int(doc["generation"])
        rows = [dict(r) for r in doc.get("groups") or []]
        group_ids = tuple(str(r["id"]) for r in rows)
        if list(group_ids) != sorted(set(group_ids)) or len(group_ids) > 0xFFFF:
            raise ValueError("member index groups table not supported")
        people_rows = list(doc.get("people") or [])
        people = tuple(str(r["guid"]) for r in people_rows)
        if list(people) != sorted(set(people)):
            raise ValueError("member index people table not sorted")
        domains = [str(d).casefold() for d in doc.get("domains") or []]
        raw_members = list(doc.get("members") or [])
        if len(raw_members) != len(rows):
            raise ValueError("member index members do not match its groups")
        group_members: list[array] = []
        person_lists = [array("H") for _ in people]
        for gi, values in enumerate(raw_members):
            arr = values if isinstance(values, array) and values.typecode == "I" else array("I", values)
            if arr and (arr[-1] >= len(people) or any(a >= b for a, b in zip(arr, arr[1:]))):
                raise ValueError("member index members not readable")
            group_members.append(arr)
            for p in arr:
                person_lists[p].append(gi)
        disabled = bytearray(len(people))
        by_login: dict[tuple[str, str], set[str]] = {}
        for i, r in enumerate(people_rows):
            disabled[i] = 1 if r.get("disabled") is True else 0
            d = int(r.get("domain", -1))
            sam = str(r.get("sam") or "").casefold()
            if not -1 <= d < len(domains):
                raise ValueError("member index people table not readable")
            if sam and d >= 0:
                by_login.setdefault((domains[d], sam), set()).add(people[i])
        sam_by_domain: dict[str, dict[str, str]] = {}
        sam_ambiguous: dict[str, set[str]] = {}
        for (domain, sam), guids in by_login.items():
            if len(guids) > 1:
                sam_ambiguous.setdefault(domain, set()).add(sam)
            else:
                sam_by_domain.setdefault(domain, {})[sam] = next(iter(guids))
        groups = dict(zip(group_ids, rows))
        deleted = {str(r["id"]): dict(r) for r in doc.get("deleted_groups") or []}
        alias: dict[str, str] = {}
        for gid, meta in list(deleted.items()) + list(groups.items()):  # live rows win
            for key in (gid, meta.get("sid"), meta.get("object_guid")):
                if key:
                    alias[str(key).casefold()] = gid
        return cls(
            tenant=_tenant(doc.get("tenant")),
            generation=generation,
            built_at=str(doc.get("built_at") or ""),
            directory_synced_at=doc.get("directory_synced_at") or None,
            groups=groups,
            deleted_groups=deleted,
            group_ids=group_ids,
            people=people,
            person_pos={guid: i for i, guid in enumerate(people)},
            disabled_flags=bytes(disabled),
            group_members=tuple(group_members),
            person_groups=tuple(person_lists),
            sam_by_domain=sam_by_domain,
            sam_ambiguous={d: frozenset(v) for d, v in sam_ambiguous.items()},
            alias=alias,
            netbios_to_dns={
                str(k).casefold(): str(v).casefold() for k, v in (doc.get("netbios_to_dns") or {}).items()
            },
            people_through_picked_groups=int(doc.get("people_through_picked_groups") or 0),
            group_read_at={gid: _parse_iso(str(meta.get("synced_at") or "")) for gid, meta in groups.items()},
        )

    def grants(self, gid: str) -> bool:
        """The round-3b allow rule from the group's flags: no truncation, its own or a nested one."""
        meta = self.groups[gid]
        return not meta.get("truncated") and not meta.get("nested_truncated")

    def groups_of(self, guid: str) -> tuple[str, ...]:
        """Every group the person is known to be in (blocks use these), sorted by id."""
        p = self.person_pos.get(guid)
        return () if p is None else tuple(self.group_ids[gi] for gi in self.person_groups[p])

    def allow_groups_of(self, guid: str) -> tuple[str, ...]:
        """The memberships an allow may use before staleness (none for a disabled account)."""
        p = self.person_pos.get(guid)
        if p is None or self.disabled_flags[p]:
            return ()
        return tuple(gid for gid in (self.group_ids[gi] for gi in self.person_groups[p]) if self.grants(gid))

    def members_of(self, gid: str) -> tuple[str, ...]:
        gi = _position(self.group_ids, gid)
        return () if gi is None else tuple(self.people[p] for p in self.group_members[gi])

    def allow_members_of(self, gid: str) -> tuple[str, ...]:
        """The members an allow may name before staleness: none when the group does not grant."""
        gi = _position(self.group_ids, gid)
        if gi is None or not self.grants(gid):
            return ()
        return tuple(self.people[p] for p in self.group_members[gi] if not self.disabled_flags[p])

    def memberships(self) -> dict[str, tuple[str, ...]]:
        """Round 3's ``user_groups`` view (tests and diagnostics; lookups never build it)."""
        return {guid: self.groups_of(guid) for guid in self.people}

    def allow_memberships(self) -> dict[str, tuple[str, ...]]:
        """Round 3's ``user_allow_groups`` view, derived from the flags (tests and diagnostics)."""
        return {guid: self.allow_groups_of(guid) for guid in self.people}


def _position(ids: tuple[str, ...], gid: str) -> int | None:
    from bisect import bisect_left

    i = bisect_left(ids, gid)
    return i if i < len(ids) and ids[i] == gid else None


_cache: dict[str, MemberIndex] = {}
_tenants: set[str] = {"global"}
_background_tasks: list[asyncio.Task] = []
_pubsub_client: Any = None


def reset_for_tests(*, keep_tenants: bool = False) -> None:
    _cache.clear()
    _build_attempts.clear()
    _stale_reported.clear()
    _over_state.clear()
    _over_reported.clear()
    _not_loaded_state.clear()
    _not_loaded_reported.clear()
    _verified.clear()
    if not keep_tenants:
        _tenants.clear()
        _tenants.add("global")


def current_generation(tenant: str) -> int | None:
    index = _cache.get(_tenant(tenant))
    return index.generation if index else None


async def refresh(tenant: str) -> bool:
    """Swap to the published generation when it is not the one in memory. True when swapped.

    Redis down, no pointer, or an unreadable index: the generation in memory stays (last good).
    """
    tid = _tenant(tenant)
    _tenants.add(tid)
    if database.redis_client is None:
        return False
    try:
        pointer = await _read_pointer(tid)
        if pointer is None:
            return False
        held = _cache.get(tid)
        if held is not None and held.generation == pointer["generation"]:
            return False
        raw = await redis_call(database.redis_client.get, _INDEX_KEY.format(tenant=tid, gen=pointer["generation"]))
        if raw is None:
            logger.info("member index: generation %s for %s not readable yet", pointer["generation"], tid)
            return False
        # Round 4: v2 only. A v1 document (or anything not readable) is refused; the last good one stays.
        index = MemberIndex.from_value(raw)
        if index.generation != pointer["generation"] or index.tenant != tid:
            raise ValueError("member index does not match its pointer")
    except REDIS_OUTAGE_ERRORS as exc:
        logger.info("member index: Redis not answering (%s); keeping the last good generation", type(exc).__name__)
        return False
    except (KeyError, TypeError, ValueError) as exc:
        logger.warning("member index for %s unreadable (%s); keeping the last good generation", tid, exc)
        return False
    _cache[tid] = index
    return True


async def handle_event(data: str) -> None:
    """Pub/sub message ``{"tenant": …, "generation": …}``: read the pointer for that tenant."""
    msg = _decode(data)
    if not isinstance(msg, dict) or not str(msg.get("tenant") or "").strip():
        logger.debug("member index: ignored event %r", (data or "")[:80])
        return
    if "over_envelope" in msg:  # round 4: the leader's envelope state, for status() on this worker
        state = msg["over_envelope"]
        _apply_over_state(_tenant(str(msg["tenant"])), state if isinstance(state, dict) else None)
        return
    if "not_loaded_reason" in msg:  # round 5: the leader's not-loaded state, for status() on this worker
        _apply_not_loaded(_tenant(str(msg["tenant"])), msg["not_loaded_reason"])
        return
    await refresh(str(msg["tenant"]))


async def poll_once() -> None:
    for tid in sorted(_tenants):
        await refresh(tid)
        try:
            await _read_over_state(tid)
            await _read_not_loaded_state(tid)
        except REDIS_OUTAGE_ERRORS as exc:
            logger.info("member index: shared state not read (%s); keeping the last one", type(exc).__name__)


async def load_at_start() -> None:
    """Lifespan one-shot (``redis_steps.run``): runs inline while Redis answers, deferred otherwise,
    so a start during an outage spends nothing of the process-wide Redis breaker."""
    await poll_once()


async def _poll_loop() -> None:
    """Every POLL_SECONDS; it sleeps first (the start-up load is ``load_at_start``)."""
    while not _shutting_down():
        await asyncio.sleep(POLL_SECONDS)
        try:
            await poll_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("member index poll failed", exc_info=True)


def _set_pubsub_client(client: Any) -> None:
    global _pubsub_client
    _pubsub_client = client


async def _pubsub_loop() -> None:
    from ..redis_pubsub import run_subscription

    await run_subscription(CHANNEL, handle_event, what="member index events", on_client=_set_pubsub_client)


def start_background_tasks() -> None:
    """Every worker: the generation poll (every POLL_SECONDS) and the pub/sub swap."""
    if any(not t.done() for t in _background_tasks):
        return
    _background_tasks.append(create_tracked_task(_poll_loop(), name="member_index_poll"))
    _background_tasks.append(create_tracked_task(_pubsub_loop(), name="member_index_pubsub"))


async def shutdown_background_tasks() -> None:
    for t in _background_tasks:
        t.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await t
    _background_tasks.clear()
    global _pubsub_client
    if _pubsub_client is not None:
        with contextlib.suppress(Exception):
            await _pubsub_client.aclose()
        _pubsub_client = None


# --- lookups (request path: memory only) --------------------------------------------------------------


def max_stale_hours() -> int:
    """GROUP_POLICY_MAX_STALE_HOURS as ``config.parse_group_policy_max_stale_hours`` resolved it (24 by default)."""
    return max(1, int(getattr(config, "GROUP_POLICY_MAX_STALE_HOURS", 24) or 24))


def _too_old(read_at: datetime | None, now: datetime | None) -> bool:
    return read_at is None or (now or _utcnow()) - read_at > timedelta(hours=max_stale_hours())


def read_is_stale(synced_at: Any, now: datetime | None = None) -> bool:
    """A last good read (ISO text) older than max_stale_hours, or missing or unreadable (fails closed)."""
    return _too_old(_parse_iso(str(synced_at)) if synced_at else None, now)


def _stale(index: MemberIndex, now: datetime | None) -> bool:
    return read_is_stale(index.directory_synced_at, now)


def _group_stale(index: MemberIndex, gid: str, now: datetime | None) -> bool:
    """Round 3b: the group's own last good read is too old (a kept group list ages even while people sync)."""
    return _too_old(index.group_read_at.get(gid), now)


def stale_groups(synced_ats: Any, now: datetime | None = None) -> tuple[int, str | None]:
    """(how many of these last good group reads are stale, the oldest stale one as ISO; None when a stale
    group has no readable time or none is stale)."""
    count, oldest, unknown = 0, None, False
    for raw in synced_ats:
        if not read_is_stale(raw, now):
            continue
        count += 1
        read_at = _parse_iso(str(raw)) if raw else None
        if read_at is None:
            unknown = True
        elif oldest is None or read_at < oldest:
            oldest = read_at
    return count, None if unknown or oldest is None else _iso(oldest)


def groups_stale_payload(synced_ats: Any, now: datetime | None = None) -> dict[str, Any]:
    """The ``identity.groups_stale`` fields (active while any group is stale; no group names)."""
    count, oldest = stale_groups(synced_ats, now)
    return {"active": count > 0, "groups_stale": count, "oldest_group_synced_at": oldest,
            "max_stale_hours": max_stale_hours()}


async def _publish(event_id: str, **fields: Any) -> None:
    from ..notifications.service import get_notification_service

    await get_notification_service().publish(event_id, **fields)


_stale_reported: dict[str, tuple] = {}


async def report_groups_stale(tenant: str, *, now: datetime | None = None) -> None:
    """Leader: ``identity.groups_stale`` from the generation in memory, published when it changes.

    Runs after each build and on every leader pass, so the item turns on when a group crosses the
    limit with no sync at all. A failed publish is logged and tried again on the next pass; it never
    raises (the build and the loop go on).
    """
    tid = _tenant(tenant)
    index = _cache.get(tid)
    if index is None:
        return
    payload = groups_stale_payload((meta.get("synced_at") for meta in index.groups.values()), now)
    state = tuple(sorted(payload.items()))
    if _stale_reported.get(tid) == state:
        return
    try:
        await _publish("identity.groups_stale", **payload)
    except Exception:
        logger.warning("member index: groups_stale notification failed", exc_info=True)
        return
    _stale_reported[tid] = state


async def stale_groups_tick(*, now: datetime | None = None) -> None:
    """One leader pass of ``report_groups_stale`` over every tenant in memory."""
    if not database.background_leader:
        return
    for tid in sorted(_cache):
        await report_groups_stale(tid, now=now)


@dataclass(frozen=True)
class PersonLookup:
    in_directory: bool
    reason: str  # ok | disabled | no_index | not_in_directory
    generation: int | None
    groups: tuple[str, ...] = ()  # every group the person is known to be in (blocks use these)
    allow_groups: tuple[str, ...] = ()  # memberships an allow may use; empty when allows_apply is False,
    # and never a group whose own last good read is older than max_stale_hours (round 3b)
    allows_apply: bool = False  # False: no index, not in directory, disabled, or directory stale
    stale: bool = False
    directory_synced_at: str | None = None


@dataclass(frozen=True)
class GroupLookup:
    group_id: str
    found: bool
    missing_in_directory: bool
    generation: int | None
    name: str = ""
    deleted_in_ad_at: str | None = None
    truncated: bool = False
    partial: bool = False  # partial_reason is not empty
    members_known: int = 0
    member_count: int = 0
    partial_label: str = ""  # API text for logs; the console builds its own from the fields
    members_unresolved: int = 0  # member DNs that are neither an indexed person nor a group
    # truncated | nested_truncated | members_unresolved | nested_groups_not_covered (round 4: a label only)
    partial_reason: list[str] = field(default_factory=list)
    members: tuple[str, ...] = ()  # user GUIDs known (blocks)
    allow_members: tuple[str, ...] = ()  # empty when allows_grant is False
    allows_grant: bool = False
    stale: bool = False  # the directory's or this group's last good read is older than max_stale_hours
    # Round 3b (display only): groups the box did not import among the members; whether their people
    # are members (an in-chain read covers them); whether members_unresolved is exact, and why not.
    nested_groups_not_imported: int = 0
    nested_groups_covered: bool | None = False  # round 4 item 0 (c): None = its walk reaches a pick
    members_unresolved_exact: bool = True
    members_unresolved_inexact_reason: str | None = None
    picked: bool = False  # the DN is in the policy's selected_group_dns (as of its last good read)
    object_guid: str = ""  # W11 M6: the group's objectGUID, from its index row ("" when it has none)


@dataclass(frozen=True)
class SamLookup:
    user_guid: str | None
    reason: str  # ok | no_index | not_in_directory | ambiguous
    generation: int | None


def lookup_person(tenant: str, user_guid: str, *, now: datetime | None = None) -> PersonLookup:
    tid = _tenant(tenant)
    _tenants.add(tid)
    index = _cache.get(tid)
    if index is None:
        return PersonLookup(in_directory=False, reason="no_index", generation=None)
    guid = (user_guid or "").strip()
    stale = _stale(index, now)
    if not guid or guid not in index.person_pos:
        return PersonLookup(
            in_directory=False,
            reason="not_in_directory",
            generation=index.generation,
            stale=stale,
            directory_synced_at=index.directory_synced_at,
        )
    groups = index.groups_of(guid)
    if index.disabled_flags[index.person_pos[guid]]:
        return PersonLookup(
            in_directory=True,
            reason="disabled",
            generation=index.generation,
            groups=groups,
            stale=stale,
            directory_synced_at=index.directory_synced_at,
        )
    # Round 4: derived from the group's flags (no allow list is stored); stale groups give none (3b).
    allow_groups = () if stale else tuple(
        gid for gid in index.allow_groups_of(guid) if not _group_stale(index, gid, now)
    )
    return PersonLookup(
        in_directory=True,
        reason="ok",
        generation=index.generation,
        groups=groups,
        allow_groups=allow_groups,
        allows_apply=not stale,
        stale=stale,
        directory_synced_at=index.directory_synced_at,
    )


def lookup_group(tenant: str, group_id: str, *, now: datetime | None = None) -> GroupLookup:
    tid = _tenant(tenant)
    _tenants.add(tid)
    raw_id = (group_id or "").strip()
    index = _cache.get(tid)
    if index is None:
        return GroupLookup(group_id=raw_id, found=False, missing_in_directory=False, generation=None)
    gid = index.alias.get(raw_id.casefold())
    stale = _stale(index, now)
    meta = index.groups.get(gid) if gid else None
    if meta is None:
        gone = index.deleted_groups.get(gid) if gid else None
        return GroupLookup(
            group_id=gid or raw_id,
            found=False,
            missing_in_directory=True,
            generation=index.generation,
            name=str((gone or {}).get("name") or ""),
            deleted_in_ad_at=(gone or {}).get("deleted_in_ad_at"),
            stale=stale,
            object_guid=str((gone or {}).get("object_guid") or ""),
        )
    truncated = bool(meta.get("truncated"))
    known = int(meta.get("members_known") or 0)
    total = int(meta.get("member_count") or 0)
    unresolved = int(meta.get("members_unresolved") or 0)
    exact = bool(meta.get("members_unresolved_exact", unresolved == 0))  # an index from before round 3b
    nested_truncated = bool(meta.get("nested_truncated"))
    not_imported = int(meta.get("nested_groups_not_imported") or 0)
    # Round 4 item 0 (c): true, false or null; an index from before 3b has none (false unless picked).
    covered = meta["nested_groups_covered"] if "nested_groups_covered" in meta else meta.get("picked") is True
    covered = covered if covered is None or isinstance(covered, bool) else False
    on = {
        "truncated": truncated,
        "nested_truncated": nested_truncated,
        "members_unresolved": unresolved > 0,
        # Round 4 item 0 (a): a label only (allows_grant does not use it).
        "nested_groups_not_covered": not_imported > 0 and covered is not True,
    }
    reasons = [name for name in PARTIAL_REASONS if on[name]]  # item 0 (d): the one source of the values
    # Round 3b: the group's own last good read ages too (a kept list): past the limit, no allows, blocks stay.
    stale = stale or _group_stale(index, gid, now)
    allows_grant = not truncated and not nested_truncated and not stale
    return GroupLookup(
        group_id=gid,
        found=True,
        missing_in_directory=False,
        generation=index.generation,
        name=str(meta.get("name") or ""),
        truncated=truncated,
        partial=bool(reasons),
        members_known=known,
        member_count=total,
        partial_label=_partial_label(reasons, known=known, total=total, unresolved=unresolved,
                                     not_covered=not_imported),
        members_unresolved=unresolved,
        partial_reason=reasons,
        members=index.members_of(gid),
        allow_members=index.allow_members_of(gid) if allows_grant else (),
        allows_grant=allows_grant,
        stale=stale,
        nested_groups_not_imported=not_imported,
        nested_groups_covered=covered,
        members_unresolved_exact=exact,
        members_unresolved_inexact_reason=None if exact else str(meta.get("members_unresolved_inexact_reason") or "other"),
        picked=meta.get("picked") is True,
        object_guid=str(meta.get("object_guid") or ""),
    )


def _partial_label(reasons: list[str], *, known: int, total: int, unresolved: int, not_covered: int = 0) -> str:
    parts = []
    if "truncated" in reasons:
        parts.append(f"{known} of {total}")
    if "nested_truncated" in reasons:
        parts.append("nested group truncated")
    if "members_unresolved" in reasons:
        parts.append(f"{unresolved} members unresolved")
    if "nested_groups_not_covered" in reasons:
        parts.append(f"{not_covered} nested groups not covered")
    return "partial: " + "; ".join(parts) if parts else ""


def resolve_sam(tenant: str, domain: str, sam: str) -> SamLookup:
    """``domain`` is a DNS domain (``corp.example``) or a NetBIOS name (``CORP``) that the forest's crossRef
    map names (F4). Nothing else is guessed: no first label, no suffix."""
    tid = _tenant(tenant)
    _tenants.add(tid)
    index = _cache.get(tid)
    if index is None:
        return SamLookup(user_guid=None, reason="no_index", generation=None)
    d = (domain or "").strip().casefold()
    s = (sam or "").strip().casefold()
    if d and d not in index.sam_by_domain and d not in index.sam_ambiguous:
        d = index.netbios_to_dns.get(d, d)
    if d and s and s in index.sam_ambiguous.get(d, frozenset()):
        return SamLookup(user_guid=None, reason="ambiguous", generation=index.generation)
    guid = index.sam_by_domain.get(d, {}).get(s) if d and s else None
    if not guid:
        return SamLookup(user_guid=None, reason="not_in_directory", generation=index.generation)
    return SamLookup(user_guid=guid, reason="ok", generation=index.generation)


def status(tenant: str, *, now: datetime | None = None) -> dict[str, Any]:
    """For the console banner ("Directory not synced since …"): what this worker serves."""
    tid = _tenant(tenant)
    index = _cache.get(tid)
    # Round 4: above the envelope (the leader refused the last build, or a sync its snapshot), for the
    # Health card and the banner: the counts it measured; null while the directory fits.
    over = _over_state.get(tid)
    envelope = {"over_envelope": over is not None, "over_envelope_counts": dict(over) if over else None,
                # Round 5: why no index could be built or loaded (NOT_LOADED_REASONS), null when it could.
                # ``loaded`` stays what this worker serves (a last good generation may still be loaded).
                "not_loaded_reason": _not_loaded_state.get(tid)}
    if index is None:
        return {"loaded": False, "generation": None, "built_at": None, "directory_synced_at": None, "stale": True,
                "netbios_readable": False, "groups_stale": None, "oldest_group_synced_at": None,
                "max_stale_hours": max_stale_hours(), **envelope}
    groups_stale, oldest = stale_groups((meta.get("synced_at") for meta in index.groups.values()), now)
    return {
        **envelope,
        "loaded": True,
        "generation": index.generation,
        "built_at": index.built_at,
        "directory_synced_at": index.directory_synced_at,
        "stale": _stale(index, now),
        "max_stale_hours": max_stale_hours(),
        # Round 3b: groups whose own last good read is too old (their allows are off, blocks stay).
        "groups_stale": groups_stale,
        "oldest_group_synced_at": oldest,
        # F4: False when the crossRef map could not be read (the banner says NetBIOS logins are not resolved).
        "netbios_readable": bool(index.netbios_to_dns),
        "people_through_picked_groups": index.people_through_picked_groups,
    }
