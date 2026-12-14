"""The AI pack's own tamper-evident record: a hash chain of guard events plus signed daily checkpoints.

Rows hold ``Event.model_dump(mode="json")`` and nothing else (masked excerpts only, never prompt text).
A checkpoint seals the rows added since the previous one and is signed with the box's licence identity
key (Ed25519, through ``BoxIdentity.sign``; the private key is never read here). Pruning drops old rows
only up to a checkpoint, so ``verify`` can start from that checkpoint's ``head_hash``.

Nothing here logs an event.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
from pymongo import ReturnDocument
from pymongo.errors import BulkWriteError, DuplicateKeyError

from .. import config, database
from ..audit_chain import _mongo_client, _transaction_unsupported, canonical_json_for_hash, compute_entry_hash  # noqa: F401
from ..licensing.identity import get_box_identity

logger = logging.getLogger(__name__)

CHAIN, META, CHECKPOINTS = "ai_event_chain", "ai_event_chain_meta", "ai_chain_checkpoints"
USAGE = "ai_usage_daily"
_INT = ["int", "long"]
# A valid seq is below 2**53: no chain gets near it, a JSON reader keeps it exact, and a planted Int64 near 2**63
# can never become the tail whose next seq overflows BSON.
SEQ_LIMIT = 2 ** 53


def _seq(bounds: dict | None = None) -> dict:
    """The query for a valid seq (a 32- or 64-bit integer in [0, SEQ_LIMIT), not an array) within ``bounds``
    (``$gt`` or ``$lte``).

    On an array field MongoDB meets ``$type`` and each comparison with any element, so ``[0]`` matched the type and
    the range on their own; the explicit ``$not $type array`` keeps every array out. The filter is never trusted
    alone: each row read with it is checked again in Python (``_is_seq``)."""
    return {"$type": _INT, "$gte": 0, "$lt": SEQ_LIMIT, **(bounds or {}), "$not": {"$type": "array"}}


_VALID = _seq()
_BAD = {"$nor": [{"seq": _VALID}]}  # exactly the rows _VALID leaves out: each is a bad_row, never walked or sealed
_SCAN = 20  # rows read to find the first valid one at the tail or among the young rows
_META_ID = "singleton"
MAX_ISSUES = 50
MAX_SEAL = 100_000      # rows one checkpoint seals; the next one continues
_PAGE = 2000           # rows per batch of the one cursor verify reads the chain with
# The guard's counters, and the fail-open gap Envoy counts while the guard is down (tasks.gap_step writes these two
# on the "_envoy" row): the numbers an auditor most asks about are sealed with the rest.
_COUNTER_FIELDS = ("checked", "blocked", "recorded", "cannot_check", "upload_unchecked",
                   "passed_unchecked", "refused_guard_down")
_ENVOY_ROW = "_envoy"
_lock = asyncio.Lock()  # same-process serialisation on the no-transaction path
UNLOCKED_TRIES = 4      # no-transaction path: appends retried from a fresh head after losing a race


def _coll(name: str):
    c = database.authenticated_collection(name)
    if c is None:
        raise RuntimeError("store unavailable")
    return c


def checkpoint_bytes(cp: dict) -> bytes:
    return json.dumps(cp, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def box_key_id(public_pem: str) -> str:
    der = load_pem_public_key(public_pem.encode()).public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _ms_iso(dt: datetime) -> str:
    return _aware(dt).astimezone(timezone.utc).isoformat(timespec="milliseconds")


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)  # bson.Int64 is an int


def _is_seq(x: Any) -> bool:
    return _is_int(x) and 0 <= x < SEQ_LIMIT


def _valid_cp(doc: Any) -> dict | None:
    """The checkpoint of a stored document, or None when the document is not a well-formed checkpoint."""
    cp = doc.get("checkpoint") if isinstance(doc, dict) else None
    if not isinstance(cp, dict):
        return None
    ints = ("seq_from", "seq_to", "rows")
    if not _is_int(doc.get("_id")) or doc["_id"] != cp.get("seq_to"):
        return None
    if not all(_is_int(cp.get(k)) for k in ints) or not isinstance(cp.get("head_hash"), str):
        return None
    if not isinstance(cp.get("made_at"), (int, float)):
        return None
    try:
        checkpoint_bytes(cp)  # a value that is not JSON can be neither signed nor hashed into the next link
    except (TypeError, ValueError):
        return None
    return cp


def _day(ts: float | datetime) -> str:
    if isinstance(ts, datetime):
        return ts.astimezone(timezone.utc).strftime("%Y-%m-%d")
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


# ---------------------------------------------------------------- append

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _build_rows(fresh: Sequence[tuple[str, dict]], seq: int, prev: str | None) -> tuple[list[dict], str | None]:
    now = _utcnow()
    received = now.replace(microsecond=(now.microsecond // 1000) * 1000)  # Mongo keeps milliseconds
    rows = []
    for eid, ev in fresh:
        row = {"seq": seq, "event_id": eid, "received_at": received, "event": ev,
               "prev_hash": prev, "nonce": secrets.token_hex(16)}
        row["entry_hash"] = compute_entry_hash(prev, row)
        prev = row["entry_hash"]
        rows.append(row)
        seq += 1
    return rows, prev


async def _fresh(chain, events: Sequence[dict], kw: dict) -> list[tuple[str, dict]]:
    unique: dict[str, dict] = {}
    for ev in events:
        unique.setdefault(str(ev["id"]), ev)
    found = await chain.find({"event_id": {"$in": list(unique)}}, {"event_id": 1}, **kw).to_list(length=None)
    have = {d["event_id"] for d in found}
    return [(i, e) for i, e in unique.items() if i not in have]


async def _append(chain, meta, events: Sequence[dict], session: Any) -> int:
    """Transaction path: the meta document serialises writers (one $inc and one $set per batch)."""
    kw: dict[str, Any] = {"session": session}
    fresh = await _fresh(chain, events, kw)
    if not fresh:
        return 0
    n = len(fresh)
    m = await meta.find_one_and_update(
        {"_id": _META_ID},
        {"$inc": {"last_seq": n}, "$setOnInsert": {"head_hash": None}},
        upsert=True, return_document=ReturnDocument.AFTER, **kw,
    )
    rows, head = _build_rows(fresh, int(m["last_seq"]) - n + 1, m.get("head_hash"))
    await chain.insert_many(rows, **kw)
    await meta.update_one({"_id": _META_ID}, {"$set": {"head_hash": head}}, **kw)
    return n


async def _head(chain, meta) -> tuple[int, str | None]:
    """(last seq, its hash): the chain's own newest valid row, or the meta record when pruning emptied the chain.
    A row whose seq is not a valid integer is never the tail."""
    tails = await chain.find({"seq": _VALID}).sort("seq", -1).limit(_SCAN).to_list(length=_SCAN)
    tail = next((r for r in tails if _is_seq(r.get("seq"))), None)
    m = await meta.find_one({"_id": _META_ID}) or {}
    last = int(m.get("last_seq") or 0)
    if tail is not None and tail["seq"] >= last:
        return int(tail["seq"]), tail.get("entry_hash")
    return last, m.get("head_hash")


async def _append_unlocked(chain, meta, events: Sequence[dict]) -> int:
    """No-transaction path. Other processes may append too, so seq comes from the real tail just read and the
    unique ``seq`` index makes a lost race fail loudly. Nothing is ever deleted: an ordered insert that fails
    leaves a prefix of valid links (others may already link to it), and the retry re-reads the tail and chains
    only the events that have not landed yet (the unique ``event_id`` skips the rest). Bounded, then it raises."""
    added = 0
    for _ in range(UNLOCKED_TRIES):
        fresh = await _fresh(chain, events, {})
        if not fresh:
            return added
        last, prev = await _head(chain, meta)
        rows, head = _build_rows(fresh, last + 1, prev)
        try:
            await chain.insert_many(rows, ordered=True)
        except (DuplicateKeyError, BulkWriteError):
            continue
        added += len(rows)
        try:
            await meta.update_one({"_id": _META_ID, "last_seq": {"$lt": rows[-1]["seq"]}},
                                  {"$set": {"head_hash": head, "last_seq": rows[-1]["seq"]}}, upsert=True)
        except DuplicateKeyError:
            pass  # a later writer already moved the meta record on
        return added
    raise RuntimeError("ai chain: append lost the race too often")


async def append_events(events: Sequence[dict]) -> int:
    """Chain these events in one transaction. Event ids already chained are skipped. Returns rows added."""
    if not events:
        return 0
    chain, meta = _coll(CHAIN), _coll(META)
    client = _mongo_client(chain)
    if client is not None:
        try:
            async with await client.start_session() as session:
                return await session.with_transaction(lambda s: _append(chain, meta, events, s))
        except Exception as exc:
            if not _transaction_unsupported(exc):
                raise
            logger.debug("ai chain: transaction unavailable, using locked append")
    async with _lock:
        return await _append_unlocked(chain, meta, events)


# ---------------------------------------------------------------- checkpoint

async def _counters(d0: str, d1: str) -> list[dict]:
    usage = database.authenticated_collection(USAGE)
    if usage is None:
        return []
    docs = await usage.find({"day": {"$gte": d0, "$lte": d1}}).to_list(length=None)
    out = []
    for d in docs:
        if not isinstance(d.get("day"), str) or not isinstance(d.get("app"), str):
            continue  # not a counter row; it cannot be sealed and must not stop the checkpoint
        row = {"day": d["day"], "app": d["app"], **{k: int(d.get(k) or 0) for k in _COUNTER_FIELDS}}
        if d["app"] == _ENVOY_ROW and not any(row[k] for k in _COUNTER_FIELDS):
            continue  # an all-zero gap row says nothing: it is not sealed
        out.append(row)
    return sorted(out, key=lambda r: (r["day"], r["app"]))


async def _last_checkpoint(cps) -> dict | None:
    """The newest well-formed checkpoint; a malformed document (verify reports it) never stops sealing."""
    for d in await cps.find({}).sort("_id", -1).limit(20).to_list(length=20):
        if _valid_cp(d) is not None:
            return d
    return None


async def make_checkpoint(*, now: float | None = None) -> dict | None:
    """Seal the rows after the last checkpoint and sign it. None when there is nothing new."""
    chain, cps = _coll(CHAIN), _coll(CHECKPOINTS)
    now = time.time() if now is None else float(now)
    last = await _last_checkpoint(cps)
    query = {"seq": _seq({"$gt": last["_id"]} if last else None)}
    found = await chain.find(query, {"seq": 1, "entry_hash": 1, "received_at": 1}).sort("seq", 1).limit(MAX_SEAL).to_list(length=MAX_SEAL)
    rows = [r for r in found if _is_seq(r.get("seq"))]  # a row whose seq is not a valid integer is never sealed
    if not rows:
        return None
    if last and rows[0]["seq"] != last["_id"] + 1:
        logger.error("ai chain: rows after checkpoint %s do not follow it; nothing sealed", last["_id"])
        return None
    n = 1
    while n < len(rows) and rows[n]["seq"] == rows[n - 1]["seq"] + 1:
        n += 1
    rows = rows[:n]
    today = _day(now)
    last_cp = _valid_cp(last) if last else None
    d0 = _day(last_cp["made_at"]) if last else min(_day(rows[0]["received_at"]), today)
    identity = await get_box_identity()
    key_id = box_key_id(identity.public_pem)
    cp = {
        "seq_from": rows[0]["seq"],
        "seq_to": rows[-1]["seq"],
        "rows": n,
        "head_hash": rows[-1]["entry_hash"],
        "made_at": float(now),
        "last_received_at": _ms_iso(max(_aware(r["received_at"]) for r in rows)),
        "prev_checkpoint": hashlib.sha256(checkpoint_bytes(last_cp)).hexdigest() if last else None,
        "counters": await _counters(min(d0, today), today),
        "partial_days": [today],
        "key_id": key_id,
    }
    sig = identity.sign(checkpoint_bytes(cp))
    try:
        # The unique index on checkpoint.seq_from lets one checkpoint follow a given predecessor: of two
        # callers that sealed from the same point, the second insert fails and returns None.
        await cps.insert_one({"_id": cp["seq_to"], "checkpoint": cp,
                              "signature_b64": base64.b64encode(sig).decode(), "key_id": key_id})
    except DuplicateKeyError:
        return None  # another caller sealed the same rows first
    return cp


# ---------------------------------------------------------------- verify

def _signature_ok(pub, doc: dict) -> bool:
    try:
        pub.verify(base64.b64decode(doc["signature_b64"], validate=True), checkpoint_bytes(doc["checkpoint"]))
        return True
    except (InvalidSignature, ValueError, binascii.Error, KeyError, TypeError):
        return False


def _cutoff(now: float | None, retention_days: int | None) -> datetime:
    now = time.time() if now is None else float(now)
    days = config.AI_EVENT_RETENTION_DAYS if retention_days is None else retention_days
    return datetime.fromtimestamp(now - days * 86400, timezone.utc)


def _newer_than(iso: Any, cutoff: datetime) -> bool | None:
    """Is ``iso`` (a checkpoint's last_received_at) at or after the cutoff? None when unreadable or absent."""
    try:
        return _aware(datetime.fromisoformat(iso)) >= cutoff
    except (TypeError, ValueError):
        return None


async def verify(*, now: float | None = None, retention_days: int | None = None) -> dict:
    """Check links, hashes, sequence, and every checkpoint. Stored content never makes this raise: a bad
    document is an issue. ``now`` and ``retention_days`` (as for ``prune``) tell a legitimate prune from an
    erasure: rows sealed by a checkpoint that is still inside the retention must be there."""
    chain, cps = _coll(CHAIN), _coll(CHECKPOINTS)
    cutoff = _cutoff(now, retention_days)
    identity = await get_box_identity()
    pub = load_pem_public_key(identity.public_pem.encode())
    issues: list[dict] = []
    bad = 0

    def add(seq: Any, reason: str) -> None:
        nonlocal bad
        bad += 1
        if len(issues) < MAX_ISSUES:
            issues.append({"seq": seq if _is_int(seq) else None, "reason": reason})

    all_docs = await cps.find({}).sort("_id", 1).to_list(length=None)
    docs: list[dict] = []
    for d in all_docs:
        if _valid_cp(d) is None:
            add(d.get("_id") if isinstance(d, dict) else None, "bad_checkpoint")
        else:
            docs.append(d)
    by_to = {d["_id"]: d for d in docs}
    # Every row is either walked or reported, never both: a row whose seq is not a valid integer (missing, null,
    # text, a double, negative, a document, an array) is one bad_row and never switches the other rows' checks off.
    for _ in await chain.find(_BAD).limit(MAX_ISSUES + 1).to_list(length=MAX_ISSUES + 1):
        add(None, "bad_row")
    from_seq = to_seq = None
    count = 0
    heads: dict[int, str] = {}
    expected_prev: str | None = None
    expected_seq = 0
    # One cursor over the valid rows, in seq order: no seq is ever used as a page cursor.
    async for row in chain.find({"seq": _VALID}).sort("seq", 1).batch_size(_PAGE):
        s = row.get("seq")
        if not _is_seq(s):
            add(None, "bad_row")  # the store's filter let it through; it is still reported once and skipped
            continue
        if from_seq is None:  # the first valid row: from the chain's start, or from the checkpoint before it
            from_seq = expected_seq = s
            if s != 1:
                anchor = by_to.get(s - 1)
                if anchor is None:
                    add(s, "no_anchor")
                    expected_prev = row.get("prev_hash")
                else:
                    expected_prev = anchor["checkpoint"]["head_hash"]
        count += 1
        if s > expected_seq:
            add(expected_seq, "seq_gap")
        elif s < expected_seq:
            add(s, "seq_duplicate")
        if row.get("prev_hash") != expected_prev:
            add(s, "prev_hash_mismatch")
        try:
            hash_ok = compute_entry_hash(row.get("prev_hash"), row) == row.get("entry_hash")
        except Exception:  # noqa: BLE001 - a row that cannot even be hashed
            hash_ok = False
        if not hash_ok:
            add(s, "entry_hash_mismatch")
        if s in by_to:
            heads[s] = row.get("entry_hash")
        expected_prev = row.get("entry_hash")
        expected_seq = max(expected_seq, s + 1)
        to_seq = s
    prev_doc: dict | None = None
    for d in docs:
        cp = d["checkpoint"]
        seq_to = cp["seq_to"]
        if not _signature_ok(pub, d):
            add(seq_to, "bad_signature")
        if d["_id"] != seq_to:
            add(seq_to, "checkpoint_id_mismatch")
        want = hashlib.sha256(checkpoint_bytes(prev_doc["checkpoint"])).hexdigest() if prev_doc else None
        if cp.get("prev_checkpoint") != want:
            add(seq_to, "bad_prev_checkpoint")
        if cp["rows"] != seq_to - cp["seq_from"] + 1 or (
            prev_doc and cp["seq_from"] != prev_doc["checkpoint"]["seq_to"] + 1
        ):
            add(seq_to, "checkpoint_range")
        if seq_to in heads and heads[seq_to] != cp["head_hash"]:
            add(seq_to, "head_hash_mismatch")
        if to_seq is not None and seq_to > to_seq:
            add(seq_to, "rows_missing_after_checkpoint")
        elif to_seq is None or seq_to < from_seq:
            # Its rows are gone (pruned, or erased). Pruning only takes a checkpoint whose rows are all older
            # than the retention, so one that still reaches inside it was erased early.
            recent = _newer_than(cp.get("last_received_at"), cutoff)
            if recent is None:
                if to_seq is None:
                    add(seq_to, "rows_missing_after_checkpoint")
            elif recent:
                add(seq_to, "rows_missing_within_retention")
        prev_doc = d
    return {"ok": bad == 0, "from_seq": from_seq, "to_seq": to_seq, "rows": count,
            "checkpoints": len(all_docs), "issues": issues}


# ---------------------------------------------------------------- prune

async def prune(*, retention_days: int, now: float | None = None) -> int:
    """Drop chain rows older than the retention, only up to a checkpoint, and the old ai_prompt dlp_events.

    No assumption that ``received_at`` rises with ``seq``: it cuts at the newest checkpoint that lies before the
    first row still inside the retention, so a row younger than the retention is never deleted. Returns the chain
    rows deleted. Checkpoints are kept: they are what verification starts from.
    """
    from .internal_routes import EVENT_CHANNEL, EVENT_TENANT  # late: internal_routes imports this module

    cutoff = _cutoff(now, retention_days)
    chain, cps = _coll(CHAIN), _coll(CHECKPOINTS)
    deleted = 0
    # Only valid rows place the cut and only valid rows are deleted: a bad row (verify reports it) neither stops
    # retention nor is removed with the record, and a malformed checkpoint is never the bound.
    found = await chain.find({"received_at": {"$gte": cutoff}, "seq": _VALID}, {"seq": 1}).sort("seq", 1).limit(_SCAN).to_list(length=_SCAN)
    young = next((r["seq"] for r in found if _is_seq(r.get("seq"))), None)
    bound = None
    if young is not None or not found:
        flt = {"_id": {"$type": _INT, **({"$lt": young} if young is not None else {})}}
        got = await cps.find(flt).sort("_id", -1).limit(_SCAN).to_list(length=_SCAN)
        bound = next((d["_id"] for d in got if _valid_cp(d) is not None), None)
    if bound is not None:
        res = await chain.delete_many({"seq": _seq({"$lte": bound})})
        deleted = int(res.deleted_count)
    events = database.dlp_events_collection
    if events is not None:
        await events.delete_many({"tenant_id": EVENT_TENANT, "channel": EVENT_CHANNEL, "timestamp": {"$lt": cutoff}})
    return deleted
