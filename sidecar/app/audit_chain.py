"""Tamper-evident admin audit chain: each row links to the previous via SHA-256 and a random nonce.

Every row is also signed (HMAC, ``AUDIT_CHAIN_SIGNING_KEY``), and the head is sealed by checkpoints
signed with the appliance box key and kept in a separate collection (F-032).

Anyone who can **read** an earlier signed head (Mongo read or backup) can later restore it and
truncate newer rows without the HMAC key; checkpoints are signed with the box key stored in
Mongo too. Only an **off-box anchor** closes that gap when the writer can replace rows, meta,
and checkpoints together.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError, OperationFailure

from prometheus_client import Counter

from . import config

logger = logging.getLogger(__name__)

SIGNING_KEY_MIN_LENGTH = 32
# W6-R round 5: a restart keeps a key that is set (a blank one counts as missing) and no support action can edit
# secrets, so a short key is never "replaced by support". Never the key or its length.
SHORT_KEY_GUIDANCE = (
    f"A key that is set but shorter than {SIGNING_KEY_MIN_LENGTH} characters is kept by a restart. Setup makes a "
    "long key, so a short one means the stack .env was edited by hand: in a dev or lab checkout, put a key of at "
    f"least {SIGNING_KEY_MIN_LENGTH} characters there and restart; on an appliance, contact Amastan support."
)
CHECKPOINT_EVERY_ROWS = 1000
CHECKPOINT_EVERY = timedelta(hours=1)
INCOMPLETE_STARTED_AGE = timedelta(minutes=1)

swg_audit_head_repairs_total = Counter(
    "swg_audit_head_repairs_total",
    "Times the admin audit signed head was repaired after a crash lag",
)
_head_repair_events = 0


def audit_head_repairs_total() -> int:
    """Test/ops helper: number of head-repair events in this process."""
    return _head_repair_events


def signing_key_problem() -> str | None:
    """Why there is no usable signing key: ``missing`` (unset or blank), ``too_short`` (under
    SIGNING_KEY_MIN_LENGTH characters after strip), or None when the key is usable. Never the key."""
    raw = (getattr(config, "AUDIT_CHAIN_SIGNING_KEY", None) or "").strip()
    if not raw:
        return "missing"
    if len(raw) < SIGNING_KEY_MIN_LENGTH:
        return "too_short"
    return None


def _signing_key() -> bytes | None:
    """HMAC key from AUDIT_CHAIN_SIGNING_KEY. Without it rows stay hash-linked and explicitly unsigned."""
    if signing_key_problem() is not None:
        return None
    return (getattr(config, "AUDIT_CHAIN_SIGNING_KEY", None) or "").strip().encode("utf-8")


def signing_key_id() -> str | None:
    """First 16 hex chars of SHA-256(signing key), stored on each signed row and on the signed head."""
    key = _signing_key()
    if not key:
        return None
    return hashlib.sha256(key).hexdigest()[:16]


def compute_entry_signature(prev_hash: str | None, entry_hash: str) -> str | None:
    """HMAC-SHA256 over prev_hash|entry_hash when signing key configured."""
    key = _signing_key()
    if not key:
        return None
    prefix = "" if prev_hash in (None, "") else str(prev_hash)
    msg = f"{prefix}|{entry_hash}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def head_signing_payload(
    head_seq: int,
    head_hash: str,
    head_at: str,
    key_id: str | None,
    *,
    first_signed_seq: int | None = None,
) -> bytes:
    body: dict[str, Any] = {
        "first_signed_seq": first_signed_seq,
        "head_at": head_at,
        "head_hash": head_hash,
        "head_seq": int(head_seq),
        "signing_key_id": key_id,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compute_head_signature(
    head_seq: int,
    head_hash: str,
    head_at: str,
    key_id: str | None,
    *,
    first_signed_seq: int | None = None,
) -> str | None:
    key = _signing_key()
    if not key or not key_id:
        return None
    return hmac.new(
        key,
        head_signing_payload(head_seq, head_hash, head_at, key_id, first_signed_seq=first_signed_seq),
        hashlib.sha256,
    ).hexdigest()


def verify_head_signature(meta: dict[str, Any]) -> bool:
    key = _signing_key()
    if not key:
        return True
    sig = meta.get("head_signature")
    key_id = meta.get("head_signing_key_id")
    head_seq = meta.get("head_seq")
    head_hash = meta.get("head_hash")
    head_at = meta.get("head_at")
    first_signed = meta.get("first_signed_seq")
    if not sig or key_id is None or head_seq is None or not head_hash or not head_at:
        return False
    want = compute_head_signature(
        int(head_seq),
        str(head_hash),
        str(head_at),
        str(key_id),
        first_signed_seq=int(first_signed) if first_signed is not None else None,
    )
    return bool(want and hmac.compare_digest(want, str(sig)))

_META_SINGLETON_ID = "singleton"
_audit_meta_locks: dict[int, asyncio.Lock] = {}


def canonical_json_for_hash(entry: dict[str, Any]) -> str:
    """Stable JSON for hashing; excludes volatile / derived fields."""

    def _norm(obj: Any) -> Any:
        """Normalize nested values for stable canonical JSON hashing."""
        if isinstance(obj, ObjectId):
            return str(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, dict):
            return {str(k): _norm(v) for k, v in sorted(obj.items())}
        if isinstance(obj, list):
            return [_norm(v) for v in obj]
        return obj

    # entry_signature is derived from entry_hash, so it must not be an input to it.
    skip = frozenset({"_id", "entry_hash", "entry_signature"})
    payload = {k: _norm(entry[k]) for k in sorted(entry.keys()) if k not in skip}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_entry_hash(prev_hash: str | None, entry: dict[str, Any]) -> str:
    """
    SHA-256 hex digest of (prev_hash string + canonical JSON of entry without _id/entry_hash).

    For the first chain entry, ``prev_hash`` is None and the prefix is empty.
    """
    prefix = "" if prev_hash in (None, "") else str(prev_hash)
    body = prefix + canonical_json_for_hash(entry)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _meta_lock(meta_coll) -> asyncio.Lock:
    """Per-meta-collection asyncio lock for non-transactional fallback serialization."""
    key = id(meta_coll)
    if key not in _audit_meta_locks:
        _audit_meta_locks[key] = asyncio.Lock()
    return _audit_meta_locks[key]


def _mongo_client(coll) -> Any | None:
    """Return the Motor client for ``coll``, if available."""
    database = getattr(coll, "database", None)
    if database is None:
        return None
    return getattr(database, "client", None)


def _row_timestamp_iso(doc: dict[str, Any]) -> str:
    ts = doc.get("timestamp")
    if isinstance(ts, datetime):
        return ts.isoformat()
    return str(ts)


def _lagging_rows_valid(rows: list[dict[str, Any]], head_seq: int) -> bool:
    """True when every row after ``head_seq`` is a contiguous valid extension of the chain.

    When the signing key is present, lagging rows must carry a valid HMAC. When the key is
    absent, only unsigned lagging rows can be adopted (signed lag cannot be checked or sealed).
    """
    if not rows or head_seq >= max(int(r.get("seq") or 0) for r in rows):
        return True
    key = _signing_key()
    by_seq = {int(r["seq"]): r for r in rows if r.get("seq") is not None}
    if head_seq not in by_seq:
        return False
    prev_hash = str(by_seq[head_seq]["entry_hash"])
    last = max(by_seq)
    for seq in range(head_seq + 1, last + 1):
        row = by_seq.get(seq)
        if row is None:
            return False
        if row.get("prev_hash") != prev_hash:
            return False
        if compute_entry_hash(prev_hash, row) != row.get("entry_hash"):
            return False
        if key is None:
            if row.get("entry_signature") or (row.get("signing_state") == "signed"):
                return False
        else:
            sig = row.get("entry_signature")
            want = compute_entry_signature(prev_hash, str(row["entry_hash"])) or ""
            if not sig or not hmac.compare_digest(want, str(sig)):
                return False
        prev_hash = str(row["entry_hash"])
    return True


def _lagging_rows_structurally_linked(rows: list[dict[str, Any]], head_seq: int) -> bool:
    """Hash-link check only (no HMAC). Used when the key is missing so signatures cannot be verified."""
    if not rows or head_seq >= max(int(r.get("seq") or 0) for r in rows):
        return True
    by_seq = {int(r["seq"]): r for r in rows if r.get("seq") is not None}
    if head_seq not in by_seq:
        return False
    prev_hash = str(by_seq[head_seq]["entry_hash"])
    last = max(by_seq)
    for seq in range(head_seq + 1, last + 1):
        row = by_seq.get(seq)
        if row is None:
            return False
        if row.get("prev_hash") != prev_hash:
            return False
        if compute_entry_hash(prev_hash, row) != row.get("entry_hash"):
            return False
        prev_hash = str(row["entry_hash"])
    return True


async def _advance_signed_head(meta_coll, coll, meta: dict[str, Any], *, session: Any | None = None) -> None:
    """Set the signed head meta fields to the chain tail row."""
    kw: dict[str, Any] = {}
    if session is not None:
        kw["session"] = session
    rows = await coll.find({}).sort("seq", -1).limit(1).to_list(length=1)
    if not rows:
        return
    tail = rows[0]
    head_seq = int(tail["seq"])
    head_hash = str(tail["entry_hash"])
    head_at = _row_timestamp_iso(tail)
    kid = signing_key_id()
    first_signed = meta.get("first_signed_seq")
    if first_signed is None and kid:
        fs_row = await coll.find({"entry_signature": {"$exists": True}}).sort("seq", 1).limit(1).to_list(length=1)
        if fs_row:
            first_signed = int(fs_row[0]["seq"])
    head_sig = compute_head_signature(head_seq, head_hash, head_at, kid, first_signed_seq=first_signed)
    update: dict[str, Any] = {
        "head_hash": head_hash,
        "head_seq": head_seq,
        "head_at": head_at,
        "head_signing_key_id": kid,
        "head_signature": head_sig,
    }
    if first_signed is not None:
        update["first_signed_seq"] = int(first_signed)
    await meta_coll.update_one({"_id": _META_SINGLETON_ID}, {"$set": update}, **kw)


async def repair_lagging_audit_head(coll, meta_coll, *, record_trail: bool = True) -> int:
    """Advance a signed head left behind after a crash when tail rows are validly signed.

    When the HMAC key is missing, never adopt lagging rows (F-149): unsigned tips stay beyond
    the signed head and verify reports ``unsigned_after_seq``; the head signature is kept.
    """
    global _head_repair_events
    find_one = getattr(meta_coll, "find_one", None)
    if find_one is None:
        return 0
    # F-149: without the key, adopting unsigned lag would null the head signature.
    if _signing_key() is None:
        return 0
    meta = await find_one({"_id": _META_SINGLETON_ID})
    if not meta or meta.get("head_seq") is None:
        return 0
    rows = await coll.find({}).sort("seq", 1).to_list(length=None)
    if not rows:
        return 0
    head_seq = int(meta["head_seq"])
    last_seq = int(meta.get("last_seq") or rows[-1]["seq"])
    if head_seq >= last_seq:
        return 0
    if not _lagging_rows_valid(rows, head_seq):
        return 0
    await _advance_signed_head(meta_coll, coll, meta)
    lag = last_seq - head_seq
    _head_repair_events += 1
    try:
        swg_audit_head_repairs_total.inc()
    except Exception:  # noqa: BLE001 — metrics must not block repair
        pass
    logger.info("audit head repaired: %s rows", lag)
    if record_trail and lag > 0:
        try:
            await _append_audit_record(
                coll,
                meta_coll,
                {
                    "user_id": "system",
                    "tenant_id": "global",
                    "action": "audit_head_repaired",
                    "details": {
                        "summary": f"audit head repaired: {lag} entries",
                        "lagging_count": int(lag),
                        "state": "completed",
                    },
                },
                skip_repair=True,
            )
        except Exception:  # noqa: BLE001 — repair itself already succeeded
            logger.exception("audit head repair trail entry failed")
    return lag


async def repair_audit_head_on_startup() -> None:
    from . import database

    coll = database.admin_audit_collection
    meta = database.admin_audit_meta_collection
    if coll is None or meta is None:
        return
    try:
        await repair_lagging_audit_head(coll, meta)
    except Exception:  # noqa: BLE001
        logger.exception("audit head repair at startup failed")


def _transaction_unsupported(exc: BaseException) -> bool:
    """True when the deployment cannot run multi-document transactions (e.g. standalone Mongo)."""
    if isinstance(exc, OperationFailure):
        code = int(getattr(exc, "code", 0) or 0)
        labels = set(getattr(exc, "error_labels", None) or [])
        if code in (20, 303, 40415) or "TransientTransactionError" in labels:
            return True
        msg = str(exc).lower()
        return "replica set" in msg or "transaction" in msg and "not supported" in msg
    return False


async def _append_audit_record(
    coll,
    meta_coll,
    entry: dict[str, Any],
    *,
    session: Any | None = None,
    skip_repair: bool = False,
) -> dict[str, Any]:
    """
    Atomically extend the chain using meta ``head_hash`` (not ``_id`` ordering).

    Must run inside a transaction or under the meta asyncio lock.
    """
    kw: dict[str, Any] = {}
    if session is not None:
        kw["session"] = session

    if not skip_repair:
        await repair_lagging_audit_head(coll, meta_coll)

    meta = await meta_coll.find_one_and_update(
        {"_id": _META_SINGLETON_ID},
        {
            "$inc": {"last_seq": 1},
            "$setOnInsert": {"head_hash": None},
        },
        upsert=True,
        return_document=ReturnDocument.AFTER,
        **kw,
    )
    seq = int(meta["last_seq"])
    prev_link: str | None = meta.get("head_hash")

    # MongoDB datetimes keep milliseconds. Hash that same value so verify matches the stored row.
    now = datetime.now(timezone.utc)
    ts = now.replace(microsecond=(now.microsecond // 1000) * 1000)
    nonce = secrets.token_hex(16)
    kid = signing_key_id()
    record: dict[str, Any] = {
        "seq": seq,
        "timestamp": ts,
        "user_id": entry["user_id"],
        "tenant_id": entry["tenant_id"],
        "action": entry["action"],
        "details": dict(entry.get("details") or {}),
        "prev_hash": prev_link,
        "nonce": nonce,
        "signing_state": "signed" if kid else "unsigned",
    }
    if kid:
        record["signing_key_id"] = kid
    entry_hash = compute_entry_hash(prev_link, record)
    record["entry_hash"] = entry_hash
    sig = compute_entry_signature(prev_link, entry_hash)
    if sig and kid:
        record["entry_signature"] = sig

    ins = await coll.insert_one(record, **kw)
    oid = ins.inserted_id

    find_one = getattr(meta_coll, "find_one", None)
    meta_now = (await find_one({"_id": _META_SINGLETON_ID}, **kw) if find_one else None) or {}
    first_signed = meta_now.get("first_signed_seq")
    if kid and first_signed is None:
        first_signed = seq
    head_at = ts.isoformat()
    head_sig = compute_head_signature(seq, entry_hash, head_at, kid, first_signed_seq=first_signed)
    head_set: dict[str, Any] = {
        "head_hash": entry_hash,
        "head_seq": seq,
        "head_at": head_at,
        "head_signing_key_id": kid,
        "head_signature": head_sig,
    }
    if first_signed is not None:
        head_set["first_signed_seq"] = int(first_signed)
    await meta_coll.update_one({"_id": _META_SINGLETON_ID}, {"$set": head_set}, **kw)

    return {**record, "_id": oid}


async def _write_audit_entry_transaction(coll, meta_coll, entry: dict[str, Any], client: Any) -> dict[str, Any]:
    """Mongo multi-document transaction when the deployment supports it."""

    async def _txn_body(session: Any) -> dict[str, Any]:
        return await _append_audit_record(coll, meta_coll, entry, session=session)

    async with await client.start_session() as session:
        return await session.with_transaction(_txn_body)


async def _write_audit_entry_locked(coll, meta_coll, entry: dict[str, Any]) -> dict[str, Any]:
    """Serialize appends with a process-local lock when transactions are unavailable."""
    async with _meta_lock(meta_coll):
        return await _append_audit_record(coll, meta_coll, entry)


async def write_audit_entry(
    coll,
    meta_coll,
    entry: dict[str, Any],
) -> dict[str, Any]:
    """
    Append one audit row with ``prev_hash``, ``nonce``, and ``entry_hash`` chain fields.

    Uses a Mongo transaction when possible; otherwise a meta-document lock plus
    ``head_hash`` on the singleton anchor (seq-ordered chain, no ``_id`` fork).
    """
    client = _mongo_client(coll)
    if client is not None:
        try:
            return await _write_audit_entry_transaction(coll, meta_coll, entry, client)
        except Exception as exc:
            if not _transaction_unsupported(exc):
                raise
            logger.debug("Audit chain transaction unavailable, using locked append: %s", exc)
    return await _write_audit_entry_locked(coll, meta_coll, entry)


def checkpoint_bytes(cp: dict[str, Any]) -> bytes:
    """Canonical bytes of a checkpoint: what the box key signs."""
    return json.dumps(cp, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def box_key_id(public_pem: str) -> str:
    """Short id of the box public key (same form as the AI chain's)."""
    der = load_pem_public_key(public_pem.encode()).public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


async def _first_signed_seq(coll) -> int | None:
    rows = await coll.find({"entry_signature": {"$exists": True}}).sort("seq", 1).limit(1).to_list(length=1)
    return int(rows[0]["seq"]) if rows else None


async def make_checkpoint(
    coll,
    checkpoints_coll,
    *,
    identity,
    now: datetime | None = None,
    incomplete_started: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Seal the current head: ``(seq, entry_hash)`` signed with the appliance box key.

    Written every ``CHECKPOINT_EVERY_ROWS`` rows or every ``CHECKPOINT_EVERY``, whichever comes
    first. Returns the stored document, or None when nothing is due (or another writer sealed
    the same head). One writer only (the leader): each checkpoint links to the one before it.

    ``incomplete_started`` (F-150) is sealed into the signed payload when present so a restored
    database without the meta field still verifies as incomplete.
    """
    now = _aware(now or datetime.now(timezone.utc))
    head_rows = await coll.find({}).sort("seq", -1).limit(1).to_list(length=1)
    if not head_rows or not head_rows[0].get("entry_hash"):
        return None
    head = head_rows[0]
    last_rows = await checkpoints_coll.find({}).sort("_id", -1).limit(1).to_list(length=1)
    last = last_rows[0] if last_rows else None
    last_cp = (last or {}).get("checkpoint") or {}
    if last is not None:
        new_rows = int(head["seq"]) - int(last["_id"])
        if new_rows <= 0:
            return None
        try:
            age = now - _aware(datetime.fromisoformat(str(last_cp.get("made_at"))))
        except ValueError:
            age = CHECKPOINT_EVERY  # unreadable time on the last checkpoint: seal again now
        if new_rows < CHECKPOINT_EVERY_ROWS and age < CHECKPOINT_EVERY:
            return None
    # Where signing began. Once sealed it is carried forward, so stripping signatures later
    # cannot pass the stripped rows off as rows from before the key existed.
    first_signed = last_cp.get("first_signed_seq")
    if first_signed is None:
        first_signed = await _first_signed_seq(coll)
    key_id = box_key_id(identity.public_pem)
    cp: dict[str, Any] = {
        "seq": int(head["seq"]),
        "entry_hash": head["entry_hash"],
        "made_at": now.isoformat(),
        "first_signed_seq": first_signed,
        "prev_checkpoint": hashlib.sha256(checkpoint_bytes(last_cp)).hexdigest() if last is not None else None,
        "key_id": key_id,
    }
    if incomplete_started:
        cp["incomplete_started"] = list(incomplete_started)
    doc = {
        "_id": cp["seq"],
        "checkpoint": cp,
        "signature_b64": base64.b64encode(identity.sign(checkpoint_bytes(cp))).decode(),
        "key_id": key_id,
        # W9-1 §13.1/§14.4: unsigned copy of the box public key, a cross-check for the SIEM
        # exporter only (its trust source is the box key mount); verify never reads it.
        "public_pem": identity.public_pem,
    }
    try:
        await checkpoints_coll.insert_one(doc)
    except DuplicateKeyError:
        return None  # another writer sealed this head first
    return doc


def _checkpoint_signature_ok(public_key, doc: dict[str, Any]) -> bool:
    try:
        public_key.verify(base64.b64decode(doc["signature_b64"], validate=True), checkpoint_bytes(doc["checkpoint"]))
        return True
    except (InvalidSignature, ValueError, binascii.Error, KeyError, TypeError):
        return False


def _parse_aware(ts: Any) -> datetime | None:
    if isinstance(ts, datetime):
        return _aware(ts)
    if isinstance(ts, str):
        try:
            return _aware(datetime.fromisoformat(ts))
        except ValueError:
            return None
    return None


def _unpaired_started_older_than(
    rows: list[dict[str, Any]],
    *,
    meta: dict[str, Any] | None,
    older_than: timedelta,
    now: datetime | None = None,
) -> tuple[int, list[int]]:
    """Return (count, seqs) of started entries left unpaired and older than ``older_than``.

    Prefers the durable ``meta.incomplete_started`` list (completion-write failures). Also
    scans the chain for ``state=started`` rows with no later ``completed``/``failed`` for the
    same action. Acknowledged seqs in ``meta.incomplete_acked_seqs`` are ignored.
    """
    now = _aware(now or datetime.now(timezone.utc))
    acked = {int(s) for s in ((meta or {}).get("incomplete_acked_seqs") or [])}
    sticky = list((meta or {}).get("incomplete_started") or [])
    sticky_seqs: dict[int, datetime | None] = {}
    for item in sticky:
        try:
            seq = int(item.get("seq"))
        except (TypeError, ValueError, AttributeError):
            continue
        sticky_seqs[seq] = _parse_aware(item.get("at"))

    completed_or_failed: set[tuple[str, int]] = set()
    started_rows: list[tuple[int, str, datetime | None]] = []
    for row in rows:
        details = row.get("details") if isinstance(row.get("details"), dict) else {}
        state = details.get("state")
        action = str(row.get("action") or "")
        try:
            seq = int(row.get("seq"))
        except (TypeError, ValueError):
            continue
        if state in ("completed", "failed"):
            completed_or_failed.add((action, seq))
        elif state == "started":
            started_rows.append((seq, action, _parse_aware(row.get("timestamp"))))

    unpaired: dict[int, datetime | None] = dict(sticky_seqs)
    for seq, action, ts in started_rows:
        if seq in acked:
            continue
        later_done = any(
            a == action and s > seq for (a, s) in completed_or_failed
        ) or any(
            (r.get("details") or {}).get("state") in ("completed", "failed")
            and str(r.get("action") or "") == action
            and int(r.get("seq") or 0) > seq
            for r in rows
        )
        if not later_done:
            unpaired.setdefault(seq, ts)

    aged = []
    for seq, ts in unpaired.items():
        if seq in acked:
            continue
        when = ts or now - older_than - timedelta(seconds=1)
        if now - when >= older_than:
            aged.append(seq)
    aged.sort()
    return len(aged), aged


def _verify_rows(rows: list[dict[str, Any]], issues: list[dict[str, Any]]) -> tuple[int, int | None, bool]:
    """Hash links and row signatures. Returns (signatures checked, first signed seq, saw_signed_row)."""
    key = _signing_key()
    cur_kid = signing_key_id()
    prev_verified_entry_hash: str | None = None
    first_signed: int | None = None
    signatures_checked = 0
    saw_signed = False
    signing_stopped = False

    for doc in rows:
        seq = doc.get("seq")
        if not doc.get("entry_hash"):
            issues.append({"seq": seq, "reason": "missing_entry_hash"})
            continue

        ph = doc.get("prev_hash")
        if prev_verified_entry_hash is None:
            if ph is not None:
                issues.append({"seq": seq, "reason": "first_hashed_row_expected_null_prev_hash", "got_prev_hash": ph})
        else:
            if ph != prev_verified_entry_hash:
                issues.append(
                    {
                        "seq": seq,
                        "reason": "prev_hash_mismatch",
                        "expected": prev_verified_entry_hash,
                        "got": ph,
                    }
                )

        expected = compute_entry_hash(ph if ph is not None else None, doc)
        if expected != doc.get("entry_hash"):
            issues.append(
                {
                    "seq": seq,
                    "reason": "entry_hash_mismatch",
                    "expected": expected,
                    "got": doc.get("entry_hash"),
                }
            )

        state = doc.get("signing_state") or ("signed" if doc.get("entry_signature") else "unsigned")
        sig = doc.get("entry_signature")
        row_kid = doc.get("signing_key_id")

        if state == "signed" or sig:
            saw_signed = True
            if first_signed is None:
                first_signed = seq
            if key is None:
                issues.append({"seq": seq, "reason": "signing_key_unavailable"})
            elif sig:
                want = compute_entry_signature(ph, doc["entry_hash"]) or ""
                signatures_checked += 1
                if hmac.compare_digest(want, str(sig)):
                    if cur_kid and row_kid and row_kid != cur_kid:
                        issues.append(
                            {"seq": seq, "reason": "other_key", "row_key_id": row_kid, "current_key_id": cur_kid}
                        )
                elif row_kid and cur_kid and row_kid != cur_kid:
                    issues.append(
                        {"seq": seq, "reason": "other_key", "row_key_id": row_kid, "current_key_id": cur_kid}
                    )
                else:
                    issues.append({"seq": seq, "reason": "signature_mismatch"})
            elif first_signed is not None:
                issues.append({"seq": seq, "reason": "signature_missing"})
        elif saw_signed:
            signing_stopped = True
            issues.append({"seq": seq, "reason": "signing_stopped_at"})
        elif sig:
            # legacy row without signing_state
            if first_signed is None:
                first_signed = seq
            if key and sig:
                want = compute_entry_signature(ph, doc["entry_hash"]) or ""
                signatures_checked += 1
                if not hmac.compare_digest(want, str(sig)):
                    if row_kid and cur_kid and row_kid != cur_kid:
                        issues.append(
                            {"seq": seq, "reason": "other_key", "row_key_id": row_kid, "current_key_id": cur_kid}
                        )
                    else:
                        issues.append({"seq": seq, "reason": "signature_mismatch"})

        prev_verified_entry_hash = doc.get("entry_hash")

    return signatures_checked, first_signed, saw_signed


async def verify_chain_report(
    coll,
    *,
    meta_coll=None,
    checkpoints_coll=None,
    public_pem: str | None = None,
) -> dict[str, Any]:
    """
    Walk all documents (sorted by ``seq`` ascending): hash links, row signatures, the head
    anchor (``meta_coll``) and the signed checkpoints (``checkpoints_coll`` + box ``public_pem``).

    ``status`` is ``intact`` (signed rows, no issue), ``unsigned`` (no issue, but no row is
    signed), ``empty`` or ``tampered``. ``unsigned_before_seq`` names where signing began when
    older rows are unsigned: reported, not an issue. ``checks`` says which checks could run.
    """
    # The anchors are read before the rows: a row appended meanwhile is then only extra, never missing.
    meta = await meta_coll.find_one({"_id": _META_SINGLETON_ID}) if meta_coll is not None else None
    checkpoints: list[dict[str, Any]] = []
    if checkpoints_coll is not None:
        checkpoints = await checkpoints_coll.find({}).sort("_id", 1).to_list(length=None)
    rows = await coll.find({}).sort("seq", 1).to_list(length=None)

    issues: list[dict[str, Any]] = []
    messages: list[str] = []
    signatures_checked, first_signed, saw_signed = _verify_rows(rows, issues)
    by_seq = {r.get("seq"): r for r in rows}
    last_seq = rows[-1].get("seq") if rows else None
    key = _signing_key()

    # Head anchor: seq, hash, signed head (when signing is on), and meta.last_seq must match the tail row.
    if meta_coll is not None and rows and meta:
        head_hash = meta.get("head_hash")
        head_seq = meta.get("head_seq")
        meta_last = meta.get("last_seq")
        if not head_hash:
            issues.append({"seq": last_seq, "reason": "head_anchor_missing"})
        elif not any(r.get("entry_hash") == head_hash for r in rows):
            issues.append({"seq": meta_last, "reason": "head_missing", "expected": head_hash})
        if head_seq is not None and last_seq is not None and int(head_seq) < int(last_seq):
            if key is None:
                # Without the key, signed lag cannot be verified — never hard-fail as tampered.
                if _lagging_rows_structurally_linked(rows, int(head_seq)):
                    issues.append(
                        {
                            "reason": "head_lagging_unchecked",
                            "head_seq": int(head_seq),
                            "tail_seq": int(last_seq),
                            "lagging_count": int(last_seq) - int(head_seq),
                        }
                    )
                else:
                    issues.append({"seq": head_seq, "reason": "rows_beyond_signed_head"})
            elif _lagging_rows_valid(rows, int(head_seq)):
                issues.append(
                    {
                        "reason": "head_lagging",
                        "head_seq": int(head_seq),
                        "tail_seq": int(last_seq),
                        "lagging_count": int(last_seq) - int(head_seq),
                    }
                )
            else:
                issues.append({"seq": head_seq, "reason": "rows_beyond_signed_head"})
        elif head_seq is not None and last_seq is not None and int(head_seq) > int(last_seq):
            issues.append(
                {
                    "seq": last_seq,
                    "reason": "head_seq_behind_tail",
                    "expected": last_seq,
                    "got": head_seq,
                }
            )
        if meta_last is not None and last_seq is not None and int(meta_last) != int(last_seq):
            issues.append(
                {"seq": last_seq, "reason": "meta_seq_mismatch", "expected": last_seq, "got": meta_last}
            )
        head_row = by_seq.get(head_seq) if head_seq is not None else None
        if head_row and head_hash and head_row.get("entry_hash") != head_hash:
            issues.append({"seq": head_seq, "reason": "head_hash_mismatch"})
        if saw_signed and key is not None:
            if not meta.get("head_signature"):
                issues.append({"seq": head_seq or last_seq, "reason": "head_signature_missing"})
            elif not verify_head_signature(meta):
                issues.append({"seq": head_seq or last_seq, "reason": "head_signature_invalid"})
        elif (saw_signed or meta.get("first_signed_seq") is not None) and key is None and meta.get("head_signature"):
            issues.append({"seq": head_seq or last_seq, "reason": "head_signature_without_key"})
    elif meta_coll is not None and rows and not meta:
        issues.append({"seq": last_seq, "reason": "head_anchor_missing"})
    elif meta_coll is not None and (meta or {}).get("head_hash"):
        issues.append({"seq": meta.get("last_seq"), "reason": "head_missing", "expected": meta.get("head_hash")})

    # Checkpoints: signed by the box key, linked to each other, and matching the rows they seal.
    last_checkpoint: dict[str, Any] | None = None
    public_key = None
    if checkpoints and public_pem:
        try:
            public_key = load_pem_public_key(public_pem.encode())
        except (ValueError, TypeError):
            public_key = None
    if checkpoints and public_key is None:
        issues.append({"seq": checkpoints[-1].get("_id"), "reason": "checkpoint_key_unavailable"})
    prev_cp: dict[str, Any] | None = None
    for doc in checkpoints if public_key is not None else []:
        cp = doc.get("checkpoint") if isinstance(doc.get("checkpoint"), dict) else None
        cp_seq = doc.get("_id")
        if cp is None or cp.get("seq") != cp_seq or not _checkpoint_signature_ok(public_key, doc):
            issues.append({"seq": cp_seq, "reason": "checkpoint_bad_signature"})
            prev_cp = None
            continue
        if prev_cp is not None and cp.get("prev_checkpoint") != hashlib.sha256(checkpoint_bytes(prev_cp)).hexdigest():
            issues.append({"seq": cp_seq, "reason": "checkpoint_chain_broken"})
        if prev_cp is None and doc is checkpoints[0] and cp.get("prev_checkpoint") is not None:
            issues.append({"seq": cp_seq, "reason": "checkpoint_chain_broken"})
        row = by_seq.get(cp_seq)
        if row is None:
            truncated = last_seq is None or cp_seq > last_seq
            issues.append({"seq": cp_seq, "reason": "truncated" if truncated else "checkpoint_row_missing"})
        elif row.get("entry_hash") != cp.get("entry_hash"):
            issues.append({"seq": cp_seq, "reason": "checkpoint_hash_mismatch"})
        sealed_first = cp.get("first_signed_seq")
        if sealed_first is not None and (first_signed is None or first_signed > sealed_first):
            if not any(i["reason"] == "signature_boundary_moved" for i in issues):
                issues.append({"seq": sealed_first, "reason": "signature_boundary_moved"})
        prev_cp = cp
        last_checkpoint = {
            "seq": cp_seq,
            "entry_hash": cp.get("entry_hash"),
            "made_at": cp.get("made_at"),
            "key_id": cp.get("key_id"),
        }

    if first_signed is not None:
        unsigned_before = first_signed if rows and rows[0].get("seq") != first_signed else None
    else:
        unsigned_before = (last_seq + 1) if isinstance(last_seq, int) else None

    signing_had_begun = saw_signed or bool(
        (meta or {}).get("head_signature")
        or (meta or {}).get("first_signed_seq") is not None
        or any((d.get("checkpoint") or {}).get("first_signed_seq") is not None for d in checkpoints)
    )

    incomplete_count, incomplete_seqs = _unpaired_started_older_than(
        rows, meta=meta, older_than=INCOMPLETE_STARTED_AGE
    )
    # F-150: incomplete sealed in a checkpoint survives a meta restore that dropped the field.
    if incomplete_count == 0:
        sealed_incomplete: list[dict[str, Any]] = []
        for doc in checkpoints:
            cp = doc.get("checkpoint") if isinstance(doc.get("checkpoint"), dict) else {}
            items = cp.get("incomplete_started") or []
            if isinstance(items, list) and items:
                sealed_incomplete.extend(i for i in items if isinstance(i, dict))
        if sealed_incomplete:
            acked = {int(s) for s in ((meta or {}).get("incomplete_acked_seqs") or [])}
            sealed_seqs = sorted(
                {
                    int(i["seq"])
                    for i in sealed_incomplete
                    if "seq" in i and int(i["seq"]) not in acked
                }
            )
            if sealed_seqs:
                incomplete_count = len(sealed_seqs)
                incomplete_seqs = sealed_seqs

    # F-149: unsigned rows after the signed end (when the key is missing).
    unsigned_after: int | None = None
    if key is None and signing_had_begun and rows:
        last_signed = max(
            (int(r["seq"]) for r in rows if r.get("entry_signature")),
            default=None,
        )
        head_seq_meta = (meta or {}).get("head_seq")
        signed_end = None
        if last_signed is not None and head_seq_meta is not None:
            signed_end = min(int(last_signed), int(head_seq_meta))
        elif last_signed is not None:
            signed_end = int(last_signed)
        elif head_seq_meta is not None:
            signed_end = int(head_seq_meta)
        if signed_end is not None and any(
            int(r.get("seq") or 0) > signed_end and not r.get("entry_signature") for r in rows
        ):
            unsigned_after = signed_end

    # W6-R round 2 guidance: the appliance start (stack prepare) adds a missing key and never changes a set
    # one. Never the key or its length.
    if signing_key_problem() == "too_short":
        add_key_hint = SHORT_KEY_GUIDANCE
    else:
        add_key_hint = (
            "Restart the appliance: on start it adds a missing signing key. "
            "(A dev or lab checkout may add AUDIT_CHAIN_SIGNING_KEY to the stack .env.)"
        )
    if rows and not key and not signing_had_begun:
        lo, hi = rows[0].get("seq"), rows[-1].get("seq")
        messages.append(f"Rows {lo} to {hi} are not signed: the appliance has no usable signing key. " + add_key_hint)
    elif not rows and not key and not signing_had_begun:
        messages.append(
            "The admin trail has no rows yet and the appliance has no usable signing key: new rows will be "
            "recorded but not signed. " + add_key_hint
        )
    elif key is None and signing_had_begun:
        last_signed = max((int(r["seq"]) for r in rows if r.get("entry_signature")), default=0)
        messages.append(
            f"The appliance's signing key is missing: entries up to {last_signed} were signed "
            "and cannot be checked here; new entries are not signed."
        )
    elif key and rows and not saw_signed:
        messages.append(
            "Every admin trail row should be signed while a signing key is configured."
            + (
                " Checkpoints or a signed head show signing had begun."
                if signing_had_begun
                else ""
            )
        )
    for issue in issues:
        if issue.get("reason") == "signing_stopped_at":
            messages.append(f"Signing stopped at row {issue.get('seq')}: later rows are unsigned.")
            break
    if any(i.get("reason") == "other_key" for i in issues):
        row0 = next(i for i in issues if i["reason"] == "other_key")
        messages.append(
            "These rows were signed with another signing key: the appliance was re-installed or its "
            f"key was replaced (row key id {row0.get('row_key_id')}, current {row0.get('current_key_id')}). "
            "They cannot be verified here."
        )
    has_head_lagging = any(i.get("reason") == "head_lagging" for i in issues)
    if has_head_lagging:
        lag = next(i for i in issues if i["reason"] == "head_lagging")
        n = lag.get("lagging_count", 0)
        messages.append(
            f"The last {n} entries are valid but the signed head was not updated; "
            "it repairs itself at the next append."
        )
    if incomplete_count:
        messages.append(
            f"The admin trail is incomplete: {incomplete_count} started "
            f"entr{'y' if incomplete_count == 1 else 'ies'} older than one minute "
            "have no matching completed entry."
        )

    hard_fail = frozenset(
        {
            "prev_hash_mismatch",
            "first_hashed_row_expected_null_prev_hash",
            "entry_hash_mismatch",
            "signature_mismatch",
            "signature_missing",
            "head_signature_missing",
            "head_signature_invalid",
            "head_hash_mismatch",
            "head_seq_behind_tail",
            "rows_beyond_signed_head",
            "meta_seq_mismatch",
            "checkpoint_bad_signature",
            "checkpoint_chain_broken",
            "checkpoint_hash_mismatch",
            "signature_boundary_moved",
            "truncated",
            "head_missing",
            "head_anchor_missing",
        }
    )
    has_other = any(i.get("reason") == "other_key" for i in issues)
    has_hard = any(i.get("reason") in hard_fail for i in issues)
    if key and any(i.get("reason") == "signing_stopped_at" for i in issues):
        has_hard = True
    # Without a key, signature-only problems are not hard-fail: report key_missing instead.
    if key is None and signing_had_begun:
        soft_without_key = frozenset(
            {
                "signature_mismatch",
                "signature_missing",
                "head_signature_missing",
                "head_signature_invalid",
                "head_lagging_unchecked",
            }
        )
        has_hard = any(i.get("reason") in hard_fail - soft_without_key for i in issues)

    if has_other:
        status = "other_key"
        ok = False
    elif has_hard:
        status = "tampered"
        ok = False
    elif key is None and signing_had_begun:
        status = "key_missing"
        ok = False
    elif has_head_lagging:
        status = "head_lagging"
        ok = False
    elif incomplete_count:
        status = "incomplete"
        ok = False
    elif key is None and not saw_signed:
        # W6-R (founder ruling 2026-12-20, L3141): nobody can prove unsigned rows were not edited, so
        # the trail is not ok; with no usable key an empty trail is unsigned too, not "empty".
        status = "unsigned"
        ok = False
    elif not rows:
        status = "empty"
        ok = True
    elif key and rows and not saw_signed:
        status = "tampered"
        ok = False
    else:
        status = "intact"
        ok = True

    if not ok and not messages:
        messages.append(f"The admin trail verify failed: {status}.")

    return {
        "ok": ok,
        "status": status,
        "entries_checked": len(rows),
        "signatures_checked": signatures_checked,
        "unsigned_before_seq": unsigned_before,
        "unsigned_after_seq": unsigned_after,
        "last_checkpoint": last_checkpoint,
        "messages": messages,
        "incomplete_count": incomplete_count,
        "incomplete_seqs": incomplete_seqs,
        "checks": {
            "signatures": key is not None,
            "head": meta_coll is not None,
            "checkpoints": checkpoints_coll is not None and bool(public_pem),
        },
        "issues": issues,
    }


async def verify_chain(
    coll,
    *,
    meta_coll=None,
    checkpoints_coll=None,
    public_pem: str | None = None,
) -> tuple[bool, list[dict[str, Any]]]:
    """
    Returns (True, []) if intact; otherwise (False, issues) where each issue is a small dict
    with ``seq`` and ``reason`` (and optional context). See ``verify_chain_report``.
    """
    report = await verify_chain_report(
        coll, meta_coll=meta_coll, checkpoints_coll=checkpoints_coll, public_pem=public_pem
    )
    return report["ok"], report["issues"]
