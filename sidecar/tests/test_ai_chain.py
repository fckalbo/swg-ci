"""The AI event chain: append, signed checkpoints, verify, prune, the daily task."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, PublicFormat, load_pem_public_key,
)
from bson import Decimal128, Int64, ObjectId
from pymongo.errors import DuplicateKeyError

from sidecar.app import config, database
from sidecar.app.ai_pack import ai_chain, gate, tasks
from sidecar.app.ai_pack.ai_chain import (
    append_events, box_key_id, checkpoint_bytes, make_checkpoint, prune, verify,
)
from sidecar.app.audit_chain import compute_entry_hash
from sidecar.app.licensing.identity import BoxIdentity
from sidecar.tests.test_audit_chain import MemoryColl, _FakeMeta

NOW = 1_795_800_000.0  # 2026-11-27 ~17:20 UTC


# ---- a fake that follows MongoDB's own query and sort rules for the shapes a seq can take ----
# Checked against mongo:8 (test_ai_chain_real_mongo.py runs the same cases on the real server):
# - comparisons stay within a type bracket (numbers with numbers; a bool is not a number);
# - on an array field each operator ($type, $gt, $gte, $lt, $lte, $in) is met if ANY element meets it, each
#   operator on its own, and $type "array" is met by the array itself; $not negates the whole expression;
# - sort orders by type (empty array < null/missing < numbers < text < document < array < ObjectId < bool < date),
#   and an array sorts by its smallest element ascending and its largest element descending;
# - the unique index holds every element of an array, and numbers of any type collide by value.

_MISSING = object()


def _num(v) -> bool:
    return isinstance(v, (int, float, Decimal128)) and not isinstance(v, bool)


def _val(v):
    return v.to_decimal() if isinstance(v, Decimal128) else v


def _eq(a, b) -> bool:
    if _num(a) and _num(b):
        return _val(a) == _val(b)
    return type(a) is type(b) and a == b


def _is_type(v, names) -> bool:
    for n in names if isinstance(names, list) else [names]:
        if (n in ("int", "long") and isinstance(v, int) and not isinstance(v, bool)) or (
            n == "double" and isinstance(v, float)) or (n == "string" and isinstance(v, str)) or (
            n == "bool" and isinstance(v, bool)) or (n == "null" and v is None) or (
            n == "object" and isinstance(v, dict)) or (n == "array" and isinstance(v, list)) or (
            n == "decimal" and isinstance(v, Decimal128)) or (n == "date" and isinstance(v, datetime)):
            return True
    return False


_CMP = {"$gt": lambda a, b: a > b, "$gte": lambda a, b: a >= b, "$lt": lambda a, b: a < b, "$lte": lambda a, b: a <= b}


def _cmp(op, v, x) -> bool:
    if _num(v) and _num(x):
        return _CMP[op](_val(v), _val(x))
    if (isinstance(v, str) and isinstance(x, str)) or (isinstance(v, datetime) and isinstance(x, datetime)):
        return _CMP[op](v, x)
    return False


def _elems(v) -> list:
    if v is _MISSING:
        return []
    return v if isinstance(v, list) else [v]


def _op(v, op, x) -> bool:
    if op == "$not":
        return not _cond(v, x)
    if op == "$type":
        return (isinstance(v, list) and _is_type(v, x)) or any(_is_type(e, x) for e in _elems(v))
    if op in _CMP:
        return any(_cmp(op, e, x) for e in _elems(v))
    if op == "$in":
        here = [None] if v is _MISSING else _elems(v)
        return any(_eq(e, y) for e in here for y in x) or (isinstance(v, list) and any(v == y for y in x))
    if op == "$exists":
        return (v is not _MISSING) == bool(x)
    raise AssertionError(op)


def _cond(v, cond) -> bool:
    if isinstance(cond, dict) and cond and all(k.startswith("$") for k in cond):
        return all(_op(v, k, x) for k, x in cond.items())
    here = [None] if v is _MISSING else _elems(v)
    return any(_eq(e, cond) for e in here) or v == cond


def _get(doc, path):
    for part in path.split("."):
        if not isinstance(doc, dict) or part not in doc:
            return _MISSING
        doc = doc[part]
    return doc


def _match(doc, query) -> bool:
    for k, cond in (query or {}).items():
        if k == "$nor":
            if any(_match(doc, q) for q in cond):
                return False
        elif k == "$or":
            if not any(_match(doc, q) for q in cond):
                return False
        elif k == "$and":
            if not all(_match(doc, q) for q in cond):
                return False
        elif not _cond(_get(doc, k), cond):
            return False
    return True


def _rank(v):
    if v is _MISSING or v is None:
        return (1, 0)
    if _num(v):
        return (2, _val(v))
    if isinstance(v, str):
        return (3, v)
    if isinstance(v, dict):
        return (4, repr(v))
    if isinstance(v, list):
        return (5, repr(v))
    if isinstance(v, ObjectId):
        return (6, str(v))
    if isinstance(v, bool):
        return (7, v)
    if isinstance(v, datetime):
        return (8, v.timestamp())
    return (9, repr(v))


def _order(v, desc: bool = False):
    """Mongo's sort key: type first; an array by its smallest (ascending) or largest (descending) element."""
    if isinstance(v, list):
        if not v:
            return (0, 0)
        keys = [_rank(e) for e in v]
        return max(keys) if desc else min(keys)
    return _rank(v)


def _index_keys(v) -> list:
    return [] if v is _MISSING else (v if isinstance(v, list) and v else [v])


class _Cur:
    def __init__(self, rows):
        self.rows, self._key, self._rev, self._lim = rows, None, False, None

    def sort(self, key, direction):
        self._key, self._rev = key, direction == -1
        return self

    def limit(self, n):
        self._lim = n
        return self

    def batch_size(self, n):
        return self

    async def to_list(self, length=None):
        out = sorted(self.rows, key=lambda d: _order(_get(d, self._key), self._rev), reverse=self._rev) \
            if self._key else list(self.rows)
        return [copy.copy(d) for d in (out[: self._lim] if self._lim else out)]

    def __aiter__(self):
        async def rows():
            for d in await self.to_list():
                yield d
        return rows()


class Coll(MemoryColl):
    """MemoryColl with the few operators the chain uses; unique _id, event_id and seq like the indexes."""

    def find(self, query=None, proj=None, **kw):
        return _Cur([r for r in self.rows if _match(r, query)])

    async def find_one(self, query, proj=None, **kw):
        hit = [r for r in self.rows if _match(r, query)]
        return copy.copy(hit[0]) if hit else None

    async def insert_one(self, doc, **kw):
        if any(r.get("_id") == doc.get("_id") for r in self.rows if "_id" in doc):
            raise DuplicateKeyError("dup")
        sf = (doc.get("checkpoint") or {}).get("seq_from")  # the unique index on checkpoint.seq_from
        if sf is not None and any((r.get("checkpoint") or {}).get("seq_from") == sf for r in self.rows):
            raise DuplicateKeyError("dup seq_from")
        return await super().insert_one(doc)

    async def insert_many(self, docs, **kw):
        """Ordered, one row at a time like Mongo: rows before a duplicate stay."""
        await asyncio.sleep(0)  # a point where another writer can get in
        for d in docs:
            if any(r.get("event_id") == d["event_id"] or any(_eq(k, d["seq"]) for k in _index_keys(r.get("seq", _MISSING)))
                   for r in self.rows):
                raise DuplicateKeyError("dup")  # the unique indexes: an array holds each of its elements
            await super().insert_one(d)

    async def delete_many(self, query, **kw):
        keep = [r for r in self.rows if not _match(r, query)]
        n = len(self.rows) - len(keep)
        self.rows = keep
        return type("R", (), {"deleted_count": n})()

    def sorted(self, key):
        return sorted(self.rows, key=lambda r: _order(_get(r, key)))

    def get(self, _id):
        return next((r for r in self.rows if r["_id"] == _id), None)


class Meta(_FakeMeta):
    async def find_one(self, _filt, **kw):
        return {"last_seq": self._seq, "head_hash": self._head_hash} if self._seq else None

    async def update_one(self, _filt, upd, **kw):
        lt = (_filt.get("last_seq") or {}).get("$lt")
        if lt is not None and not self._seq < lt:
            raise DuplicateKeyError("meta moved on")
        if "$inc" in upd:
            self._seq += upd["$inc"]["last_seq"]
        if "last_seq" in upd.get("$set", {}):
            self._seq = upd["$set"]["last_seq"]
        return await super().update_one(_filt, upd, **kw)


class Usage(Coll):
    pass


def ev(n: int, ts: float = NOW) -> dict:
    return {"id": f"00000000-0000-4000-8000-{n:012d}", "ts": ts, "app": "chatgpt", "decision": "block",
            "masked_samples": ["4111********1111"], "drill": False}


@pytest.fixture
def box():
    key = Ed25519PrivateKey.generate()
    return BoxIdentity(
        deployment_id="dep-0123456789abcdef",
        private_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        public_pem=key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        created_at=1,
    )


class Clock:
    """What the chain stamps rows with; tests move it."""

    now = NOW


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(ai_chain, "_utcnow", lambda: datetime.fromtimestamp(c.now, timezone.utc))
    return c


@pytest.fixture
def stores(monkeypatch, box, clock):
    s = type("S", (), {})()
    s.chain, s.meta, s.checkpoints, s.usage, s.dlp = Coll(), Meta(), Coll(), Usage(), Coll()
    colls = {ai_chain.CHAIN: s.chain, ai_chain.META: s.meta, ai_chain.CHECKPOINTS: s.checkpoints,
             "ai_usage_daily": s.usage}
    monkeypatch.setattr(database, "authenticated_collection", lambda name: colls.get(name))
    monkeypatch.setattr(database, "dlp_events_collection", s.dlp)

    async def _ident():
        return box

    monkeypatch.setattr(ai_chain, "get_box_identity", _ident)
    return s


async def test_append_links_rows_and_is_idempotent(stores):
    assert await append_events([ev(1), ev(2), ev(3)]) == 3 and await append_events([ev(1), ev(2), ev(3)]) == 0
    rows = stores.chain.sorted("seq")
    assert [r["seq"] for r in rows] == [1, 2, 3] and rows[1]["prev_hash"] == rows[0]["entry_hash"]
    assert rows[0]["prev_hash"] is None and rows[0]["event_id"] == ev(1)["id"]
    assert rows[2]["entry_hash"] == compute_entry_hash(rows[2]["prev_hash"], rows[2])
    assert rows[0]["received_at"].microsecond % 1000 == 0


async def test_a_batch_with_a_repeated_id_chains_it_once(stores):
    assert await append_events([ev(1), ev(1), ev(2)]) == 2


async def test_a_checkpoint_is_signed_with_the_box_key(stores, box):
    await append_events([ev(1), ev(2), ev(3)])
    cp = await make_checkpoint(); doc = stores.checkpoints.get(cp["seq_to"])
    load_pem_public_key(box.public_pem.encode()).verify(base64.b64decode(doc["signature_b64"]), checkpoint_bytes(cp))
    assert cp["seq_from"] == 1 and cp["seq_to"] == 3 and cp["rows"] == 3 and cp["prev_checkpoint"] is None
    assert cp["key_id"] == box_key_id(box.public_pem) == doc["key_id"] and len(cp["key_id"]) == 16
    assert await make_checkpoint() is None  # nothing new


async def test_counters_come_from_ai_usage_daily(stores):
    for day, n in (("2026-11-26", 4), ("2026-11-27", 2), ("2026-11-20", 9)):
        stores.usage.rows.append({"_id": day, "day": day, "app": "chatgpt", "checked": n, "blocked": 1,
                                  "recorded": 0, "cannot_check": 0, "upload_unchecked": 0})
    await append_events([ev(1)])
    cp = await make_checkpoint(now=NOW)
    assert cp["partial_days"] == ["2026-11-27"]
    assert {c["day"] for c in cp["counters"]} == {"2026-11-27"}  # first checkpoint: from the first row's day
    await append_events([ev(2)])
    cp2 = await make_checkpoint(now=NOW + 86400)
    assert {c["day"] for c in cp2["counters"]} == {"2026-11-27"} | {d for d in ["2026-11-28"] if False}
    assert cp2["prev_checkpoint"] is not None


async def test_checkpoints_seal_the_fail_open_gap_and_skip_an_empty_envoy_row(stores):
    """m9: passed_unchecked and refused_guard_down (the _envoy row the gap read writes) are sealed; an all-zero
    _envoy row is not."""
    stores.usage.rows += [
        {"_id": "a", "day": "2026-11-27", "app": "_envoy", "passed_unchecked": 7, "refused_guard_down": 2},
        {"_id": "b", "day": "2026-11-27", "app": "chatgpt", "checked": 3, "blocked": 1},
    ]
    await append_events([ev(1)])
    cp = await make_checkpoint(now=NOW)
    rows = {c["app"]: c for c in cp["counters"]}
    assert (rows["_envoy"]["passed_unchecked"], rows["_envoy"]["refused_guard_down"]) == (7, 2)
    assert (rows["chatgpt"]["checked"], rows["chatgpt"]["passed_unchecked"], rows["chatgpt"]["refused_guard_down"]) == (3, 0, 0)
    stores.usage.rows = [{"_id": "c", "day": "2026-11-28", "app": "_envoy", "passed_unchecked": 0}]
    await append_events([ev(2)])
    cp2 = await make_checkpoint(now=NOW + 86400)
    assert [c["app"] for c in cp2["counters"]] == []


@pytest.mark.parametrize("tamper,reason", [("edit", "entry_hash_mismatch"), ("delete", "seq_gap"), ("insert", "prev_hash_mismatch")])
async def test_verify_finds_tampering(stores, tamper, reason):
    await append_events([ev(i) for i in range(1, 6)])
    assert (await verify())["ok"] is True
    rows = stores.chain.sorted("seq")
    if tamper == "edit":
        rows[2]["event"]["decision"] = "record"
    elif tamper == "delete":
        stores.chain.rows.remove(rows[2])
    else:  # a forged row in slot 3 that hashes itself but does not link to row 2
        forged = {k: v for k, v in rows[2].items() if k != "entry_hash"}
        forged["prev_hash"] = "0" * 64
        forged["entry_hash"] = compute_entry_hash(forged["prev_hash"], forged)
        stores.chain.rows[stores.chain.rows.index(rows[2])] = forged
    out = await verify()
    assert out["ok"] is False and out["issues"][0] == {"seq": 3, "reason": reason}


async def test_a_late_event_goes_into_the_next_checkpoint(stores):
    await append_events([ev(1), ev(2), ev(3)])
    assert (await make_checkpoint())["seq_to"] == 3
    await append_events([ev(4, ts=NOW - 86400)])
    assert stores.chain.sorted("seq")[-1]["seq"] == 4
    cp = await make_checkpoint()
    assert cp["seq_from"] == 4 and cp["seq_to"] == 4
    assert (await verify())["ok"] is True


DAY = 86400


async def test_prune_keeps_verification_from_the_checkpoint(stores, clock):
    clock.now = NOW - 200 * DAY
    await append_events([ev(i) for i in range(1, 6)])
    await make_checkpoint(now=clock.now)
    clock.now = NOW
    await append_events([ev(i) for i in range(6, 11)])
    await make_checkpoint(now=NOW)
    assert await prune(retention_days=183, now=NOW) == 5
    out = await verify(now=NOW, retention_days=183)
    assert out["ok"] is True and out["from_seq"] == 6 and out["rows"] == 5 and out["checkpoints"] == 2
    assert await prune(retention_days=183, now=NOW) == 0


async def test_prune_never_goes_past_a_checkpoint(stores, clock):
    clock.now = NOW - 200 * DAY
    await append_events([ev(i) for i in range(1, 6)])
    await make_checkpoint(now=clock.now)
    await append_events([ev(6), ev(7)])  # old too, but not sealed yet
    assert await prune(retention_days=183, now=NOW) == 5
    assert [r["seq"] for r in stores.chain.sorted("seq")] == [6, 7]
    assert (await verify(now=NOW, retention_days=183))["ok"] is True


async def test_a_clock_step_back_never_deletes_a_row_younger_than_the_retention(stores, clock):
    # rows 1..3 are old; row 4 is 10 days old; row 5 was stamped by a clock that stepped back (200 days old)
    clock.now = NOW - 200 * DAY
    await append_events([ev(i) for i in (1, 2, 3)])
    await make_checkpoint(now=clock.now)
    clock.now = NOW - 10 * DAY
    await append_events([ev(4)])
    clock.now = NOW - 200 * DAY
    await append_events([ev(5)])
    await make_checkpoint(now=NOW - 5 * DAY)
    assert await prune(retention_days=183, now=NOW) == 3
    assert [r["seq"] for r in stores.chain.sorted("seq")] == [4, 5]  # 4 is young: nothing at or past it goes
    assert (await verify(now=NOW, retention_days=183))["ok"] is True
    # and with only a checkpoint past the young row, nothing is deleted at all
    stores.checkpoints.rows = [r for r in stores.checkpoints.rows if r["_id"] != 3]
    assert await prune(retention_days=183, now=NOW) == 0


async def test_deleting_a_recent_prefix_is_not_taken_for_pruning(stores, clock):
    await append_events([ev(1), ev(2), ev(3)]); await make_checkpoint(now=NOW)
    await append_events([ev(4), ev(5), ev(6)]); await make_checkpoint(now=NOW)
    stores.chain.rows = [r for r in stores.chain.rows if r["seq"] > 3]
    out = await verify(now=NOW, retention_days=183)
    assert out["ok"] is False and out["from_seq"] == 4
    assert {"seq": 3, "reason": "rows_missing_within_retention"} in out["issues"]


async def test_a_fully_pruned_quiet_chain_is_ok_but_not_a_recent_one(stores, clock):
    clock.now = NOW - 200 * DAY
    await append_events([ev(1), ev(2)])
    await make_checkpoint(now=clock.now)
    assert await prune(retention_days=183, now=NOW) == 2 and stores.chain.rows == []
    out = await verify(now=NOW, retention_days=183)
    assert out["ok"] is True and out["rows"] == 0 and out["from_seq"] is None
    # the same empty chain, judged when the checkpoint's rows were still inside the retention: erased
    assert (await verify(now=NOW - 190 * DAY, retention_days=183))["ok"] is False
    # the chain carries on after the prune from the meta record
    clock.now = NOW
    await append_events([ev(3)])
    assert stores.chain.rows[0]["seq"] == 3 and (await verify(now=NOW, retention_days=183))["ok"] is True


async def test_prune_also_drops_old_ai_prompt_dlp_events(stores, clock):
    old = datetime.fromtimestamp(NOW - 184 * DAY, timezone.utc)
    stores.dlp.rows += [{"_id": 1, "tenant_id": "global", "channel": "ai_prompt", "timestamp": old},
                        {"_id": 2, "tenant_id": "global", "channel": "email", "timestamp": old},
                        {"_id": 3, "tenant_id": "global", "channel": "ai_prompt", "timestamp": old + timedelta(days=10)}]
    seen = []
    real = stores.dlp.delete_many

    async def spy(q, **kw):
        seen.append(q)
        return await real(q, **kw)

    stores.dlp.delete_many = spy
    await prune(retention_days=183, now=NOW)
    assert sorted(r["_id"] for r in stores.dlp.rows) == [2, 3]
    assert seen[0]["tenant_id"] == "global"  # so the (tenant_id, channel, timestamp) index applies


async def test_a_forged_checkpoint_signature_fails(stores):
    await append_events([ev(1), ev(2)])
    cp = await make_checkpoint()
    doc = stores.checkpoints.get(cp["seq_to"])
    sig = bytearray(base64.b64decode(doc["signature_b64"])); sig[0] ^= 1
    doc["signature_b64"] = base64.b64encode(bytes(sig)).decode()
    out = await verify()
    assert out["ok"] is False and {"seq": 2, "reason": "bad_signature"} in out["issues"]


async def test_a_checkpoint_signed_by_another_key_fails(stores):
    await append_events([ev(1)])
    cp = await make_checkpoint()
    doc = stores.checkpoints.get(cp["seq_to"])
    doc["signature_b64"] = base64.b64encode(Ed25519PrivateKey.generate().sign(checkpoint_bytes(cp))).decode()
    assert (await verify())["ok"] is False


async def test_a_checkpoint_pins_the_head_and_the_rows(stores):
    await append_events([ev(1), ev(2)])
    await make_checkpoint()
    await append_events([ev(3)])
    await make_checkpoint()
    stores.chain.rows = [r for r in stores.chain.rows if r["seq"] != 3]  # last rows removed
    out = await verify()
    assert out["ok"] is False and {"seq": 3, "reason": "rows_missing_after_checkpoint"} in out["issues"]


async def test_a_deleted_first_checkpoint_breaks_the_link(stores):
    await append_events([ev(1)]); await make_checkpoint()
    await append_events([ev(2)]); await make_checkpoint()
    stores.checkpoints.rows = [r for r in stores.checkpoints.rows if r["_id"] != 1]
    assert (await verify())["ok"] is False


async def test_the_served_bytes_are_the_signed_bytes(stores, box):
    await append_events([ev(1)])
    cp = await make_checkpoint()
    doc = stores.checkpoints.get(1)
    load_pem_public_key(box.public_pem.encode()).verify(
        base64.b64decode(doc["signature_b64"]), checkpoint_bytes(doc["checkpoint"]))
    assert checkpoint_bytes(doc["checkpoint"]) == json.dumps(cp, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


# ---- the daily task ----

def test_next_run_is_0010_utc():
    assert datetime.fromtimestamp(tasks.next_run_after(NOW), timezone.utc).strftime("%Y-%m-%d %H:%M") == "2026-11-28 00:10"
    t = datetime(2026, 11, 28, 0, 5, tzinfo=timezone.utc).timestamp()
    assert datetime.fromtimestamp(tasks.next_run_after(t), timezone.utc).strftime("%H:%M %d") == "00:10 28"


class _Redis:
    def __init__(self):
        self.kv = {}

    async def set(self, k, v, **kw):
        self.kv[k] = v


async def _drive(monkeypatch, data, steps, fail=False, module_on=False, gap=None, step=None):
    t = {"now": NOW}
    ran = []

    async def fake_run(now=None):
        ran.append(now)
        if fail:
            raise RuntimeError("boom")

    async def no_drill(now):      # the hourly leak drill is not what these tests drive (it has its own, test_ai_drill)
        return False

    monkeypatch.setattr(tasks, "run_once", fake_run)
    async def no_gap(now):        # the 60 s fail-open gap read has its own tests (test_ai_pack_doctor); no Envoy here
        return False

    async def no_alerts():        # the inbox sync has its own loop test (test_ai_pack_notifications)
        return None

    monkeypatch.setattr(tasks, "maybe_drill", no_drill)
    monkeypatch.setattr(tasks, "gap_step", gap or no_gap)
    monkeypatch.setattr(tasks, "sync_alerts", no_alerts)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: module_on)

    async def has_data():
        return data

    monkeypatch.setattr(tasks, "has_data", has_data)
    n = {"i": 0}

    async def sleep(s):
        n["i"] += 1
        if n["i"] > steps:
            raise StopAsyncIteration
        t["now"] += s if step is None else step

    try:
        await tasks.ai_pack_task(clock=lambda: t["now"], sleep=sleep, is_leader=lambda: True)
    except StopAsyncIteration:
        pass
    return ran


async def test_the_loop_reads_the_gap_every_60_s_by_the_clock(monkeypatch):
    seen = []

    async def gap(now):
        seen.append(now)
        return True

    await _drive(monkeypatch, False, steps=12, module_on=True, gap=gap, step=20)   # the clock moves 20 s a step
    assert len(seen) == 5 and all(b - a >= 60 for a, b in zip(seen, seen[1:])) and seen[0] == NOW


async def test_a_raising_gap_step_does_not_end_the_loop(monkeypatch, caplog):
    seen = []

    async def gap(now):
        seen.append(now)
        raise RuntimeError("envoy admin exploded")

    ran = await _drive(monkeypatch, True, steps=700, module_on=True, gap=gap)
    assert len(seen) > 5                 # tried again a minute later, every minute
    assert len(ran) == 1                 # and the daily run still happened
    assert "ai gap read failed (RuntimeError)" in caplog.text


async def test_the_gap_step_does_not_block_the_daily_run_or_the_drill(monkeypatch):
    calls = []

    async def gap(now):
        calls.append(now)
        return False

    ran = await _drive(monkeypatch, True, steps=700, module_on=False, gap=gap)
    assert calls and len(ran) == 1       # the step gates itself; the loop still calls it and the seal still runs


async def test_the_task_runs_once_a_day_after_0010(monkeypatch):
    ran = await _drive(monkeypatch, True, steps=700, module_on=True)  # ~11h at 60 s: one 00:10 passes
    assert len(ran) == 1 and ran[0] >= tasks.next_run_after(NOW)


async def test_retention_runs_with_the_module_off_while_rows_exist(monkeypatch):
    ran = await _drive(monkeypatch, True, steps=700, module_on=False)
    assert len(ran) == 1


async def test_the_task_does_nothing_when_there_is_nothing_to_keep(monkeypatch):
    assert await _drive(monkeypatch, False, steps=700) == []


async def test_the_daily_run_prunes_with_the_module_off(stores, clock, monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    monkeypatch.setattr(database, "redis_client", _Redis())
    clock.now = NOW - 200 * DAY
    await append_events([ev(1), ev(2)])
    await make_checkpoint(now=clock.now)
    clock.now = NOW
    await append_events([ev(3)])
    assert await tasks.has_data() is True
    st = await tasks.run_once(NOW)
    assert st["pruned"] == 2 and st["ok"] is True and [r["seq"] for r in stores.chain.rows] == [3]


async def test_a_failed_run_is_logged_once_and_does_not_end_the_task(monkeypatch, caplog):
    ran = await _drive(monkeypatch, True, steps=700, fail=True, module_on=True)
    assert len(ran) == 1
    assert [r.message for r in caplog.records if "daily run failed" in r.message] == [
        "ai chain daily run failed (RuntimeError); retrying tomorrow"]


async def test_run_once_stores_the_status(stores, monkeypatch):
    r = _Redis()
    monkeypatch.setattr(database, "redis_client", r)
    await append_events([ev(1)])
    out = await tasks.run_once(NOW)
    st = json.loads(r.kv["ai:chain:status"])
    assert st["ok"] is True and st["checkpoint_seq"] == 1 and st["pruned"] == 0 and out["rows"] == 1


# ---- fix round 1 ----

async def test_two_interleaved_checkpoints_make_exactly_one(stores, box, monkeypatch):
    await append_events([ev(1), ev(2), ev(3)])
    gate_open, first = asyncio.Event(), {"done": False}

    async def slow_ident():
        if not first["done"]:  # caller A has read rows 1..3 and waits here
            first["done"] = True
            await gate_open.wait()
        return box

    monkeypatch.setattr(ai_chain, "get_box_identity", slow_ident)
    a = asyncio.create_task(make_checkpoint())
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    await append_events([ev(4)])
    b = await make_checkpoint()  # sees 1..4
    gate_open.set()
    assert await a is None and b["seq_to"] == 4
    assert [r["_id"] for r in stores.checkpoints.rows] == [4]
    assert (await verify())["ok"] is True


async def test_a_malformed_checkpoint_is_an_issue_not_a_crash(stores):
    await append_events([ev(1)])
    await make_checkpoint()
    stores.checkpoints.rows.append({"_id": 9, "nonsense": True})
    stores.checkpoints.rows.append({"_id": 12, "checkpoint": {"seq_to": 12}, "signature_b64": "x"})
    out = await verify()
    assert out["ok"] is False
    assert {"seq": 9, "reason": "bad_checkpoint"} in out["issues"] and {"seq": 12, "reason": "bad_checkpoint"} in out["issues"]
    assert out["checkpoints"] == 3
    await append_events([ev(2)])  # sealing carries on past a malformed document
    assert (await make_checkpoint())["seq_from"] == 2


async def test_a_failing_run_never_leaves_a_stale_ok(stores, monkeypatch):
    r = _Redis()
    monkeypatch.setattr(database, "redis_client", r)
    await append_events([ev(1)])
    await tasks.run_once(NOW)
    assert json.loads(r.kv["ai:chain:status"])["ok"] is True

    async def boom(**kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(ai_chain, "make_checkpoint", boom)
    with pytest.raises(RuntimeError):
        await tasks.run_once(NOW)
    st = json.loads(r.kv["ai:chain:status"])
    assert st["ok"] is False and st["error"] == "RuntimeError" and st["rows"] == 1  # verify still ran


async def test_a_tampered_chain_gives_ok_false_in_the_status(stores, monkeypatch):
    r = _Redis()
    monkeypatch.setattr(database, "redis_client", r)
    await append_events([ev(1), ev(2)])
    await tasks.run_once(NOW)
    stores.checkpoints.rows.append({"_id": 9, "nonsense": True})
    await tasks.run_once(NOW)
    st = json.loads(r.kv["ai:chain:status"])
    assert st["ok"] is False and {"seq": 9, "reason": "bad_checkpoint"} in st["issues"]


async def test_the_checkpoint_records_when_its_newest_row_arrived(stores, clock):
    await append_events([ev(1)])
    cp = await make_checkpoint()
    assert cp["last_received_at"] == "2026-11-27T17:20:00.000+00:00"


async def test_two_writers_without_transactions_never_fork_the_chain(stores):
    """Two processes on the no-transaction path read the same head: one loses on the unique seq and retries."""
    a, b = (ai_chain._append_unlocked(stores.chain, stores.meta, [ev(n)]) for n in (1, 2))
    assert sorted(await asyncio.gather(a, b)) == [1, 1]
    assert [r["seq"] for r in stores.chain.sorted("seq")] == [1, 2]
    assert (await verify())["ok"] is True
    c, d, e = (ai_chain._append_unlocked(stores.chain, stores.meta, [ev(n), ev(n + 10)]) for n in (3, 4, 5))
    await asyncio.gather(c, d, e)
    assert len(stores.chain.rows) == 8 and (await verify())["ok"] is True


async def test_an_append_that_keeps_losing_the_race_fails(stores, monkeypatch):
    async def always_dup(docs, **kw):
        raise DuplicateKeyError("dup")

    monkeypatch.setattr(stores.chain, "insert_many", always_dup)
    with pytest.raises(RuntimeError):
        await ai_chain._append_unlocked(stores.chain, stores.meta, [ev(1)])


def test_a_bad_retention_falls_back_to_183_with_one_error(caplog):
    assert config._retention_days(None) == 183 and config._retention_days("30") == 30
    for bad in ("0", "-5", "abc", "1.5"):
        caplog.clear()
        assert config._retention_days(bad) == 183
        assert len([r for r in caplog.records if r.levelname == "ERROR"]) == 1


async def test_a_partial_ordered_insert_then_another_writer_leaves_a_valid_chain(stores):
    """A's batch lands row 1, loses seq 2 to a writer B that linked to A's row, then retries the rest."""
    chain, meta = stores.chain, stores.meta
    real = chain.insert_many
    calls = []

    async def partial(rows, **kw):
        calls.append(1)
        if len(calls) > 1:
            return await real(rows, **kw)
        chain.rows.append(dict(rows[0]))                               # A's first row landed ...
        b_rows, _ = ai_chain._build_rows([(ev(9)["id"], ev(9))], 2, rows[0]["entry_hash"])
        chain.rows.append(b_rows[0])                                   # ... B linked to it ...
        raise DuplicateKeyError("seq 2 taken")                         # ... and A's row 2 collided

    chain.insert_many = partial
    assert await ai_chain._append_unlocked(chain, meta, [ev(1), ev(2), ev(3)]) == 2  # rows A added on the retry
    assert [r["seq"] for r in chain.sorted("seq")] == [1, 2, 3, 4]
    ids = [r["event_id"] for r in chain.sorted("seq")]
    assert sorted(ids) == sorted(ev(n)["id"] for n in (1, 2, 3, 9)) and len(set(ids)) == 4
    assert (await verify())["ok"] is True
    assert (await make_checkpoint())["seq_to"] == 4


async def test_a_row_without_a_seq_does_not_switch_the_checks_off(stores):
    await append_events([ev(i) for i in range(1, 6)])
    rows = stores.chain.sorted("seq")
    rows[2]["event"]["decision"] = "record"                            # an edit ...
    stores.chain.rows.append({"_id": "x", "seq": None, "event_id": "forged"})   # ... next to a seq-less row
    stores.chain.rows.append({"_id": "y", "event_id": "forged2"})
    out = await verify()
    assert out["ok"] is False and out["rows"] == 5
    assert {"seq": 3, "reason": "entry_hash_mismatch"} in out["issues"]
    assert [i for i in out["issues"] if i["reason"] == "bad_row"] == [{"seq": None, "reason": "bad_row"}] * 2


async def test_a_text_seq_is_a_bad_row_and_sealing_ignores_it(stores):
    await append_events([ev(1), ev(2)])
    stores.chain.rows.append({"_id": "x", "seq": "3", "event_id": "forged"})
    assert (await verify())["issues"] == [{"seq": None, "reason": "bad_row"}]
    assert (await make_checkpoint())["rows"] == 2


async def test_a_checkpoint_holding_a_non_json_value_is_a_bad_checkpoint(stores):
    await append_events([ev(1)])
    await make_checkpoint()
    await append_events([ev(2)])
    await make_checkpoint()
    stores.checkpoints.get(2)["checkpoint"]["counters"] = [{"day": datetime.now(timezone.utc)}]
    out = await verify()  # reported, not raised (it used to raise TypeError hashing the next link)
    assert out["ok"] is False and {"seq": 2, "reason": "bad_checkpoint"} in out["issues"]


async def test_losing_leadership_cancels_the_ai_pack_task(monkeypatch):
    from sidecar.app import async_runtime, main as app_main

    assert "ai_pack" in app_main._LEADER_BACKGROUND_TASK_NAMES
    monkeypatch.setattr(database, "background_leader", True)

    async def idle(**kw):
        await asyncio.sleep(3600)

    monkeypatch.setattr(tasks, "next_run_after", lambda now: now + 3600)
    t = async_runtime.create_tracked_task(tasks.ai_pack_task(), name="ai_pack")
    await asyncio.sleep(0)
    await app_main._demote_leader_background_workers()
    assert t.cancelled()


async def test_a_fractional_seq_before_row_one_does_not_hide_an_edit(stores):
    """N3e: seq 0.5 sorts before row 1; it used to switch the whole walk off silently."""
    await append_events([ev(i) for i in range(1, 6)])
    stores.chain.sorted("seq")[2]["event"]["decision"] = "record"
    stores.chain.rows.append({"_id": "f", "seq": 0.5, "event_id": "forged"})
    out = await verify()
    assert out["ok"] is False and out["rows"] == 5 and out["from_seq"] == 1
    assert {"seq": 3, "reason": "entry_hash_mismatch"} in out["issues"]
    assert {"seq": None, "reason": "bad_row"} in out["issues"]


async def test_a_fractional_seq_with_a_recent_checkpoint_gives_the_right_reasons(stores):
    """N3f: before, the checkpoint was reported as missing its rows instead of the bad row."""
    await append_events([ev(1), ev(2), ev(3)])
    await make_checkpoint(now=NOW)
    stores.chain.rows.append({"_id": "f", "seq": 0.5, "event_id": "forged"})
    out = await verify(now=NOW, retention_days=183)
    assert out["issues"] == [{"seq": None, "reason": "bad_row"}] and out["rows"] == 3 and out["from_seq"] == 1


async def test_a_fractional_seq_never_becomes_the_tail(stores):
    await append_events([ev(1), ev(2)])
    stores.chain.rows.append({"_id": "f", "seq": 99.5, "event_id": "forged"})
    await ai_chain._append_unlocked(stores.chain, stores.meta, [ev(3)])
    assert [r["seq"] for r in stores.chain.sorted("seq") if r["event_id"] != "forged"] == [1, 2, 3]


async def test_a_fractional_seq_does_not_stall_or_distort_sealing(stores):
    await append_events([ev(1), ev(2)])
    stores.chain.rows.append({"_id": "f", "seq": 0.5, "event_id": "forged"})
    cp = await make_checkpoint()
    assert (cp["seq_from"], cp["seq_to"], cp["rows"]) == (1, 2, 2)
    await append_events([ev(3)])
    stores.chain.rows.append({"_id": "g", "seq": 3.5, "event_id": "forged2"})
    cp2 = await make_checkpoint()
    assert (cp2["seq_from"], cp2["seq_to"]) == (3, 3)


async def test_a_checkpoint_with_a_structured_id_is_a_bad_checkpoint(stores):
    """N6: an embedded-document _id used to raise TypeError building by_to."""
    await append_events([ev(1)])
    await make_checkpoint()
    doc = stores.checkpoints.get(1)
    stores.checkpoints.rows.append({**doc, "_id": {"x": 1}})
    stores.checkpoints.rows.append({**doc, "_id": 7})  # an integer _id that is not the checkpoint's seq_to
    out = await verify()
    assert out["ok"] is False and out["checkpoints"] == 3
    assert [i["reason"] for i in out["issues"]].count("bad_checkpoint") == 2


# ---- fix round 4: no seq shape switches a check off, arrays included ----
# Every shape a planted or rewritten seq can take. test_ai_chain_real_mongo.py runs the same list on mongo:8.
BAD_SEQS = [
    ("array [0]", [0]),
    ("nested array [[0]]", [[0]]),
    ("array [2.5, 10**9]", [2.5, 10 ** 9]),
    ("empty array", []),
    ("document", {"n": 0}),
    ("bool", True),
    ("double 7.0", 7.0),
    ("fraction 0.5", 0.5),
    ("decimal 0.25", Decimal128("0.25")),
    ("negative", -1),
    ("null", None),
    ("missing", _MISSING),
    ("text", "0"),
    ("int64 past the limit", Int64(2 ** 63 - 1)),
]
ONE_BAD_ROW_AND_THE_EDIT = sorted([{"seq": None, "reason": "bad_row"}, {"seq": 3, "reason": "entry_hash_mismatch"}], key=repr)


def planted_row(value, tag="planted") -> dict:
    row = {"_id": tag, "event_id": tag, "event": {}}
    if value is not _MISSING:
        row["seq"] = value
    return row


@pytest.mark.parametrize("checkpoint", [False, True], ids=["no-checkpoint", "recent-checkpoint"])
@pytest.mark.parametrize("value", [v for _, v in BAD_SEQS], ids=[n for n, _ in BAD_SEQS])
async def test_every_bad_seq_shape_is_one_bad_row_and_every_row_is_walked(stores, value, checkpoint):
    """A1/A2 and the scalar shapes: the planted row is reported once, and the edit to row 3 is still found."""
    await append_events([ev(i) for i in range(1, 6)])
    if checkpoint:
        await make_checkpoint(now=NOW)
    stores.chain.sorted("seq")[2]["event"]["decision"] = "record"
    stores.chain.rows.append(planted_row(value))
    out = await verify(now=NOW, retention_days=183)
    assert (out["ok"], out["from_seq"], out["to_seq"], out["rows"]) == (False, 1, 5, 5)
    assert sorted(out["issues"], key=repr) == ONE_BAD_ROW_AND_THE_EDIT


async def test_all_bad_shapes_at_once_are_each_reported_exactly_once(stores):
    await append_events([ev(i) for i in range(1, 6)])
    for i, (_, value) in enumerate(BAD_SEQS):
        stores.chain.rows.append(planted_row(value, f"planted-{i}"))
    out = await verify()
    assert out["rows"] == 5 and out["issues"] == [{"seq": None, "reason": "bad_row"}] * len(BAD_SEQS)


@pytest.mark.parametrize("value", [3.0, [3], Decimal128("3")], ids=["double", "array", "decimal"])
async def test_a_real_row_whose_seq_stops_being_an_integer_is_reported(stores, value):
    await append_events([ev(i) for i in range(1, 6)])
    stores.chain.sorted("seq")[2]["seq"] = value
    out = await verify()
    assert out["rows"] == 4 and out["issues"] == [
        {"seq": None, "reason": "bad_row"}, {"seq": 3, "reason": "seq_gap"}, {"seq": 4, "reason": "prev_hash_mismatch"}]


async def test_int64_seqs_are_valid_rows(stores):
    await append_events([ev(i) for i in range(1, 6)])
    for r in stores.chain.rows:
        r["seq"] = Int64(r["seq"])
    out = await verify()
    assert out["ok"] is True and out["rows"] == 5 and out["to_seq"] == 5
    assert await ai_chain._append_unlocked(stores.chain, stores.meta, [ev(6)]) == 1
    assert (await make_checkpoint())["seq_to"] == 6


async def test_an_array_that_closes_a_page_never_ends_the_walk(stores, monkeypatch):
    """A3: an array whose smallest element closed a page became the page cursor and hid every later row."""
    monkeypatch.setattr(ai_chain, "_PAGE", 3)
    await append_events([ev(i) for i in range(1, 7)])
    stores.chain.sorted("seq")[4]["event"]["decision"] = "record"
    stores.chain.rows.append(planted_row([2.5, 10 ** 9]))
    out = await verify()
    assert (out["from_seq"], out["to_seq"], out["rows"]) == (1, 6, 6)
    assert sorted(out["issues"], key=repr) == sorted(
        [{"seq": None, "reason": "bad_row"}, {"seq": 5, "reason": "entry_hash_mismatch"}], key=repr)


@pytest.mark.parametrize("value", [[0, 4.5], [0], 3.5, "4"], ids=["array [0, 4.5]", "array [0]", "fraction", "text"])
async def test_a_bad_row_after_a_checkpoint_never_stalls_sealing(stores, value):
    """A4: the array was sealed first, so the rows 'did not follow' the checkpoint and sealing stopped."""
    await append_events([ev(1), ev(2), ev(3)])
    await make_checkpoint(now=NOW)
    await append_events([ev(4), ev(5)])
    stores.chain.rows.append(planted_row(value))
    cp = await make_checkpoint(now=NOW)
    assert (cp["seq_from"], cp["seq_to"], cp["rows"]) == (4, 5, 2)
    out = await verify(now=NOW, retention_days=183)
    assert out["issues"] == [{"seq": None, "reason": "bad_row"}] and out["rows"] == 5


async def test_the_first_seal_skips_a_bad_row_that_sorts_first(stores):
    await append_events([ev(1), ev(2)])
    stores.chain.rows.append(planted_row([0]))
    cp = await make_checkpoint(now=NOW)
    assert (cp["seq_from"], cp["seq_to"]) == (1, 2)


@pytest.mark.parametrize("value", [[10 ** 9], [0, 10 ** 9], 10 ** 9 + 0.5, "z", True, Int64(2 ** 63 - 1)],
                         ids=["array", "array2", "fraction", "text", "bool", "int64 max"])
async def test_a_bad_row_at_the_tail_never_breaks_an_append(stores, value):
    """A5: an array tail made _head raise TypeError, so every no-transaction append failed."""
    await append_events([ev(1)])
    stores.chain.rows.append(planted_row(value))
    assert await ai_chain._append_unlocked(stores.chain, stores.meta, [ev(2)]) == 1
    assert await append_events([ev(3)]) == 1  # the fake has no client: append_events takes the locked path
    assert [r["seq"] for r in stores.chain.sorted("seq") if r["event_id"] != "planted"] == [1, 2, 3]
    out = await verify()
    assert out["issues"] == [{"seq": None, "reason": "bad_row"}] and out["rows"] == 3


@pytest.mark.parametrize("value", [[0], 0.5, [0, 10 ** 9], "0"], ids=["array", "fraction", "array2", "text"])
async def test_a_young_bad_row_neither_stops_retention_nor_goes_with_it(stores, clock, value):
    clock.now = NOW - 200 * DAY
    await append_events([ev(i) for i in range(1, 6)])
    await make_checkpoint(now=clock.now)
    clock.now = NOW
    await append_events([ev(6)])
    stores.chain.rows.append({**planted_row(value), "received_at": datetime.fromtimestamp(NOW, timezone.utc)})
    assert await prune(retention_days=183, now=NOW) == 5
    assert any(r["_id"] == "planted" for r in stores.chain.rows)  # verify keeps reporting it
    out = await verify(now=NOW, retention_days=183)
    assert out["from_seq"] == 6 and out["issues"] == [{"seq": None, "reason": "bad_row"}]


async def test_prune_never_takes_a_malformed_checkpoint_as_its_bound(stores, clock):
    clock.now = NOW - 200 * DAY
    await append_events([ev(i) for i in range(1, 6)])
    await make_checkpoint(now=clock.now)
    await append_events([ev(6), ev(7)])  # old, not sealed
    stores.checkpoints.rows += [{"_id": 999, "nonsense": True}, {"_id": 6.5, "checkpoint": {}}]
    assert await prune(retention_days=183, now=NOW) == 5
    assert [r["seq"] for r in stores.chain.sorted("seq")] == [6, 7]


async def test_a_checkpoint_with_a_bool_id_is_reported_without_a_seq(stores):
    await append_events([ev(1)])
    await make_checkpoint()
    stores.checkpoints.rows.append({"_id": True, "nonsense": True})
    assert {"seq": None, "reason": "bad_checkpoint"} in (await verify())["issues"]
