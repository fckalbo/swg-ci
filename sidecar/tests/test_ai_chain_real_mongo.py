"""The AI chain on a real MongoDB 8 single-node replica set (docker image ``mongo:8``; skipped without them).

Opt-in: it starts a container, so it runs only with ``AI_CHAIN_REAL_MONGO=1`` (a sidecar test run on the appliance
must never start containers next to the running stack, AGENTS.md "do not break the running HA stack").

Whether a seq filter holds is decided by MongoDB's own rules for arrays, which a fake can only copy. So the
bad-seq cases of test_ai_chain.py run here on the real server, on both append paths: the transaction path and the
no-transaction fallback. The container listens on 127.0.0.1 only, has 1 GB of memory, is never privileged, and is
removed when the module ends. Nothing is pulled: without the local image the module is skipped.
"""

from __future__ import annotations

import os
import socket
import subprocess
import time
import uuid
from datetime import datetime, timezone

import pytest
from bson import Int64
from pymongo import MongoClient
from pymongo.errors import OperationFailure

from sidecar.app import database
from sidecar.app.ai_pack import ai_chain
from sidecar.app.ai_pack.ai_chain import CHAIN, CHECKPOINTS, META, append_events, make_checkpoint, prune, verify
from sidecar.tests.test_ai_chain import (  # noqa: F401 - box is a fixture
    BAD_SEQS, DAY, NOW, ONE_BAD_ROW_AND_THE_EDIT, _MISSING, box, ev,
)

IMAGE = "mongo:8"
OPT_IN = "AI_CHAIN_REAL_MONGO"

pytestmark = pytest.mark.skipif(os.environ.get(OPT_IN) != "1",
                                reason=f"starts a {IMAGE} container: opt in with {OPT_IN}=1")


def _have_image() -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def mongo_uri():
    if not _have_image():
        pytest.skip(f"docker or the {IMAGE} image is not available locally")
    port = _free_port()
    name = f"amastan-test-ai-chain-{uuid.uuid4().hex[:8]}"
    # Host network with mongod bound to 127.0.0.1 only: nothing listens on any other address, inside or out.
    run = subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", name, "--network", "host", "--memory", "1g", "--memory-swap", "1g",
         "--ulimit", "nofile=64000:64000",  # every test opens a fresh database: 1024 descriptors run out
         IMAGE, "mongod", "--replSet", "rs0", "--bind_ip", "127.0.0.1", "--port", str(port),
         "--wiredTigerCacheSizeGB", "0.25"],
        capture_output=True, text=True, timeout=120,
    )
    if run.returncode != 0:  # docker and the image are there, so this is a real failure, not a skip
        pytest.fail(f"could not start {IMAGE}: {run.stderr[-300:]}")
    uri = f"mongodb://127.0.0.1:{port}/?directConnection=true"
    try:
        client = MongoClient(uri, serverSelectionTimeoutMS=1000)
        deadline = time.monotonic() + 90
        while True:
            try:
                client.admin.command("ping")
                break
            except Exception:  # noqa: BLE001 - still starting
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)
        client.admin.command("replSetInitiate", {"_id": "rs0", "members": [{"_id": 0, "host": f"127.0.0.1:{port}"}]})
        while not client.admin.command("hello").get("isWritablePrimary"):
            if time.monotonic() > deadline:
                raise TimeoutError("replica set never elected a primary")
            time.sleep(0.5)
        client.close()
        yield uri
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=120)


class _Real:
    """One fresh database on the real server, and the clock the chain stamps rows with."""

    def __init__(self, db):
        self.db, self.clock = db, {"now": NOW}

    def __getitem__(self, name):
        return self.db[name]


@pytest.fixture
async def real(mongo_uri, monkeypatch, box):
    import motor.motor_asyncio

    client = motor.motor_asyncio.AsyncIOMotorClient(mongo_uri, tz_aware=True)  # as database.init_mongo
    db = client[f"ai_chain_{uuid.uuid4().hex[:12]}"]
    # The chain's indexes, exactly as database.init_mongo creates them.
    await db[CHAIN].create_index("seq", unique=True)
    await db[CHAIN].create_index("event_id", unique=True)
    await db[CHAIN].create_index([("received_at", 1)])
    await db[CHECKPOINTS].create_index("checkpoint.seq_from", unique=True)
    colls = {n: db[n] for n in (CHAIN, META, CHECKPOINTS, "ai_usage_daily")}
    monkeypatch.setattr(database, "authenticated_collection", lambda n: colls.get(n))
    monkeypatch.setattr(database, "dlp_events_collection", db["dlp_events"])

    async def _ident():
        return box

    monkeypatch.setattr(ai_chain, "get_box_identity", _ident)
    r = _Real(db)
    monkeypatch.setattr(ai_chain, "_utcnow", lambda: datetime.fromtimestamp(r.clock["now"], timezone.utc))
    try:
        yield r
    finally:
        await client.drop_database(db.name)
        client.close()


def _planted(value, tag="planted") -> dict:
    row = {"_id": tag, "event_id": tag, "event": {}}
    if value is not _MISSING:
        row["seq"] = value
    return row


async def _edit(db, seq: int) -> None:
    """Change a row's event without re-hashing it (no planted value ever holds an edited row's number)."""
    assert (await db[CHAIN].update_one({"seq": seq}, {"$set": {"event.decision": "record"}})).modified_count == 1


async def _chained_seqs(db) -> list[int]:
    """The seqs of the rows the chain itself wrote: every row but the planted one."""
    return sorted([d["seq"] async for d in db[CHAIN].find({"_id": {"$ne": "planted"}}, {"seq": 1})])


def _no_fallback(monkeypatch):
    async def fail(*a, **kw):
        raise AssertionError("the no-transaction fallback ran on a replica set")

    monkeypatch.setattr(ai_chain, "_append_unlocked", fail)


def _no_transactions(monkeypatch):
    monkeypatch.setattr(ai_chain, "_mongo_client", lambda coll: None)


async def test_real_the_replica_set_takes_the_transaction_path(real, monkeypatch):
    _no_fallback(monkeypatch)
    assert await append_events([ev(1), ev(2), ev(3)]) == 3 and await append_events([ev(1), ev(2), ev(3)]) == 0
    assert (await make_checkpoint(now=NOW))["seq_to"] == 3
    out = await verify(now=NOW, retention_days=183)
    assert (out["ok"], out["rows"], out["checkpoints"]) == (True, 3, 1)


@pytest.mark.parametrize("checkpoint", [False, True], ids=["no-checkpoint", "recent-checkpoint"])
@pytest.mark.parametrize("value", [v for _, v in BAD_SEQS], ids=[n for n, _ in BAD_SEQS])
async def test_real_every_bad_seq_shape_is_one_bad_row_and_every_row_is_walked(real, value, checkpoint):
    """A1 (array [0], no checkpoint) and A2 (with a recent one), and every other shape, on mongo:8."""
    await append_events([ev(i) for i in range(1, 6)])
    if checkpoint:
        await make_checkpoint(now=NOW)
    await _edit(real, 3)
    await real[CHAIN].insert_one(_planted(value))
    out = await verify(now=NOW, retention_days=183)
    assert (out["ok"], out["from_seq"], out["to_seq"], out["rows"]) == (False, 1, 5, 5)
    assert sorted(out["issues"], key=repr) == ONE_BAD_ROW_AND_THE_EDIT


async def test_real_all_bad_shapes_at_once_are_each_reported_exactly_once(real):
    await append_events([ev(i) for i in range(1, 6)])
    # "missing" and "null" both take the null key of the unique seq index, so only one of them can be stored.
    shapes = [v for n, v in BAD_SEQS if n != "missing"]
    for i, value in enumerate(shapes):
        await real[CHAIN].insert_one(_planted(value, f"planted-{i}"))
    out = await verify()
    assert out["rows"] == 5 and out["issues"] == [{"seq": None, "reason": "bad_row"}] * len(shapes)


@pytest.mark.parametrize("value", [3.0, [3]], ids=["double 3.0", "array [3]"])
async def test_real_a_real_row_whose_seq_stops_being_an_integer_is_reported(real, value):
    await append_events([ev(i) for i in range(1, 6)])
    await real[CHAIN].update_one({"seq": 3}, {"$set": {"seq": value}})
    out = await verify()
    assert out["rows"] == 4 and out["issues"] == [
        {"seq": None, "reason": "bad_row"}, {"seq": 3, "reason": "seq_gap"}, {"seq": 4, "reason": "prev_hash_mismatch"}]


async def test_real_int64_seqs_are_valid_rows_on_both_paths(real, monkeypatch):
    await append_events([ev(i) for i in range(1, 6)])
    for s in range(1, 6):
        await real[CHAIN].update_one({"seq": s}, {"$set": {"seq": Int64(s)}})
    assert await real[CHAIN].count_documents({"seq": {"$type": "long"}}) == 5
    out = await verify()
    assert (out["ok"], out["rows"], out["to_seq"]) == (True, 5, 5)
    with monkeypatch.context() as m:
        _no_transactions(m)
        assert await append_events([ev(6)]) == 1  # the tail is an Int64 row
    assert await append_events([ev(7)]) == 1
    assert await _chained_seqs(real) == [1, 2, 3, 4, 5, 6, 7] and (await verify())["ok"] is True


async def test_real_an_array_that_closes_a_page_never_ends_the_walk(real, monkeypatch):
    """A3."""
    monkeypatch.setattr(ai_chain, "_PAGE", 3)
    await append_events([ev(i) for i in range(1, 7)])
    await _edit(real, 5)
    await real[CHAIN].insert_one(_planted([2.5, 10 ** 9]))
    out = await verify()
    assert (out["from_seq"], out["to_seq"], out["rows"]) == (1, 6, 6)
    assert sorted(out["issues"], key=repr) == sorted(
        [{"seq": None, "reason": "bad_row"}, {"seq": 5, "reason": "entry_hash_mismatch"}], key=repr)


async def test_real_an_array_after_a_checkpoint_never_stalls_sealing(real):
    """A4."""
    await append_events([ev(1), ev(2), ev(3)])
    await make_checkpoint(now=NOW)
    await append_events([ev(4), ev(5)])
    await real[CHAIN].insert_one(_planted([0, 4.5]))
    cp = await make_checkpoint(now=NOW)
    assert (cp["seq_from"], cp["seq_to"], cp["rows"]) == (4, 5, 2)
    out = await verify(now=NOW, retention_days=183)
    assert out["issues"] == [{"seq": None, "reason": "bad_row"}] and out["rows"] == 5


@pytest.mark.parametrize("value", [[10 ** 9], [0, 10 ** 9], 10 ** 9 + 0.5, "z", True, Int64(2 ** 63 - 1)],
                         ids=["array", "array2", "fraction", "text", "bool", "int64 max"])
async def test_real_a_bad_row_at_the_tail_never_breaks_an_append_on_either_path(real, monkeypatch, value):
    """A5: on mongo:8 an array whose largest element is huge sorts last; it must never become the head. Nor may an
    Int64 near 2**63, whose next seq would not fit in BSON."""
    await append_events([ev(1)])
    await real[CHAIN].insert_one(_planted(value))
    with monkeypatch.context() as m:
        _no_transactions(m)
        assert await append_events([ev(2)]) == 1
        assert await ai_chain._append_unlocked(real[CHAIN], real[META], [ev(3)]) == 1
    with monkeypatch.context() as m:
        _no_fallback(m)
        assert await append_events([ev(4)]) == 1
    assert await _chained_seqs(real) == [1, 2, 3, 4]
    out = await verify()
    assert out["issues"] == [{"seq": None, "reason": "bad_row"}] and out["rows"] == 4
    assert (await make_checkpoint(now=NOW))["seq_to"] == 4


@pytest.mark.parametrize("value", [[0], 0.5, [0, 10 ** 9]], ids=["array", "fraction", "array2"])
async def test_real_a_young_bad_row_neither_stops_retention_nor_goes_with_it(real, value):
    real.clock["now"] = NOW - 200 * DAY
    await append_events([ev(i) for i in range(1, 6)])
    await make_checkpoint(now=real.clock["now"])
    real.clock["now"] = NOW
    await append_events([ev(6)])
    await real[CHAIN].insert_one({**_planted(value), "received_at": datetime.fromtimestamp(NOW, timezone.utc)})
    assert await prune(retention_days=183, now=NOW) == 5
    assert await real[CHAIN].count_documents({"_id": "planted"}) == 1
    out = await verify(now=NOW, retention_days=183)
    assert out["from_seq"] == 6 and out["issues"] == [{"seq": None, "reason": "bad_row"}]


@pytest.mark.parametrize("value", [[6], 6.0], ids=["array [6]", "double 6.0"])
async def test_real_a_bad_row_holding_the_next_seq_stops_appends_until_it_is_removed(real, monkeypatch, value):
    """The unique seq index holds every element of an array and every number by value, so a planted row holding
    the next seq refuses that seq to every writer. Appends then fail loudly (503 at the route) and verify reports
    the row; skipping the number instead would leave a hole no checkpoint could ever seal. Once the row is
    removed the chain carries on with no gap."""
    await append_events([ev(i) for i in range(1, 6)])
    await real[CHAIN].insert_one(_planted(value))
    with pytest.raises(OperationFailure, match="E11000"):  # the transaction path: the duplicate key, not a fallback
        await append_events([ev(6)])
    with monkeypatch.context() as m:
        _no_transactions(m)
        with pytest.raises(RuntimeError):
            await append_events([ev(6)])
    assert (await verify())["issues"] == [{"seq": None, "reason": "bad_row"}]
    await real[CHAIN].delete_one({"_id": "planted"})
    assert await append_events([ev(6)]) == 1
    out = await verify()
    assert (out["ok"], out["rows"], out["to_seq"]) == (True, 6, 6)
