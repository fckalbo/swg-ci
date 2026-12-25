"""W11 M6, the restore ruling (CTO, option (a)): the rule counter takes a clock floor.

``rules._bump_rev`` moves ``identity_rules_rev`` by one atomic pipeline update, ``rev = max(rev + 1, now_ms)``
(upsert, the document after, in the write's own transaction). A whole-database restore that puts the counter back
is then overtaken by the clock, so a rev the edge already holds is never issued again while the clock moves forward.
A clock behind the counter still moves it by exactly one: it never goes down or repeats (a clock set back degrades
the floor to the old +1). The clock is one seam, ``rules._rev_clock_ms``; the s4 test setup sets it at 0, where the
floor is plain +1 (``identity_rules_env.RevClock``), so each exact rev the s4 tests pin stays exact.
"""

from __future__ import annotations

import time

import pytest
from pymongo import ReturnDocument

from sidecar.app.identity import rules as rules_mod
from sidecar.tests.identity_rules_env import BASE, RevClock, api, body, host  # noqa: F401 - api is a fixture
from sidecar.tests.test_w11_s04_store_timeout_fence import _do, _seed_rule, fast  # noqa: F401 - fast is a fixture

# The real seam, taken before any fixture sets it (None while the seam does not exist).
REAL_CLOCK = getattr(rules_mod, "_rev_clock_ms", None)
AHEAD = 1_766_000_000_000  # a ms clock well ahead of any counter the setup makes
OPS = ("create", "update", "delete")


def _rev_of(op: str, r) -> int:
    out = r.json()
    return out["rev"] if op == "delete" else out["rule"]["rev"]


def _check_write(api, op: str, rule: dict | None, r, want: int) -> None:
    """The answer, the counter, the write's receipt and the stored row all carry ``want``."""
    assert r.status_code == (201 if op == "create" else 200), r.text
    assert _rev_of(op, r) == want
    assert api.mongo.rev() == want
    receipts = sorted(api.mongo.receipts(), key=lambda d: d["created_at"])
    assert receipts[-1]["rev"] == want and receipts[-1]["op"] == op
    if op == "delete":
        assert rule["id"] not in api.mongo.rules.docs
    else:
        assert api.mongo.rules.docs[r.json()["rule"]["id"]]["rev"] == want


def test_the_s4_setup_sets_the_clock_at_0_where_the_floor_is_plain_plus_one(api) -> None:
    assert isinstance(rules_mod._rev_clock_ms, RevClock) and rules_mod._rev_clock_ms() == 0
    revs = [_rev_of("create", api.client.post(BASE, json=body(target=host(f"h{i}.example")))) for i in range(3)]
    assert revs == [1, 2, 3]


@pytest.mark.parametrize("op", OPS)
def test_the_floor_applies_on_every_write(api, op: str) -> None:
    rule = None if op == "create" else _seed_rule(api)
    assert api.mongo.rev() == (0 if op == "create" else 1)
    api.clock.now = AHEAD
    r = _do(api, op, rule)
    _check_write(api, op, rule, r, AHEAD)


@pytest.mark.parametrize("op", OPS)
def test_the_floor_applies_when_the_write_landed_after_its_timeout(api, fast, op: str) -> None:
    rule = None if op == "create" else _seed_rule(api)
    api.clock.now = AHEAD
    api.mongo.delays["after_commit"] = 1.0
    r = _do(api, op, rule)
    assert api.trail.states(f"identity_rule.{op}") == ["started", "completed"]
    assert len(api.mongo.fence_writes) == 1  # the fence ran and found the receipt: landed
    _check_write(api, op, rule, r, AHEAD)


def test_a_clock_behind_the_counter_still_moves_it_by_exactly_one(api) -> None:
    api.mongo.revs.docs["global"] = {"_id": "global", "rev": 9_000}
    got = []
    for i, now in enumerate((10, 10, 5, 0)):  # behind the counter, then set back further
        api.clock.now = now
        got.append(_rev_of("create", api.client.post(BASE, json=body(target=host(f"b{i}.example")))))
    assert got == [9_001, 9_002, 9_003, 9_004]
    assert api.mongo.rev() == 9_004


def test_a_clock_equal_to_the_counter_still_moves_it_by_one(api) -> None:
    api.mongo.revs.docs["global"] = {"_id": "global", "rev": AHEAD}
    api.clock.now = AHEAD
    assert _rev_of("create", api.client.post(BASE, json=body())) == AHEAD + 1


def test_a_missing_counter_document_is_made_at_the_clock(api) -> None:
    assert "global" not in api.mongo.revs.docs
    api.clock.now = AHEAD
    r = api.client.post(BASE, json=body())
    assert _rev_of("create", r) == AHEAD
    assert api.mongo.revs.docs["global"] == {"_id": "global", "rev": AHEAD}


def test_the_floor_is_one_atomic_pipeline_update_in_the_writes_own_session(api, monkeypatch) -> None:
    calls: list[dict] = []
    receipt_sessions: list = []
    bump, insert = api.mongo.revs.find_one_and_update, api.mongo.writes.insert_one

    async def spy_bump(filt, update, **kw):
        calls.append({"filt": filt, "update": update, **kw})
        return await bump(filt, update, **kw)

    async def spy_insert(doc, **kw):
        receipt_sessions.append(kw.get("session"))
        return await insert(doc, **kw)

    monkeypatch.setattr(api.mongo.revs, "find_one_and_update", spy_bump)
    monkeypatch.setattr(api.mongo.writes, "insert_one", spy_insert)
    api.clock.now = 4_242
    assert api.client.post(BASE, json=body()).status_code == 201
    assert len(calls) == 1
    (call,) = calls
    assert call["filt"] == {"_id": "global"}
    assert call["update"] == [
        {"$set": {"rev": {"$max": [{"$add": [{"$ifNull": ["$rev", 0]}, 1]}, 4_242]}}}
    ]
    assert call["upsert"] is True and call["return_document"] == ReturnDocument.AFTER
    assert call["session"] is not None and call["session"] is receipt_sessions[0]


def test_the_real_clock_is_the_wall_clock_in_ms_and_its_rev_stays_below_2_53(api, monkeypatch) -> None:
    """The edge gauge is read as a float: a rev from the real clock must stay exact as one."""
    assert REAL_CLOCK is not None, "rules._rev_clock_ms does not exist"
    monkeypatch.setattr(rules_mod, "_rev_clock_ms", REAL_CLOCK)
    before = int(time.time() * 1000)
    rev = _rev_of("create", api.client.post(BASE, json=body()))
    after = int(time.time() * 1000)
    assert isinstance(rev, int) and before <= rev <= after + 1
    assert rev < 2**53 and float(rev) == rev
