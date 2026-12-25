"""W11 slice 4 round 2a, part 2: a store timeout leaves a true trail row (CTO ruling Q7, the write-id fence).

Every write's transaction inserts a receipt ``{_id: write_id (uuid4), tenant_id, rule_id, rev, op, created_at}``
into ``identity_rule_writes`` (``created_at`` a BSON date: TTL 1 day). When the transaction runs past
``WRITE_TIMEOUT_SECONDS``, the route inserts ``{_id: write_id, abandoned: true, created_at}`` outside any
transaction, in a new session, with write concern majority, bounded to 2 s:

- DuplicateKeyError: the receipt committed, the write landed: the normal answer, trail ``[started, completed]``;
- inserted: the transaction can never commit any more (its receipt would conflict): 503, the failed row carries
  ``failure: {outcome: not_found_at_check, error}``;
- an error or the 2 s bound: 503 ``store_timeout``, ``failure: {outcome: unknown, error}``.

Cases (a) to (g) of the brief, on the in-memory Mongo (``identity_rules_fakes``). The real in-flight case (a
stalled disk) is lab L8.
"""

from __future__ import annotations

import asyncio
import importlib
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from pymongo.errors import AutoReconnect, DuplicateKeyError

from sidecar.app import admin_audit_chain
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.tests.identity_rules_env import (  # noqa: F401 - api is a fixture
    BASE,
    GROUP,
    api,
    body,
    host,
    reset_breaker,
    set_rev_clock,
    stored_row,
)
from sidecar.tests.identity_directory_env import group, load_directory
from sidecar.tests.identity_rules_fakes import FakeMongo, TrailSpy

OPS = ("create", "update", "delete")
STORE_TIMEOUT = {
    "code": "store_timeout",
    "message": "The rule store did not answer in time. Reload the rules to see whether the change was saved.",
}


def _rules():
    return importlib.import_module("sidecar.app.identity.rules")


def _detail(r) -> dict:
    d = r.json().get("detail")
    return d if isinstance(d, dict) else {"raw": d}


@pytest.fixture
def fast(monkeypatch: pytest.MonkeyPatch):
    """A short write bound, so the fakes can run past it; the fence keeps its own bound unless a test sets it."""
    rules = _rules()
    monkeypatch.setattr(rules, "WRITE_TIMEOUT_SECONDS", 0.2)
    return rules


def _seed_rule(api) -> dict:
    r = api.client.post(BASE, json=body())
    assert r.status_code == 201, r.text
    return r.json()["rule"]


def _do(api, op: str, rule: dict | None):
    if op == "create":
        return api.client.post(BASE, json=body(target=host("late.example")))
    if op == "update":
        return api.client.patch(f"{BASE}/{rule['id']}", json={"rev": rule["rev"], "verdict": "monitor"})
    return api.client.request("DELETE", f"{BASE}/{rule['id']}", json={"reason": "done"})


def _action(op: str) -> str:
    return f"identity_rule.{op}"


def _failed_row(api, op: str) -> dict:
    rows = [r["details"] for r in api.trail.rows if r["action"] == _action(op) and r["details"]["state"] == "failed"]
    assert len(rows) == 1, api.trail.rows
    return rows[0]


def test_the_bounds() -> None:
    rules = _rules()
    assert rules.WRITE_TIMEOUT_SECONDS == 10.0
    assert rules.FENCE_TIMEOUT_SECONDS == 2.0


# --- (a) and (e): the commit landed, then the answer was late --------------------------------------------


@pytest.mark.parametrize("op", OPS)
def test_a_commit_that_landed_before_the_timeout_is_answered_and_trailed_completed(api, fast, op: str) -> None:
    rule = None if op == "create" else _seed_rule(api)
    rev_before = api.mongo.rev()
    api.mongo.delays["after_commit"] = 1.0
    r = _do(api, op, rule)
    assert r.status_code == (201 if op == "create" else 200), r.text
    assert api.trail.states(_action(op)) == ["started", "completed"]
    assert api.mongo.rev() == rev_before + 1
    # The fence found the receipt: its marker was refused, so no abandoned row exists.
    assert len(api.mongo.fence_writes) == 1
    assert not [d for d in api.mongo.writes.docs.values() if d.get("abandoned")]
    out = r.json()
    if op == "create":
        assert out["rule"]["target"]["value"] == "late.example" and out["rule"]["rev"] == rev_before + 1
        assert out["rule"]["id"] in api.mongo.rules.docs
    elif op == "update":
        assert out["rule"]["verdict"] == "monitor" and out["rule"]["rev"] == rev_before + 1
        assert api.mongo.rules.docs[rule["id"]]["verdict"] == "monitor"
    else:
        assert out == {"id": rule["id"], "deleted": True, "rev": rev_before + 1}
        assert rule["id"] not in api.mongo.rules.docs
    completed = [d["details"] for d in api.trail.rows if d["details"]["state"] == "completed"][-1]
    assert completed["rev"] == rev_before + 1 and "failure" not in completed


# --- (b) and (e): the timeout came before the commit ------------------------------------------------------


@pytest.mark.parametrize("op", OPS)
def test_a_timeout_before_the_commit_is_503_and_the_row_says_not_found_at_check(api, fast, op: str) -> None:
    rule = None if op == "create" else _seed_rule(api)
    docs_before = {k: dict(v) for k, v in api.mongo.rules.docs.items()}
    rev_before, receipts_before = api.mongo.rev(), len(api.mongo.receipts())
    api.mongo.delays["commit"] = 1.0
    r = _do(api, op, rule)
    assert r.status_code == 503, r.text
    assert _detail(r)["code"] == "store_unavailable"
    assert "not made" in _detail(r)["message"]
    assert api.trail.states(_action(op)) == ["started", "failed"]
    failed = _failed_row(api, op)
    assert failed["failure"] == {"outcome": "not_found_at_check", "error": "TimeoutError"}
    # Nothing landed: rows, rev and receipts as before; the marker now fences the write id.
    assert api.mongo.rules.docs == docs_before
    assert api.mongo.rev() == rev_before and len(api.mongo.receipts()) == receipts_before
    markers = [d for d in api.mongo.writes.docs.values() if d.get("abandoned")]
    assert len(markers) == 1 and set(markers[0]) == {"_id", "abandoned", "created_at"}


# --- (c) and (d): the check cannot answer ------------------------------------------------------------------


@pytest.mark.parametrize("where", ["commit", "after_commit"])
def test_a_check_that_fails_is_503_store_timeout_outcome_unknown(api, fast, where: str) -> None:
    api.mongo.delays[where] = 1.0
    api.mongo.fail[("identity_rule_writes", "fence")] = AutoReconnect("mongo down (test)")
    r = api.client.post(BASE, json=body())
    assert r.status_code == 503 and _detail(r) == STORE_TIMEOUT, r.text
    assert _failed_row(api, "create")["failure"] == {"outcome": "unknown", "error": "AutoReconnect"}
    assert api.trail.states("identity_rule.create") == ["started", "failed"]


@pytest.mark.parametrize("where", ["commit", "after_commit"])
def test_a_check_past_its_bound_is_503_store_timeout_outcome_unknown(
    api, fast, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    monkeypatch.setattr(fast, "FENCE_TIMEOUT_SECONDS", 0.1)
    api.mongo.delays[where] = 1.0
    api.mongo.delays[("identity_rule_writes", "fence")] = 1.0
    r = api.client.post(BASE, json=body())
    assert r.status_code == 503 and _detail(r) == STORE_TIMEOUT, r.text
    assert _failed_row(api, "create")["failure"] == {"outcome": "unknown", "error": "TimeoutError"}


def test_a_check_that_cannot_open_a_session_is_unknown(api, fast) -> None:
    api.mongo.delays["commit"] = 1.0
    real = api.mongo.start_session
    calls = {"n": 0}

    async def second_fails(*a, **k):
        calls["n"] += 1
        if calls["n"] > 1:
            raise AutoReconnect("no session (test)")
        return await real(*a, **k)

    api.mongo.start_session = second_fails
    r = api.client.post(BASE, json=body())
    assert r.status_code == 503 and _detail(r) == STORE_TIMEOUT
    assert _failed_row(api, "create")["failure"] == {"outcome": "unknown", "error": "AutoReconnect"}


# --- the fence's own insert --------------------------------------------------------------------------------


def test_the_marker_is_majority_in_a_new_session_outside_any_transaction(api, fast) -> None:
    api.mongo.delays["commit"] = 1.0
    sessions_before = api.mongo.sessions
    api.client.post(BASE, json=body())
    (fence,) = api.mongo.fence_writes
    assert fence["session"] is True and fence["in_transaction"] is False
    assert fence["write_concern"]["w"] == "majority"
    assert api.mongo.sessions == sessions_before + 2  # the write's session, then the fence's own
    doc = fence["doc"]
    assert doc["abandoned"] is True and uuid.UUID(doc["_id"]).version == 4
    assert isinstance(doc["created_at"], datetime) and doc["created_at"].utcoffset().total_seconds() == 0


def test_no_fence_runs_without_a_timeout(api) -> None:
    rule = _seed_rule(api)
    api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"})
    api.client.delete(f"{BASE}/{rule['id']}")
    assert api.mongo.fence_writes == []


# --- (f): receipts -----------------------------------------------------------------------------------------


def test_each_write_leaves_exactly_one_receipt_in_its_own_transaction(api) -> None:
    rule = _seed_rule(api)
    api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"})
    api.client.delete(f"{BASE}/{rule['id']}")
    receipts = sorted(api.mongo.receipts(), key=lambda d: d["rev"])
    assert [(d["op"], d["rev"], d["rule_id"], d["tenant_id"]) for d in receipts] == [
        ("create", 1, rule["id"], "global"),
        ("update", 2, rule["id"], "global"),
        ("delete", 3, rule["id"], "global"),
    ]
    for d in receipts:
        assert set(d) == {"_id", "tenant_id", "rule_id", "rev", "op", "created_at"}
        assert uuid.UUID(d["_id"]).version == 4
        assert isinstance(d["created_at"], datetime) and d["created_at"].tzinfo is not None
        assert d["created_at"].utcoffset().total_seconds() == 0
    assert len({d["_id"] for d in receipts}) == 3
    # Each receipt was written between the transaction's start and its commit.
    starts = [i for i, e in enumerate(api.events) if e == ("mongo", "txn", "start")]
    commits = [i for i, e in enumerate(api.events) if e == ("mongo", "txn", "commit")]
    inserts = [i for i, e in enumerate(api.events) if e == ("mongo", "identity_rule_writes", "insert_one")]
    assert len(starts) == len(commits) == len(inserts) == 3
    assert all(s < i < c for s, i, c in zip(starts, inserts, commits))
    assert api.mongo.outside_writes == []


def test_an_aborted_transaction_leaves_no_receipt(api) -> None:
    _seed_rule(api)
    assert len(api.mongo.receipts()) == 1
    assert api.client.post(BASE, json=body()).status_code == 409  # duplicate_rule, after the receipt insert
    api.mongo.fail[("identity_rules", "insert_one")] = AutoReconnect("down (test)")
    assert api.client.post(BASE, json=body(target=host("x.example"))).status_code == 503
    assert len(api.mongo.receipts()) == 1 and api.mongo.rev() == 1


def test_a_receipt_id_already_fenced_cannot_commit(api) -> None:
    """The fence's premise: once the marker holds the write id, that write's transaction cannot commit."""
    rules = _rules()
    fixed = uuid.UUID("12345678-1234-4123-8123-123456789abc")
    api.mongo.writes.docs[str(fixed)] = {"_id": str(fixed), "abandoned": True, "created_at": datetime.now(timezone.utc)}
    import unittest.mock as um

    with um.patch.object(rules.uuid, "uuid4", return_value=fixed):
        r = api.client.post(BASE, json=body())
    assert r.status_code == 503 and _detail(r)["code"] == "store_unavailable"
    assert api.mongo.rules.docs == {} and api.mongo.rev() == 0


# --- (g): concurrent creates at the cap --------------------------------------------------------------------


@pytest.fixture
def direct(monkeypatch: pytest.MonkeyPatch):
    """The route functions called straight from one event loop, so two writes really interleave."""
    reset_breaker(monkeypatch)
    events: list = []
    mongo = FakeMongo(events)
    monkeypatch.setattr(database_mod, "identity_rules_collection", mongo.rules, raising=False)
    monkeypatch.setattr(database_mod, "identity_rules_rev_collection", mongo.revs, raising=False)
    monkeypatch.setattr(database_mod, "identity_rule_writes_collection", mongo.writes, raising=False)
    monkeypatch.setattr(database_mod, "identity_rule_exceptions_collection", mongo.exceptions, raising=False)
    trail = TrailSpy(events)
    monkeypatch.setattr(admin_audit_chain, "record_admin_change", trail.record)
    load_directory(monkeypatch, [group(GROUP, "Finance")])  # W11 M6: a group rule names a group the index maps
    set_rev_clock(monkeypatch)  # W11 M6: the rev floor's clock at 0 (plain +1)
    principal = Identity(tenant_id="global", user_id="editor-1", claims={}, roles=["policy_editor"])
    return SimpleNamespace(mongo=mongo, trail=trail, principal=principal)


def _seed_suffixes(mongo: FakeMongo, n: int) -> None:
    for i in range(n):
        doc = stored_row(i)
        mongo.rules.docs[doc["_id"]] = doc


def _two_creates_at_once(env) -> list:
    rules = _rules()

    async def both() -> list:
        calls = [
            rules.create_identity_rule(
                rules.RuleCreateBody(**body(scope="group", subject=GROUP, target=host(f"new{i}.example", True))),
                None,
                env.principal,
            )
            for i in (1, 2)
        ]
        return await asyncio.gather(*calls, return_exceptions=True)

    return asyncio.run(both())


def test_two_creates_at_once_cannot_pass_the_cap(direct) -> None:
    _seed_suffixes(direct.mongo, 9_999)
    results = _two_creates_at_once(direct)
    ok = [r for r in results if isinstance(r, dict)]
    refused = [r for r in results if isinstance(r, HTTPException)]
    assert len(ok) == 1 and len(refused) == 1, results
    assert refused[0].status_code == 409 and refused[0].detail["code"] == "scoped_suffix_cap"
    suffixes = {d["target"]["value"] for d in direct.mongo.rules.docs.values() if d["target"]["subdomains"]}
    assert len(suffixes) == 10_000
    assert direct.mongo.retries >= 1  # they did meet on the counter
    assert len(direct.mongo.receipts()) == 1 and direct.mongo.rev() == 1


def test_without_the_counter_conflict_the_fake_would_let_both_in(direct) -> None:
    """Control: the two writes do interleave; the counter's write conflict is what holds the cap."""
    direct.mongo.model_conflicts = False
    _seed_suffixes(direct.mongo, 9_999)
    results = _two_creates_at_once(direct)
    assert all(isinstance(r, dict) for r in results), results
    suffixes = {d["target"]["value"] for d in direct.mongo.rules.docs.values() if d["target"]["subdomains"]}
    assert len(suffixes) == 10_001


# --- the index -------------------------------------------------------------------------------------------


class _IndexSpy:
    def __init__(self, name: str, calls: list) -> None:
        self.name = name
        self._calls = calls

    def __getattr__(self, meth: str):
        def call(*a, **k):
            if meth == "create_index":
                self._calls.append((self.name, a[0] if a else k.get("keys"), k))
            if meth == "find":
                cur = MagicMock()
                cur.to_list = AsyncMock(return_value=[])
                return cur

            async def done():
                return None

            return done()

        return call


class _IndexDB:
    def __init__(self, calls: list) -> None:
        self._calls = calls

    def __getitem__(self, name: str) -> _IndexSpy:
        return _IndexSpy(name, self._calls)

    def __getattr__(self, _meth: str):
        async def done(*_a, **_k):
            return None

        return done


def test_the_receipts_expire_after_one_day_on_a_date_field(monkeypatch: pytest.MonkeyPatch) -> None:
    import motor.motor_asyncio as motor_aio

    calls: list = []
    client = MagicMock()
    client.admin.command = AsyncMock(return_value={"ok": 1})
    client.__getitem__.return_value = _IndexDB(calls)
    monkeypatch.setattr(motor_aio, "AsyncIOMotorClient", MagicMock(return_value=client))
    monkeypatch.setattr("sidecar.app.rbi.migrations.migrate_legacy_rbi_session_ids", AsyncMock(return_value=0))
    saved = {n: getattr(database_mod, n) for n in vars(database_mod) if n.endswith("_collection") or n == "mongo_client"}
    try:
        asyncio.run(database_mod.init_mongo())
        assert getattr(database_mod.identity_rule_writes_collection, "name", None) == "identity_rule_writes"
    finally:
        for n, v in saved.items():
            setattr(database_mod, n, v)
    mine = [(keys, kw) for name, keys, kw in calls if name == "identity_rule_writes"]
    assert mine == [([("created_at", 1)], {"expireAfterSeconds": 86_400, "name": "identity_rule_writes_ttl"})]


def test_a_duplicate_key_on_the_marker_is_the_only_landed_answer() -> None:
    """The three outcomes of the fence's insert, straight on the function."""
    rules = _rules()

    class _Writes:
        def __init__(self, outcome):
            self.outcome = outcome
            self.database = SimpleNamespace(client=self)

        async def start_session(self):
            return _Session()

        def with_options(self, **_k):
            return self

        async def insert_one(self, _doc, **_k):
            if isinstance(self.outcome, BaseException):
                raise self.outcome
            if self.outcome == "hang":
                await asyncio.sleep(5)
            return SimpleNamespace(inserted_id="x")

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_e):
            return False

    async def fence(outcome):
        return await rules._fence(_Writes(outcome), "w-1")

    orig = rules.FENCE_TIMEOUT_SECONDS
    try:
        rules.FENCE_TIMEOUT_SECONDS = 0.05
        assert asyncio.run(fence(DuplicateKeyError("E11000 (test)"))) == ("landed", None)
        assert asyncio.run(fence("ok")) == ("not_landed", None)
        assert asyncio.run(fence(AutoReconnect("down (test)"))) == ("unknown", "AutoReconnect")
        assert asyncio.run(fence("hang")) == ("unknown", "TimeoutError")
    finally:
        rules.FENCE_TIMEOUT_SECONDS = orig
