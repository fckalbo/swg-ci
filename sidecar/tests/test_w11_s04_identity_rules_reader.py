"""W11 slice 4 round 1: the fail-closed reader, the indexes, and "nothing changes a verdict".

``read_rules(tenant_id)`` raises ``IdentityRulesUnreadable`` on any store error (never "no rules"). A malformed
row comes back flagged, keeping its host when the host can be read, and is counted in
``swg_identity_rules_malformed_total{reason}`` (a closed set of reasons). A row whose expiry cannot be read is
not active. The indexes are declared by ``database.init_mongo``. No path of /classify reads the rules in this
round: a stored rule leaves the verdict as it was.
"""

from __future__ import annotations

import asyncio
import importlib
import re
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from prometheus_client import REGISTRY
from pymongo.errors import AutoReconnect

from sidecar.app import database as database_mod
from sidecar.tests.identity_rules_env import GROUP, PERSON, api, body, host, stored_row  # noqa: F401
from sidecar.tests.identity_rules_fakes import FakeMongo

APP = Path(__file__).resolve().parents[1] / "app"
REASONS = ("bad_scope", "bad_subject", "bad_target", "bad_verdict", "bad_status", "bad_expiry")
NOW = 1_800_000_000_000


def _rules():
    return importlib.import_module("sidecar.app.identity.rules")


def _count(reason: str) -> float:
    return REGISTRY.get_sample_value("swg_identity_rules_malformed_total", {"reason": reason}) or 0.0


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> FakeMongo:
    mongo = FakeMongo()
    monkeypatch.setattr(database_mod, "identity_rules_collection", mongo.rules, raising=False)
    monkeypatch.setattr(database_mod, "identity_rules_rev_collection", mongo.revs, raising=False)
    monkeypatch.setattr(database_mod, "identity_rule_writes_collection", mongo.writes, raising=False)
    return mongo


def _seed(store: FakeMongo, *docs: dict[str, Any]) -> None:
    for d in docs:
        store.rules.docs[d["_id"]] = d


def _read(tenant: str = "global"):
    return asyncio.run(_rules().read_rules(tenant))


# --- unreadable is never empty ----------------------------------------------------------------------


def test_no_store_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    rules = _rules()
    monkeypatch.setattr(database_mod, "identity_rules_collection", None)
    with pytest.raises(rules.IdentityRulesUnreadable):
        _read()


def test_a_store_error_raises(store: FakeMongo) -> None:
    rules = _rules()
    _seed(store, stored_row(1))
    store.fail[("identity_rules", "find")] = AutoReconnect("down (test)")
    with pytest.raises(rules.IdentityRulesUnreadable):
        _read()


def test_a_store_that_does_not_answer_raises(store: FakeMongo, monkeypatch: pytest.MonkeyPatch) -> None:
    rules = _rules()
    monkeypatch.setattr(rules, "READ_TIMEOUT_SECONDS", 0.05)

    class _Hang:
        async def to_list(self, length=None):
            await asyncio.sleep(5)

    monkeypatch.setattr(store.rules, "find", lambda *_a, **_k: _Hang())
    with pytest.raises(rules.IdentityRulesUnreadable):
        _read()


def test_an_empty_store_is_an_empty_list_and_tenants_are_apart(store: FakeMongo) -> None:
    assert _read() == []
    _seed(store, stored_row(1), stored_row(2, tenant_id="t2"))
    assert [r.rule_id for r in _read()] == ["ir_0000000000000001"]
    assert [r.rule_id for r in _read("t2")] == ["ir_0000000000000002"]


# --- rows -------------------------------------------------------------------------------------------


def test_a_good_row_reads_whole_and_is_active(store: FakeMongo) -> None:
    _seed(store, stored_row(1, verdict="allow", expires_at=NOW + 1000, target=host("a.example", True)))
    (rule,) = _read()
    assert rule.malformed == frozenset()
    assert (rule.scope, rule.subject, rule.verdict, rule.status, rule.source) == (
        "person",
        PERSON,
        "allow",
        "active",
        "manual",
    )
    assert (rule.target_kind, rule.target_value, rule.subdomains, rule.host) == ("host", "a.example", True, "a.example")
    assert rule.rev == 1 and rule.expires_at == NOW + 1000
    assert rule.active_at(NOW) is True
    assert rule.active_at(NOW + 1000) is False  # the end time is exclusive


def test_a_category_row_has_no_host(store: FakeMongo) -> None:
    _seed(store, stored_row(1, target={"kind": "category", "value": "gambling", "subdomains": False}))
    (rule,) = _read()
    assert (rule.target_kind, rule.target_value, rule.host, rule.malformed) == ("category", "gambling", None, frozenset())


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"scope": "everyone"}, "bad_scope"),
        ({"subject": "alice"}, "bad_subject"),
        ({"subject": PERSON.upper()}, "bad_subject"),
        ({"target": {"kind": "url", "value": "a.example", "subdomains": False}}, "bad_target"),
        ({"target": "a.example"}, "bad_target"),
        ({"target": {"kind": "host", "value": "bad host!", "subdomains": False}}, "bad_target"),
        ({"target": {"kind": "host", "value": "A.Example", "subdomains": False}}, "bad_target"),
        ({"target": {"kind": "host", "value": "a.example"}}, "bad_target"),
        ({"target": {"kind": "category", "value": "gambling", "subdomains": True}}, "bad_target"),
        ({"verdict": "warn"}, "bad_verdict"),
        ({"status": "paused"}, "bad_status"),
        ({"expires_at": "2027-01-01"}, "bad_expiry"),
        ({"expires_at": True}, "bad_expiry"),
        ({"expires_at": -5}, "bad_expiry"),
    ],
)
def test_a_malformed_row_is_returned_flagged_counted_and_not_active(store: FakeMongo, change: dict, reason: str) -> None:
    _seed(store, stored_row(1, **change), stored_row(2))
    before = _count(reason)
    rules = _read()
    assert len(rules) == 2  # never dropped
    bad = next(r for r in rules if r.rule_id == "ir_0000000000000001")
    assert reason in bad.malformed
    assert bad.active_at(NOW) is False
    assert _count(reason) == before + 1
    good = next(r for r in rules if r.rule_id == "ir_0000000000000002")
    assert good.malformed == frozenset() and good.active_at(NOW) is True


def test_a_malformed_row_keeps_its_host_when_it_can_be_read(store: FakeMongo) -> None:
    _seed(
        store,
        stored_row(1, verdict="warn", target=host("keep.example", True)),
        stored_row(2, target={"kind": "url", "value": "Keep2.Example", "subdomains": False}),
        stored_row(3, target={"kind": "host", "value": "keep3.example", "subdomains": "yes"}),
        stored_row(4, target={"kind": "host", "value": "Keep4.Example.", "subdomains": False}),
    )
    rules = {r.rule_id: r for r in _read()}
    assert rules["ir_0000000000000001"].host == "keep.example" and rules["ir_0000000000000001"].subdomains is True
    assert rules["ir_0000000000000002"].host == "keep2.example"
    # Subdomains that cannot be read: the wider scope (more names reach the appliance check, never fewer).
    assert rules["ir_0000000000000003"].host == "keep3.example" and rules["ir_0000000000000003"].subdomains is True
    assert rules["ir_0000000000000004"].host == "keep4.example"
    assert all(r.malformed for r in rules.values())


def test_a_row_not_active_or_past_its_end_is_not_active(store: FakeMongo) -> None:
    _seed(store, stored_row(1, status="draft"), stored_row(2, status="inert"), stored_row(3, expires_at=NOW - 1))
    assert [r.active_at(NOW) for r in _read()] == [False, False, False]
    assert all(r.malformed == frozenset() for r in _read())


def test_the_malformed_reasons_are_a_closed_set() -> None:
    rules = _rules()
    assert rules.MALFORMED_REASONS == REASONS
    for reason in REASONS:
        assert REGISTRY.get_sample_value("swg_identity_rules_malformed_total", {"reason": reason}) is not None
    labels = {
        s.labels["reason"]
        for m in REGISTRY.collect()
        if m.name == "swg_identity_rules_malformed"
        for s in m.samples
        if s.name == "swg_identity_rules_malformed_total"
    }
    assert labels == set(REASONS)


# --- indexes ----------------------------------------------------------------------------------------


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


def test_init_mongo_declares_the_identity_rules_indexes(monkeypatch: pytest.MonkeyPatch) -> None:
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
        assert getattr(database_mod.identity_rules_collection, "name", None) == "identity_rules"
        assert getattr(database_mod.identity_rules_rev_collection, "name", None) == "identity_rules_rev"
    finally:
        for n, v in saved.items():
            setattr(database_mod, n, v)
    mine = [(keys, kw) for name, keys, kw in calls if name == "identity_rules"]
    unique = [(keys, kw) for keys, kw in mine if kw.get("unique")]
    assert unique == [
        (
            [
                ("tenant_id", 1),
                ("scope", 1),
                ("subject", 1),
                ("target.kind", 1),
                ("target.value", 1),
                ("target.subdomains", 1),
            ],
            {
                "unique": True,
                "partialFilterExpression": {"target.kind": {"$exists": True}},
                "name": "identity_rules_one_per_target",
            },
        )
    ]
    plain = [keys for keys, kw in mine if not kw.get("unique")]
    assert [("tenant_id", 1), ("target.value", 1)] in plain
    assert [("tenant_id", 1), ("scope", 1), ("subject", 1)] in plain


# --- nothing changes a verdict ----------------------------------------------------------------------


def test_no_decision_path_reads_the_rules() -> None:
    """Only the rule module, the Mongo wiring and the edge scoped-set provider (W11 M6: it scopes hosts, it decides
    nothing) name the collection or the reader; no decision path reads the rules before slice 6. The edge builder
    (W11 M6, the edge:build_skipped record) reads the rule counter only, never the rules."""
    assert (APP / "identity" / "rules.py").is_file()
    pattern = re.compile(r"identity_rules_collection|identity_rules_rev_collection|read_rules\b|identity\.rules\b|identity import rules")
    users = sorted(
        str(p.relative_to(APP))
        for p in APP.rglob("*.py")
        if pattern.search(p.read_text(encoding="utf-8", errors="replace"))
    )
    assert users == [
        "database.py",
        "edge_policy/scoped_set.py",
        "edge_policy/snapshot_builder.py",
        "identity/rules.py",
        "main.py",
    ], users
    builder = (APP / "edge_policy" / "snapshot_builder.py").read_text(encoding="utf-8")
    assert not re.search(r"identity_rules_collection|identity_rules_rev_collection|read_rules\b", builder)
    assert set(re.findall(r"identity_rules\.(\w+)", builder)) == {"read_rules_rev", "IdentityRulesUnreadable"}


@pytest.mark.parametrize("listed,want", [("blocklisted", "block"), ("whitelisted", "allow")])
def test_a_stored_rule_leaves_the_classify_verdict(
    api, jwt_key_paths, monkeypatch: pytest.MonkeyPatch, listed: str, want: str
) -> None:
    from sidecar.app import auth as auth_mod
    from sidecar.app import classifier
    from sidecar.app import main as app_main
    from sidecar.tests import test_classify_branches as cb

    site = "bad.example" if listed == "blocklisted" else "good.example"
    # The opposite rule for the person who browses: it must not apply this round.
    opposite = "allow" if want == "block" else "block"
    r = api.client.post("/api/v1/identity/rules", json=body(target=host(site), verdict=opposite))
    assert r.status_code == 201, r.text
    api.mongo.rules.reads = 0

    async def _person(_request=None):
        return auth_mod.Identity(tenant_id="global", user_id=PERSON, claims={"object_guid": PERSON}, roles=[])

    cb._mock_off_network_ml(monkeypatch)
    cb._mock_policy_batch(monkeypatch, **{listed: True})
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _person
    try:
        out = api.client.post("/classify", json={"url": f"https://{site}/", "method": "GET"})
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    assert out.status_code == 200, out.text
    assert out.json()["verdict"] == want
    assert api.mongo.rules.reads == 0
