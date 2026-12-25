"""W11 slice 4 round 1: the ``identity_rules`` routes (storage and API only; no verdict reads them).

Covered: the stored row and its server fields; the subject check; refused body fields; the expiry window; the
duplicate index; the rev counter and 409 rev_mismatch; PATCH and DELETE; the trail-first guard (trail down,
a failing write, the order of trail rows and Mongo writes, the trail details); store errors (503, nothing
written, no rev bump); host targets (the shared corpus) and the 10,000 "subdomains included" cap; category
ids; the list (filters, cursor, tenant). The security floor (D3) is in ``test_w11_s04_security_floor``, the
roles and tokens (T-R-02) in ``test_w11_s04_identity_rules_roles``, the reader in
``test_w11_s04_identity_rules_reader``.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest
from pymongo.errors import AutoReconnect, ServerSelectionTimeoutError

from sidecar.app import database as database_mod
from sidecar.tests.identity_rules_env import (  # noqa: F401 - api is a fixture
    BASE,
    DAY_MS,
    GROUP,
    PERSON,
    TRAIL_DOWN,
    admin_category,
    api,
    body,
    category,
    host,
    iso,
    now_ms,
    stored_row,
)

CORPUS = Path(__file__).parent / "fixtures" / "identity_rule_hosts.json"
_STARTED_KEYS = {"rule_id", "scope", "subject", "target", "verdict", "expires_at", "reason"}


def _rules():
    return importlib.import_module("sidecar.app.identity.rules")


def _create(api, **kw):
    return api.client.post(BASE, json=body(**kw))


def _detail(r) -> dict:
    d = r.json().get("detail")
    return d if isinstance(d, dict) else {"raw": d}


def _nothing_written(api) -> None:
    assert api.mongo.rules.docs == {}
    assert api.mongo.rev() == 0


# --- the stored row ---------------------------------------------------------------------------------


def test_create_stores_a_manual_active_row_with_the_server_fields(api) -> None:
    exp = now_ms() + 7 * DAY_MS
    r = _create(
        api,
        target=host("Example.COM.", True),
        verdict="allow",
        expires_at=iso(exp),
        reason="Finance needs the supplier portal",
        asked_by="ticket 4521",
    )
    assert r.status_code == 201, r.text
    out = r.json()
    rule = out["rule"]
    assert rule["id"].startswith("ir_") and len(rule["id"]) == 19
    doc = api.mongo.rules.docs[rule["id"]]
    assert doc["tenant_id"] == "global"
    assert doc["scope"] == "person" and doc["subject"] == PERSON
    assert doc["target"] == {"kind": "host", "value": "example.com", "subdomains": True}
    assert doc["verdict"] == "allow" and doc["status"] == "active" and doc["source"] == "manual"
    assert doc["expires_at"] == exp  # storage stays unix ms; the answer is ISO (round 2a)
    assert rule["expires_at"] == iso(exp) and rule["created_at"] == iso(doc["created_at"])
    assert doc["given_by"] == "editor-1" and doc["asked_by"] == "ticket 4521"
    assert doc["ended_by"] is None and doc["end_reason"] is None
    assert isinstance(doc["created_at"], int) and doc["created_at"] == doc["updated_at"]
    assert doc["rev"] == 1 and api.mongo.rev() == 1
    assert rule["rev"] == 1 and rule["source"] == "manual" and rule["status"] == "active"
    assert "tenant_id" not in rule
    # An allow row carries its floor result; this host is clear.
    assert rule["floor"] is None and out["floor_checked"] is True
    # One transaction, with a bounded commit.
    assert len(api.mongo.transactions) == 1 and api.mongo.transactions[0]["max_commit_time_ms"]


def test_the_rev_counter_is_per_tenant_and_moves_on_every_write(api) -> None:
    a = _create(api).json()["rule"]
    b = _create(api, target=host("other.example")).json()["rule"]
    assert (a["rev"], b["rev"]) == (1, 2)
    api.who.tenant = "t2"
    c = _create(api).json()["rule"]
    assert c["rev"] == 1 and api.mongo.rev("t2") == 1 and api.mongo.rev("global") == 2


@pytest.mark.parametrize(
    "raw",
    [
        "{3F2504E0-4F89-11D3-9A0C-0305E82C3301}",
        "3F2504E0-4F89-11D3-9A0C-0305E82C3301",
        " 3f2504e0-4f89-11d3-9a0c-0305e82c3301 ",
    ],
)
def test_the_subject_is_stored_as_the_directory_guid(api, raw: str) -> None:
    r = _create(api, subject=raw)
    assert r.status_code == 201, r.text
    assert api.mongo.rules.docs[r.json()["rule"]["id"]]["subject"] == PERSON


@pytest.mark.parametrize(
    "raw",
    [
        "alice",
        "CN=Alice,OU=Staff,DC=corp,DC=example",
        "3f2504e04f8911d39a0c0305e82c3301",
        "00000000-0000-0000-0000-000000000000",
        "3f2504e0-4f89-11d3-9a0c-0305e82c330",
        "{3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    ],
)
def test_a_subject_that_is_not_a_guid_is_refused(api, raw: str) -> None:
    r = _create(api, subject=raw)
    assert r.status_code == 422, r.text
    assert _detail(r).get("code") == "invalid_subject"
    _nothing_written(api)
    assert api.trail.rows == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("source", "import"),
        ("source", "manual"),
        ("status", "draft"),
        ("status", "active"),
        ("_id", "ir_0000000000000001"),
        ("id", "ir_0000000000000001"),
        ("rev", 7),
        ("tenant_id", "other"),
        ("given_by", "someone-else"),
        ("created_at", 1),
        ("ended_by", "x"),
        ("end_reason", "x"),
    ],
)
def test_server_fields_in_the_body_are_refused(api, field: str, value) -> None:
    r = _create(api, **{field: value})
    assert r.status_code == 422, r.text
    assert any(field in (e.get("loc") or []) for e in r.json()["detail"]), r.text
    _nothing_written(api)
    assert api.trail.rows == []


def test_an_unknown_target_field_or_verdict_is_refused(api) -> None:
    assert _create(api, target={"kind": "host", "value": "example.com", "path": "/x"}).status_code == 422
    assert _create(api, target={"kind": "url", "value": "example.com"}).status_code == 422
    assert _create(api, verdict="warn").status_code == 422
    assert _create(api, scope="everyone").status_code == 422
    assert _create(api, target=host("example.com") | {"subdomains": "yes"}).status_code == 422
    _nothing_written(api)


# --- expiry -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "offset_ms,reason",
    [(-1_000, "past"), (0, "past"), (90 * DAY_MS + 60_000, "too_far"), (365 * DAY_MS, "too_far")],
)
def test_an_expiry_in_the_past_or_beyond_90_days_is_refused(api, offset_ms: int, reason: str) -> None:
    r = _create(api, expires_at=iso(now_ms() + offset_ms))
    assert r.status_code == 422, r.text
    d = _detail(r)
    assert d["code"] == "invalid_expiry" and d["reason"] == reason
    if reason == "too_far":
        assert d["max_hours"] == 2160
    _nothing_written(api)
    assert api.trail.rows == []


@pytest.mark.parametrize("value", ["tomorrow", True, 1.5, "1767225600000", 1767225600000])
def test_an_expiry_that_is_not_an_iso_time_is_refused(api, value) -> None:
    r = _create(api, expires_at=value)
    assert r.status_code == 422 and _detail(r)["code"] == "invalid_time"
    _nothing_written(api)


def test_an_expiry_inside_the_window_or_none_is_kept(api) -> None:
    exp = now_ms() + 89 * DAY_MS
    a = _create(api, expires_at=iso(exp))
    b = _create(api, target=host("b.example"), expires_at=None)
    assert a.status_code == b.status_code == 201
    assert a.json()["rule"]["expires_at"] == iso(exp) and b.json()["rule"]["expires_at"] is None
    assert _rules().MAX_EXPIRY_HOURS == 2160


# --- duplicates -------------------------------------------------------------------------------------


def test_a_second_rule_for_the_same_subject_and_target_is_409_and_rolls_back(api) -> None:
    assert _create(api).status_code == 201
    again = _create(api, subject="{3F2504E0-4F89-11D3-9A0C-0305E82C3301}", verdict="monitor")
    assert again.status_code == 409, again.text
    assert _detail(again)["code"] == "duplicate_rule"
    assert len(api.mongo.rules.docs) == 1
    assert api.mongo.rev() == 1  # the bump of the refused write was rolled back
    assert api.trail.states("identity_rule.create") == ["started", "completed", "started", "failed"]


def test_the_unique_key_is_scope_subject_and_the_whole_target(api) -> None:
    assert _create(api).status_code == 201
    assert _create(api, target=host("example.com", True)).status_code == 201
    assert _create(api, scope="group", subject=GROUP).status_code == 201  # W11 M6: a group the index maps
    assert _create(api, subject=GROUP).status_code == 201
    assert _create(api, target=host("www.example.com")).status_code == 201
    assert len(api.mongo.rules.docs) == 5


# --- PATCH and rev ----------------------------------------------------------------------------------


def test_patch_changes_the_fields_and_moves_rev(api) -> None:
    rule = _create(api).json()["rule"]
    exp = now_ms() + 3 * DAY_MS
    r = api.client.patch(
        f"{BASE}/{rule['id']}",
        json={"rev": rule["rev"], "verdict": "monitor", "expires_at": iso(exp), "reason": "watch"},
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["changed"] == ["expires_at", "reason", "verdict"]
    doc = api.mongo.rules.docs[rule["id"]]
    assert (doc["verdict"], doc["expires_at"], doc["reason"], doc["rev"]) == ("monitor", exp, "watch", 2)
    assert iso(doc["created_at"]) == rule["created_at"] and iso(doc["updated_at"]) >= rule["updated_at"]
    assert out["rule"]["expires_at"] == iso(exp)
    assert api.mongo.rev() == 2
    started = [row for row in api.trail.rows if row["action"] == "identity_rule.update"][0]["details"]
    assert started["changed"]["verdict"] == {"from": "block", "to": "monitor"}
    assert set(started["changed"]) == {"verdict", "expires_at", "reason"}
    assert started["changed"]["expires_at"] == {"from": None, "to": iso(exp)}
    assert started["expires_at"] == iso(exp)
    assert _STARTED_KEYS | {"changed", "state"} == set(started)


def test_patch_with_a_stale_rev_is_409_and_changes_nothing(api) -> None:
    rule = _create(api).json()["rule"]
    _create(api, target=host("b.example"))  # the tenant counter is now 2; the rule's rev stays 1
    ok = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"})
    assert ok.status_code == 200 and ok.json()["rule"]["rev"] == 3
    trail_before, rev_before = len(api.trail.rows), api.mongo.rev()
    stale = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "rbi"})
    assert stale.status_code == 409
    assert _detail(stale) == {"code": "rev_mismatch", "rev": 3}
    assert api.mongo.rules.docs[rule["id"]]["verdict"] == "monitor"
    assert len(api.trail.rows) == trail_before and api.mongo.rev() == rev_before


def test_a_write_between_the_read_and_the_transaction_is_409_and_rolled_back(api) -> None:
    rule = _create(api).json()["rule"]

    def concurrent_writer() -> None:  # another console saves the rule first
        api.mongo.rules.docs[rule["id"]]["rev"] = 99

    api.mongo.hooks[("identity_rules", "find_one_and_update")] = concurrent_writer
    r = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"})
    assert r.status_code == 409, r.text
    assert _detail(r) == {"code": "rev_mismatch", "rev": 99}
    assert api.mongo.rules.docs[rule["id"]]["verdict"] == "block"
    assert api.mongo.rev() == 1
    assert api.trail.states("identity_rule.update") == ["started", "failed"]


def test_patch_without_a_change_writes_nothing(api) -> None:
    rule = _create(api).json()["rule"]
    r = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "block", "reason": "test rule"})
    assert r.status_code == 200 and r.json()["changed"] == []
    assert api.mongo.rev() == 1 and api.trail.states("identity_rule.update") == []


@pytest.mark.parametrize(
    "extra",
    [{"scope": "group"}, {"subject": GROUP}, {"source": "import"}, {"status": "inert"}, {"target": None}],
)
def test_patch_cannot_change_scope_subject_or_server_fields(api, extra: dict) -> None:
    rule = _create(api).json()["rule"]
    r = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, **extra})
    assert r.status_code == 422, r.text
    assert api.mongo.rules.docs[rule["id"]]["rev"] == 1 and api.mongo.rev() == 1


def test_patch_of_a_row_that_cannot_be_read_whole_is_409(api) -> None:
    doc = stored_row(1, verdict="warn")
    api.mongo.rules.docs[doc["_id"]] = doc
    r = api.client.patch(f"{BASE}/{doc['_id']}", json={"rev": 1, "verdict": "block"})
    assert r.status_code == 409, r.text
    assert _detail(r)["code"] == "malformed_rule" and _detail(r)["malformed"] == ["bad_verdict"]
    assert api.mongo.rules.docs[doc["_id"]]["verdict"] == "warn" and api.trail.rows == []
    # Deleting it is the way out.
    assert api.client.delete(f"{BASE}/{doc['_id']}").status_code == 200


def test_patch_needs_the_rev(api) -> None:
    rule = _create(api).json()["rule"]
    assert api.client.patch(f"{BASE}/{rule['id']}", json={"verdict": "monitor"}).status_code == 422
    assert api.client.patch(f"{BASE}/{rule['id']}", json={"rev": "1", "verdict": "monitor"}).status_code == 422


def test_patch_and_delete_of_an_unknown_or_other_tenant_rule_are_404_without_a_trail_row(api) -> None:
    rule = _create(api).json()["rule"]
    rows = len(api.trail.rows)
    assert api.client.patch(f"{BASE}/ir_00000000000000ff", json={"rev": 1, "verdict": "allow"}).status_code == 404
    assert api.client.delete(f"{BASE}/ir_00000000000000ff").status_code == 404
    api.who.tenant = "t2"
    assert api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"}).status_code == 404
    assert api.client.delete(f"{BASE}/{rule['id']}").status_code == 404
    assert api.client.get(f"{BASE}/{rule['id']}").status_code == 404
    assert len(api.trail.rows) == rows and rule["id"] in api.mongo.rules.docs


# --- DELETE -----------------------------------------------------------------------------------------


def test_delete_removes_the_row_moves_rev_and_trails_the_reason(api) -> None:
    rule = _create(api).json()["rule"]
    r = api.client.request("DELETE", f"{BASE}/{rule['id']}", json={"reason": "the project ended"})
    assert r.status_code == 200, r.text
    assert r.json() == {"id": rule["id"], "deleted": True, "rev": 2}
    assert api.mongo.rules.docs == {} and api.mongo.rev() == 2
    rows = [row for row in api.trail.rows if row["action"] == "identity_rule.delete"]
    assert [row["details"]["state"] for row in rows] == ["started", "completed"]
    assert rows[0]["details"]["reason"] == "the project ended"
    assert rows[0]["details"]["target"] == {"kind": "host", "value": "example.com", "subdomains": False}


def test_delete_without_a_body_and_with_unknown_fields(api) -> None:
    a = _create(api).json()["rule"]
    b = _create(api, target=host("b.example")).json()["rule"]
    assert api.client.delete(f"{BASE}/{a['id']}").status_code == 200
    assert api.client.request("DELETE", f"{BASE}/{b['id']}", json={"why": "x"}).status_code == 422
    assert list(api.mongo.rules.docs) == [b["id"]]


# --- trail first ------------------------------------------------------------------------------------


def test_trail_down_create_is_503_and_nothing_is_written(api) -> None:
    api.trail.down = True
    r = _create(api)
    assert r.status_code == 503 and r.json()["detail"] == TRAIL_DOWN
    _nothing_written(api)
    assert api.mongo.transactions == []
    assert not [e for e in api.events if e[0] == "mongo"]


def test_trail_down_patch_and_delete_are_503_and_change_nothing(api) -> None:
    rule = _create(api).json()["rule"]
    before = json.dumps(api.mongo.rules.docs, sort_keys=True)
    api.trail.down = True
    p = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"})
    d = api.client.delete(f"{BASE}/{rule['id']}")
    assert p.status_code == d.status_code == 503
    assert p.json()["detail"] == d.json()["detail"] == TRAIL_DOWN
    assert json.dumps(api.mongo.rules.docs, sort_keys=True) == before and api.mongo.rev() == 1
    assert len(api.mongo.transactions) == 1  # the create's only


@pytest.mark.parametrize(
    "where",
    [("identity_rules", "insert_one"), ("identity_rules_rev", "find_one_and_update"), "commit", "start_session"],
)
def test_a_failing_write_is_503_rolled_back_and_trailed_as_failed(api, where) -> None:
    api.mongo.fail[where] = AutoReconnect("mongo down (test)")
    r = _create(api)
    assert r.status_code == 503, r.text
    assert _detail(r)["code"] == "store_unavailable"
    _nothing_written(api)
    assert api.trail.states("identity_rule.create") == ["started", "failed"]


def test_a_failing_patch_leaves_the_row_and_rev(api) -> None:
    rule = _create(api).json()["rule"]
    api.mongo.fail[("identity_rules", "find_one_and_update")] = ServerSelectionTimeoutError("down (test)")
    r = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"})
    assert r.status_code == 503
    assert api.mongo.rules.docs[rule["id"]]["verdict"] == "block" and api.mongo.rev() == 1
    assert api.trail.states("identity_rule.update") == ["started", "failed"]


def test_the_trail_row_comes_before_the_change_and_completes_after_the_commit(api) -> None:
    rule = _create(api).json()["rule"]
    api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "monitor"})
    api.client.delete(f"{BASE}/{rule['id']}")
    for action in ("identity_rule.create", "identity_rule.update", "identity_rule.delete"):
        started = api.events.index(("trail", action, "started"))
        completed = api.events.index(("trail", action, "completed"))
        between = api.events[started + 1 : completed]
        assert between[0] == ("mongo", "txn", "start") and between[-1] == ("mongo", "txn", "commit"), between
        assert [e for e in between if e[0] == "trail"] == []
    first_write = next(i for i, e in enumerate(api.events) if e[0] == "mongo")
    assert api.events[first_write - 1] == ("trail", "identity_rule.create", "started")


def test_the_trail_details_name_the_rule_and_no_person(api) -> None:
    exp = now_ms() + DAY_MS
    rule = _create(api, verdict="monitor", expires_at=iso(exp), asked_by="Alice Martin").json()["rule"]
    started, completed = [row["details"] for row in api.trail.rows]
    assert set(started) == _STARTED_KEYS | {"state"}
    assert started == {
        "rule_id": rule["id"],
        "scope": "person",
        "subject": PERSON,
        "target": {"kind": "host", "value": "example.com", "subdomains": False},
        "verdict": "monitor",
        "expires_at": iso(exp),
        "reason": "test rule",
        "state": "started",
    }
    assert completed["state"] == "completed" and completed["rev"] == 1
    assert "Alice Martin" not in json.dumps(api.trail.rows) and "asked_by" not in started
    assert {row["user_id"] for row in api.trail.rows} == {"editor-1"}


# --- store errors -----------------------------------------------------------------------------------


def test_no_store_is_503_before_the_trail(api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "identity_rules_collection", None)
    for r in (
        _create(api),
        api.client.get(BASE),
        api.client.get(f"{BASE}/ir_0000000000000001"),
        api.client.patch(f"{BASE}/ir_0000000000000001", json={"rev": 1, "verdict": "monitor"}),
        api.client.delete(f"{BASE}/ir_0000000000000001"),
    ):
        assert r.status_code == 503, r.text
        assert _detail(r)["code"] == "store_unavailable"
    assert api.trail.rows == []


def test_a_failing_read_is_503_never_an_empty_list(api) -> None:
    _create(api)
    api.mongo.fail[("identity_rules", "find")] = AutoReconnect("down (test)")
    r = api.client.get(BASE)
    assert r.status_code == 503 and _detail(r)["code"] == "store_unavailable"
    api.mongo.fail[("identity_rules", "find_one")] = AutoReconnect("down (test)")
    rule_id = next(iter(api.mongo.rules.docs))
    assert api.client.get(f"{BASE}/{rule_id}").status_code == 503
    assert api.client.delete(f"{BASE}/{rule_id}").status_code == 503
    assert rule_id in api.mongo.rules.docs


# --- host targets -----------------------------------------------------------------------------------


def _corpus() -> dict:
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def test_the_host_corpus_matches_the_host_rule() -> None:
    corpus = _corpus()
    assert len(corpus["valid"]) >= 15 and len(corpus["invalid"]) >= 12
    rules = _rules()
    for case in corpus["valid"]:
        assert rules.normalize_rule_host(case["in"]) == case["out"], case
    for case in corpus["invalid"]:
        with pytest.raises(rules.InvalidRuleHost):
            rules.normalize_rule_host(case["in"])


def test_every_invalid_corpus_host_is_422_and_every_valid_one_is_stored_normalised(api) -> None:
    corpus = _corpus()
    for case in corpus["invalid"]:
        r = _create(api, target=host(case["in"]))
        assert r.status_code == 422, (case, r.text)
        if r.json().get("detail") and isinstance(r.json()["detail"], dict):
            assert _detail(r)["code"] == "invalid_target", case
    assert api.mongo.rules.docs == {} and api.trail.rows == []
    for case in corpus["valid"]:
        r = _create(api, target=host(case["in"]))
        assert r.status_code in (201, 409), (case, r.text)  # 409: two inputs that normalise alike
        if r.status_code == 201:
            assert r.json()["rule"]["target"]["value"] == case["out"], case
    stored = {d["target"]["value"] for d in api.mongo.rules.docs.values()}
    assert stored == {c["out"] for c in corpus["valid"]}


def _seed_suffixes(api, n: int, tenant: str = "global") -> None:
    for i in range(n):
        doc = stored_row(i, tenant_id=tenant)
        api.mongo.rules.docs[doc["_id"]] = doc


def test_the_10001st_subdomains_host_is_409_and_nothing_is_truncated(api) -> None:
    rules = _rules()
    assert rules.MAX_SCOPED_SUFFIXES == 10_000
    _seed_suffixes(api, 10_000)
    r = _create(api, subject=GROUP, scope="group", target=host("new.example", True))
    assert r.status_code == 409, r.text
    assert _detail(r)["code"] == "scoped_suffix_cap" and _detail(r)["max"] == 10_000
    assert len(api.mongo.rules.docs) == 10_000 and api.mongo.rev() == 0
    assert api.trail.states("identity_rule.create") == ["started", "failed"]
    # A suffix already held adds nothing; an exact host is not a suffix; another tenant has its own cap.
    assert _create(api, scope="group", subject=GROUP, target=host("s5.example", True)).status_code == 201
    assert _create(api, scope="group", subject=GROUP, target=host("new.example", False)).status_code == 201
    api.who.tenant = "t2"
    assert _create(api, target=host("new.example", True)).status_code == 201
    api.who.tenant = "global"
    # A PATCH that widens an exact host into a new suffix is held to the cap too.
    exact = next(d for d in api.mongo.rules.docs.values() if d["target"] == host("new.example", False))
    p = api.client.patch(f"{BASE}/{exact['_id']}", json={"rev": exact["rev"], "target": host("new.example", True)})
    assert p.status_code == 409 and _detail(p)["code"] == "scoped_suffix_cap"


def test_under_the_cap_a_new_suffix_is_kept(api) -> None:
    _seed_suffixes(api, 9_999)
    assert _create(api, target=host("new.example", True)).status_code == 201
    assert _create(api, target=host("newer.example", True)).status_code == 409


# --- category targets -------------------------------------------------------------------------------


@pytest.mark.parametrize("cid", ["gambling", "social_media", "phishing", " Gambling "])
def test_a_known_category_is_kept_without_a_store_read(api, cid: str) -> None:
    api.redis_down()
    r = _create(api, target=category(cid))
    assert r.status_code == 201, r.text
    assert r.json()["rule"]["target"] == {"kind": "category", "value": cid.strip().lower(), "subdomains": False}


def test_an_admin_filled_category_is_kept_and_an_unknown_one_is_422(api) -> None:
    admin_category(api.redis, "supplier_portals")
    assert _create(api, target=category("supplier_portals"), verdict="allow").status_code == 201
    r = _create(api, target=category("not_a_category"))
    assert r.status_code == 422 and _detail(r) == {"code": "unknown_category", "category": "not_a_category"}
    assert len(api.mongo.rules.docs) == 1


def test_an_admin_category_that_cannot_be_checked_is_503(api) -> None:
    api.redis_down()
    r = _create(api, target=category("supplier_portals"))
    assert r.status_code == 503 and _detail(r)["code"] == "category_store_unavailable"
    _nothing_written(api)
    assert api.trail.rows == []


def test_a_category_target_has_no_subdomains(api) -> None:
    r = _create(api, target={"kind": "category", "value": "gambling", "subdomains": True})
    assert r.status_code == 422 and _detail(r)["code"] == "invalid_target"


# --- the list ---------------------------------------------------------------------------------------


def test_list_filters_pages_and_keeps_tenants_apart(api) -> None:
    ids = [
        _create(api, target=host("a.example")).json()["rule"]["id"],
        _create(api, target=host("b.example"), scope="group", subject=GROUP).json()["rule"]["id"],
        _create(api, target=host("c.example")).json()["rule"]["id"],
    ]
    api.who.tenant = "t2"
    _create(api, target=host("a.example"))
    api.who.tenant = "global"
    everything = api.client.get(BASE).json()
    assert [r["id"] for r in everything["rules"]] == sorted(ids) and everything["next_cursor"] is None
    page1 = api.client.get(BASE, params={"limit": 2}).json()
    assert len(page1["rules"]) == 2 and page1["next_cursor"] == page1["rules"][-1]["id"]
    page2 = api.client.get(BASE, params={"limit": 2, "cursor": page1["next_cursor"]}).json()
    assert [r["id"] for r in page1["rules"] + page2["rules"]] == sorted(ids) and page2["next_cursor"] is None
    assert [r["scope"] for r in api.client.get(BASE, params={"scope": "group"}).json()["rules"]] == ["group"]
    by_subject = api.client.get(BASE, params={"subject": "{6B29FC40-CA47-1067-B31D-00DD010662DA}"}).json()
    assert [r["subject"] for r in by_subject["rules"]] == [GROUP]
    by_target = api.client.get(BASE, params={"target": "A.Example."}).json()
    assert [r["target"]["value"] for r in by_target["rules"]] == ["a.example"]
    assert api.client.get(BASE, params={"cursor": "not-a-cursor"}).status_code == 422
    assert api.client.get(BASE, params={"limit": 201}).status_code == 422
    assert api.client.get(BASE, params={"subject": "alice"}).status_code == 422
    one = api.client.get(f"{BASE}/{ids[0]}").json()
    assert one["rule"]["id"] == ids[0] and "floor" not in one["rule"]  # a block row has no floor entry
