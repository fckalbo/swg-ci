"""W11 slice 4 round 2b: D1, a person given more than their group (shapes §6, CTO Q-D and the 2b rulings).

A person ``allow`` or ``rbi`` rule that no group of the person and nothing admin-made in the everyone layer opens
at least as far raises one bell item, ``rules.more_than_group:{rule_id}``; the rule is kept whatever D1 could
read. The person's groups come through a seam that is unwired on this branch (so the item is raised marked
``groups_unreadable``); tests install a reader to drive the readable cases. The exception document
(``identity_rule_exceptions``) is written in the rule write's own transaction and keeps the item after the rule is
gone; the bell row is projected after the commit, and the sweep shows what an inbox outage left pending.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect

import pytest
from pymongo.errors import AutoReconnect

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.identity_rules_d1_env import (  # noqa: F401 - env and api are fixtures
    FINANCE,
    GROUP_B,
    GROUP_C,
    SALES,
    api,
    counter,
    d1,
    env,
    readable,
    seam,
)
from sidecar.tests.identity_rules_env import (
    BASE,
    DAY_MS,
    GROUP,
    ISO_RE,
    PERSON,
    DownRedis,
    admin_category,
    category,
    host,
    iso,
    now_ms,
    stored_row,
)

STARTED_KEYS = {"rule_id", "scope", "subject", "target", "verdict", "expires_at", "reason"}
TITLE = "A person was given more than their group"
UNREADABLE = "swg_identity_rules_d1_unreadable_total"
INBOX_FAILED = "swg_identity_rules_d1_inbox_failed_total"


def _rid(r) -> str:
    assert r.status_code == 201, r.text
    return r.json()["rule"]["id"]


def _group_rule(i: int, subject: str = GROUP, **kw) -> dict:
    doc = stored_row(1000 + i, scope="group", subject=subject, target=host("example.com"), verdict="allow")
    doc.update(kw)
    return doc


def _seed(env, *docs: dict) -> None:
    for d in docs:
        env.mongo.rules.docs[d["_id"]] = d


# --- the seam ----------------------------------------------------------------------------------------------


def test_the_seam_is_unwired_until_the_app_start_installs_the_adapter() -> None:
    out = asyncio.run(seam().read("global", PERSON))
    assert (out.readable, out.reason, out.person_name, out.groups, out.allow_groups) == (
        False, "not_wired", None, (), frozenset()
    )


def test_a_reader_that_fails_is_slow_or_answers_non_guids_is_unreadable(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = seam()
    monkeypatch.setattr(pg, "_reader", pg._reader)
    monkeypatch.setattr(pg, "READ_TIMEOUT_SECONDS", 0.05)

    async def boom(_t, _g):
        raise RuntimeError("directory down (test)")

    async def slow(_t, _g):
        await asyncio.sleep(1)

    async def sid(_t, _g):
        return pg.PersonGroups(readable=True, reason="ok", groups=(("S-1-5-21-1-2-3-1104", "Finance"),))

    for reader, reason in ((boom, "error:RuntimeError"), (slow, "timeout"), (sid, "error:BadGroupId")):
        pg.set_reader(reader)
        out = asyncio.run(pg.read("global", PERSON))
        assert (out.readable, out.reason) == (False, reason)


def test_an_injected_reader_passes_the_groups_through_as_guids(monkeypatch: pytest.MonkeyPatch) -> None:
    pg = seam()
    monkeypatch.setattr(pg, "_reader", pg._reader)
    pg.set_reader(readable([("{" + GROUP.upper() + "}", "Finance")], allow=[GROUP.upper()], name="Ana Diaz"))
    out = asyncio.run(pg.read("global", PERSON))
    assert out.readable and out.person_name == "Ana Diaz"
    assert out.groups == ((GROUP, "Finance"),) and out.allow_groups == frozenset({GROUP})
    pg.set_reader(None)
    assert asyncio.run(pg.read("global", PERSON)).reason == "not_wired"


# --- raised, groups readable -------------------------------------------------------------------------------


def test_a_person_allow_with_no_cover_raises_one_item_of_the_fixed_shape(env) -> None:
    env.groups(readable([SALES, FINANCE], allow=[]))
    rid = _rid(env.create())
    row = env.item(rid)
    assert row is not None and len(env.inbox.docs) == 1
    assert row["_id"] == f"rules.more_than_group:{rid}"
    assert (row["source"], row["name"], row["category"], row["severity"], row["state"]) == (
        "identity_rules", "rules.more_than_group", "rules", "warning", "open"
    )
    assert "link" not in row and row["title"] == TITLE and row["count"] == 1
    assert row["labels"] == {
        "rule_id": rid,
        "person_key": PERSON,
        "person": None,
        "group_ref": GROUP,
        "group": "Finance",
        "groups_more": 1,
        "groups_unreadable": False,
        "given_by": "editor-1",
        "given_by_name": "editor-1",
        "target_kind": "host",
        "target": "example.com",
        "verdict": "allow",
        "until": None,
        "rule_source": "rule",
        "ended_unacked": False,
        "ended_at": None,
    }
    doc = env.exc(rid)
    assert doc["generation"] == 1 and doc["ack"] is None and doc["ended_at"] is None and doc["inbox_pending"] is False
    assert doc["groups"] == [{"ref": GROUP, "name": "Finance"}, {"ref": GROUP_B, "name": "Sales"}]
    started, completed = env.trail_rows("identity_rule.create", "started")[0], env.trail_rows(
        "identity_rule.create", "completed"
    )[0]
    assert set(started) == STARTED_KEYS | {"state"}  # the started row is unchanged
    assert completed == {
        **{k: v for k, v in started.items() if k != "state"},
        "rev": 1,
        "more_than_group": True,
        "groups": [{"ref": GROUP, "name": "Finance"}, {"ref": GROUP_B, "name": "Sales"}],
        "groups_unreadable": False,
        "state": "completed",
    }
    assert "Ana" not in str(env.trail.rows)


def test_an_until_label_is_iso_and_no_groups_is_null_null_zero(env) -> None:
    env.groups(readable([], allow=[]))
    exp = now_ms() + 3 * DAY_MS
    rid = _rid(env.create(verdict="rbi", expires_at=iso(exp)))
    labels = env.item(rid)["labels"]
    assert (labels["group_ref"], labels["group"], labels["groups_more"]) == (None, None, 0)
    assert labels["verdict"] == "rbi" and labels["until"] == iso(exp) and ISO_RE.fullmatch(labels["until"])


def test_a_category_target_raises_on_the_group_check_alone(env) -> None:
    env.groups(readable([FINANCE], allow=[]))
    admin_category(env.redis, "supplier_portals")
    rid = _rid(env.create(target=category("supplier_portals")))
    labels = env.item(rid)["labels"]
    assert (labels["target_kind"], labels["target"]) == ("category", "supplier_portals")
    assert env.wl_calls == [] and env.ov_calls == []  # categories have no everyone allow: not read


# --- group cover ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "person,group,covered",
    [
        ({"verdict": "allow"}, {"verdict": "allow"}, True),
        ({"verdict": "rbi"}, {"verdict": "allow"}, True),
        ({"verdict": "rbi"}, {"verdict": "rbi"}, True),  # lead Q1: rbi covers rbi
        ({"verdict": "allow"}, {"verdict": "rbi"}, False),
        ({"verdict": "allow"}, {"verdict": "block"}, False),
        ({"verdict": "allow"}, {"verdict": "monitor"}, False),
        ({"target": host("example.com", True)}, {}, False),  # the group must include subdomains too
        ({"target": host("example.com", True)}, {"target": host("example.com", True)}, True),
        ({}, {"target": host("example.com", True)}, True),
        ({}, {"target": host("other.example")}, False),
        ({}, {"target": host("com", True)}, False),  # a parent suffix does not count
        ({"_days": 5}, {"_days": 3}, False),  # the group ends first
        ({}, {"_days": 3}, False),  # the person has no end, the group has one
        ({"_days": 5}, {"_days": 5}, True),
        ({"_days": 5}, {"_days": 9}, True),
        ({"_days": 5}, {}, True),
        ({}, {"status": "draft"}, False),
        ({}, {"status": "inert"}, False),
        ({}, {"_expired": True}, False),
        ({}, {"verdict": "warn"}, False),  # malformed
    ],
)
def test_a_group_rule_covers_only_when_it_opens_at_least_as_far(env, person: dict, group: dict, covered: bool) -> None:
    env.groups(readable([FINANCE]))
    base = now_ms()
    g = dict(group)
    if g.pop("_days", None) is not None:
        g["expires_at"] = base + group["_days"] * DAY_MS
    if g.pop("_expired", None):
        g["expires_at"] = base - 1000
    _seed(env, _group_rule(1, **g))
    p = dict(person)
    if p.pop("_days", None) is not None:
        p["expires_at"] = iso(base + person["_days"] * DAY_MS)
    rid = _rid(env.create(**p))
    assert (env.item(rid) is None) is covered
    completed = env.trail_rows("identity_rule.create", "completed")[0]
    assert completed["more_than_group"] is (not covered)
    assert (env.exc(rid) is None) is covered


def test_a_group_the_person_is_in_but_may_not_rest_an_allow_on_does_not_cover(env) -> None:
    # s3: a truncated, stale or disabled group is in ``groups`` but not in ``allow_groups``.
    env.groups(readable([FINANCE, SALES], allow=[GROUP_B]))
    _seed(env, _group_rule(1, subject=GROUP), _group_rule(2, subject=GROUP_C))
    rid = _rid(env.create())
    assert env.item(rid) is not None
    env.mongo.rules.docs.clear()
    env.inbox.docs.clear()
    _seed(env, _group_rule(3, subject=GROUP_B))
    assert env.item(_rid(env.create())) is None


def test_another_tenants_group_rule_does_not_cover(env) -> None:
    env.groups(readable([FINANCE]))
    _seed(env, _group_rule(1, tenant_id="t2"))
    assert env.item(_rid(env.create())) is not None


# --- everyone cover (CTO Q2: admin-made only) ------------------------------------------------------------


def test_an_admin_made_allow_list_entry_covers(env) -> None:
    env.groups(readable([FINANCE], allow=[]))
    env.listed.add("example.com")
    env.manual("example.com")
    rid = _rid(env.create())
    assert env.item(rid) is None and env.exc(rid) is None
    assert env.trail_rows("identity_rule.create", "completed")[0]["more_than_group"] is False


def test_a_www_sibling_marked_manual_covers(env) -> None:
    env.listed.add("example.com")
    env.manual("www.example.com")  # the admin typed the www name; the list answers for the host
    assert env.item(_rid(env.create())) is None


def test_a_seeded_or_tranco_entry_is_not_cover(env) -> None:
    env.listed.add("example.com")  # on the list, not in swg:whitelist:manual
    rid = _rid(env.create())
    assert env.item(rid) is not None


def test_a_manual_mark_on_an_entry_no_longer_listed_is_not_cover(env) -> None:
    env.manual("example.com")  # expired or removed from the list: is_whitelisted False
    assert env.item(_rid(env.create())) is not None


def test_an_unreadable_manual_set_is_not_cover(env, monkeypatch: pytest.MonkeyPatch) -> None:
    down = DownRedis()
    down.sets = env.redis.sets
    env.listed.add("example.com")
    env.manual("example.com")
    before = counter(UNREADABLE, part="everyone")
    monkeypatch.setattr(database_mod, "redis_client", down)
    # The floor reads Redis too: keep it readable (a clear host) so the save itself is not refused.
    monkeypatch.setattr("sidecar.app.identity.rules.host_floor", _clear_floor)
    rid = _rid(env.create())
    assert env.item(rid) is not None
    assert counter(UNREADABLE, part="everyone") == before + 1


async def _clear_floor(_tenant, _host):
    return None


def test_an_allow_list_behind_an_open_circuit_is_not_cover(env) -> None:
    env.manual("example.com")
    env.listed.add("example.com")
    env.wl_down = True
    assert env.item(_rid(env.create())) is not None


@pytest.mark.parametrize(
    "override,verdict,covered",
    [("allow", "allow", True), ("allow", "rbi", True), ("rbi", "rbi", True), ("rbi", "allow", False),
     ("block", "allow", False), ("block", "rbi", False)],
)
def test_an_override_covers_by_verdict_order(env, override: str, verdict: str, covered: bool) -> None:
    env.overrides["example.com"] = override
    assert (env.item(_rid(env.create(verdict=verdict))) is None) is covered


def test_an_unreadable_override_is_not_cover(env) -> None:
    env.overrides["example.com"] = "allow"
    env.ov_down = True
    assert env.item(_rid(env.create())) is not None


def test_an_everyone_layer_past_its_bound_is_not_cover(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(d1(), "EVERYONE_TIMEOUT_SECONDS", 0.05)
    from sidecar.app.policy import repository

    async def slow(url, *, tenant_id=None):
        await asyncio.sleep(1)
        return "allow"

    monkeypatch.setattr(repository, "get_override", slow)
    env.manual("example.com")
    env.listed.add("example.com")
    before = counter(UNREADABLE, part="everyone")
    assert env.item(_rid(env.create())) is not None
    assert counter(UNREADABLE, part="everyone") == before + 1


def test_a_subdomains_person_rule_has_no_exact_host_cover(env) -> None:
    env.listed.add("example.com")
    env.manual("example.com")
    env.overrides["example.com"] = "allow"
    rid = _rid(env.create(target=host("example.com", True)))
    assert env.item(rid) is not None
    assert env.wl_calls == [] and env.ov_calls == []  # suffix allows and wildcard bases never count either


# --- not D1 -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kw", [{"verdict": "block"}, {"verdict": "monitor"}, {"scope": "group", "subject": GROUP}])
def test_block_monitor_and_group_rules_raise_nothing_and_keep_their_trail_row(env, kw: dict) -> None:
    rid = _rid(env.create(**kw))
    assert env.item(rid) is None and env.exc(rid) is None and env.inbox.docs == []
    completed = env.trail_rows("identity_rule.create", "completed")[0]
    assert "more_than_group" not in completed and "groups" not in completed


# --- fail closed ------------------------------------------------------------------------------------------


def test_groups_not_read_raise_the_item_marked_groups_unreadable_and_keep_the_rule(env) -> None:
    # W11 M6: the app start installs the directory adapter; this person is not in the directory index.
    before = counter(UNREADABLE, part="groups")
    r = env.create()
    rid = _rid(r)
    assert env.mongo.rules.docs[rid]["verdict"] == "allow"
    labels = env.item(rid)["labels"]
    assert labels["groups_unreadable"] is True
    assert (labels["group_ref"], labels["group"], labels["groups_more"]) == (None, None, None)
    doc = env.exc(rid)
    assert doc["groups_unreadable"] is True and doc["groups_reason"] == "not_in_directory" and doc["groups"] == []
    completed = env.trail_rows("identity_rule.create", "completed")[0]
    assert (completed["more_than_group"], completed["groups"], completed["groups_unreadable"]) == (True, [], True)
    assert counter(UNREADABLE, part="groups") == before + 1


def test_unreadable_groups_never_read_the_group_rules(env) -> None:
    _seed(env, _group_rule(1))
    env.mongo.fail[("identity_rules", "find")] = AutoReconnect("must not be read (test)")
    assert env.item(_rid(env.create())) is not None


@pytest.mark.parametrize("reason", ["error:RuntimeError", "timeout"])
def test_a_failing_or_slow_directory_raises_the_item_too(env, monkeypatch: pytest.MonkeyPatch, reason: str) -> None:
    pg = seam()
    monkeypatch.setattr(pg, "READ_TIMEOUT_SECONDS", 0.05)

    async def reader(_t, _g):
        if reason == "timeout":
            await asyncio.sleep(1)
        raise RuntimeError("down (test)")

    env.groups(reader)
    rid = _rid(env.create())
    assert env.item(rid)["labels"]["groups_unreadable"] is True and env.exc(rid)["groups_reason"] == reason


def test_a_group_rule_read_that_fails_is_the_writes_503_with_nothing_written(env) -> None:
    env.groups(readable([FINANCE]))
    env.mongo.fail[("identity_rules", "find")] = AutoReconnect("down (test)")
    r = env.create()
    assert r.status_code == 503 and r.json()["detail"]["code"] == "store_unavailable"
    assert env.mongo.rules.docs == {} and env.mongo.exceptions.docs == {} and env.inbox.docs == []
    assert env.mongo.rev() == 0


def test_no_inbox_keeps_the_rule_and_the_item_pending_until_the_sweep(env, monkeypatch: pytest.MonkeyPatch) -> None:
    saved = database_mod.mongo_collection
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    before = counter(INBOX_FAILED)
    rid = _rid(env.create())
    assert env.exc(rid)["inbox_pending"] is True and counter(INBOX_FAILED) == before + 1
    monkeypatch.setattr(database_mod, "mongo_collection", saved)
    assert env.sweep()["shown"] == 1
    assert env.item(rid)["state"] == "open" and env.exc(rid)["inbox_pending"] is False
    assert env.sweep() == {"ended": 0, "shown": 0, "failed": 0}


def test_an_inbox_that_raises_keeps_the_rule_and_the_item_pending(env) -> None:
    async def down(*_a, **_k):
        raise AutoReconnect("inbox down (test)")

    env.inbox.update_one = down
    rid = _rid(env.create())
    assert env.exc(rid)["inbox_pending"] is True
    del env.inbox.update_one
    env.sweep()
    assert env.item(rid) is not None and env.exc(rid)["inbox_pending"] is False


def test_the_exception_document_is_written_inside_the_rule_transaction(env) -> None:
    _rid(env.create())
    start = env.events.index(("mongo", "txn", "start"))
    commit = env.events.index(("mongo", "txn", "commit"))
    insert = env.events.index(("mongo", "identity_rule_exceptions", "insert_one"))
    assert start < insert < commit
    assert [w for w in env.mongo.outside_writes if w[0] != "identity_rule_exceptions"] == []


def test_a_refused_rule_leaves_no_exception(env) -> None:
    env.groups(readable([FINANCE], allow=[]))
    assert env.create().status_code == 201
    dup = env.create()
    assert dup.status_code == 409
    assert len(env.mongo.exceptions.docs) == 1 and len(env.inbox.docs) == 1


# --- ends --------------------------------------------------------------------------------------------------


def _ended_unacked(env, rid: str) -> None:
    row = env.item(rid)
    assert row["state"] == "open" and row["severity"] == "info"
    assert row["labels"]["ended_unacked"] is True and ISO_RE.fullmatch(row["labels"]["ended_at"])
    assert env.exc(rid)["ended_at"] is not None


def test_a_delete_ends_an_unacknowledged_item(env) -> None:
    rid = _rid(env.create())
    assert env.client.delete(f"{BASE}/{rid}").status_code == 200
    _ended_unacked(env, rid)
    assert rid not in env.mongo.rules.docs


def test_an_update_to_block_ends_an_unacknowledged_item(env) -> None:
    rid = _rid(env.create())
    assert env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "verdict": "block"}).status_code == 200
    _ended_unacked(env, rid)
    assert "more_than_group" not in env.trail_rows("identity_rule.update", "completed")[0]


def test_an_update_after_which_a_group_covers_ends_the_item(env) -> None:
    env.groups(readable([FINANCE]))
    rid = _rid(env.create())
    _seed(env, _group_rule(1))
    assert env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "reason": "now in Finance"}).status_code == 200
    _ended_unacked(env, rid)
    assert env.trail_rows("identity_rule.update", "completed")[0]["more_than_group"] is False


def test_the_sweep_ends_an_expired_unacknowledged_item_at_its_end_time(env) -> None:
    exp = now_ms() + DAY_MS
    rid = _rid(env.create(expires_at=iso(exp)))
    assert env.sweep(now_ms=exp - 1) == {"ended": 0, "shown": 0, "failed": 0}
    assert env.sweep(now_ms=exp + 1) == {"ended": 1, "shown": 1, "failed": 0}
    _ended_unacked(env, rid)
    assert env.exc(rid)["ended_at"] == exp and env.item(rid)["labels"]["ended_at"] == iso(exp)
    assert env.sweep(now_ms=exp + 2) == {"ended": 0, "shown": 0, "failed": 0}  # idempotent


def test_one_failing_row_does_not_stop_the_sweep(env) -> None:
    exp = now_ms() + DAY_MS
    a = _rid(env.create(expires_at=iso(exp)))
    b = _rid(env.create(target=host("other.example"), expires_at=iso(exp)))
    calls = []

    def first_fails() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise AutoReconnect("one row (test)")

    env.mongo.hooks[("identity_rule_exceptions", "update_one")] = first_fails
    out = env.sweep(now_ms=exp + 1)
    assert out["ended"] == 1 and out["failed"] == 1
    env.mongo.hooks.clear()
    env.sweep(now_ms=exp + 2)
    assert env.exc(a)["ended_at"] is not None and env.exc(b)["ended_at"] is not None


def test_the_sweep_is_bounded_per_round(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(d1(), "SWEEP_BATCH", 2)
    exp = now_ms() + DAY_MS
    for i in range(3):
        _rid(env.create(target=host(f"h{i}.example"), expires_at=iso(exp)))
    assert env.sweep(now_ms=exp + 1)["ended"] == 2
    assert env.sweep(now_ms=exp + 1)["ended"] == 1


def _ack(env, rid: str):
    env.who.roles, env.who.user = ["admin"], "admin-1"
    r = env.client.post(f"{BASE}/{rid}/acknowledge")
    env.who.roles, env.who.user = ["policy_editor"], "editor-1"
    assert r.status_code == 200, r.text
    return r


@pytest.mark.parametrize("end", ["delete", "block", "sweep"])
def test_an_acknowledged_item_is_untouched_by_an_end(env, end: str) -> None:
    exp = now_ms() + DAY_MS
    rid = _rid(env.create(expires_at=iso(exp)))
    _ack(env, rid)
    before = dict(env.item(rid))
    if end == "delete":
        env.client.delete(f"{BASE}/{rid}")
    elif end == "block":
        env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "verdict": "block"})
    else:
        env.sweep(now_ms=exp + 1)
    after = env.item(rid)
    assert after["state"] == "acknowledged" and after["severity"] == "warning"
    assert after["labels"] == before["labels"] and after["labels"]["ended_unacked"] is False


# --- re-raise and new exceptions (lead Q3) -------------------------------------------------------------


@pytest.mark.parametrize(
    "first,patch",
    [
        ({"verdict": "rbi"}, {"verdict": "allow"}),
        ({"_days": 3}, {"_days": 9}),
        ({"_days": 3}, {"expires_at": None}),
    ],
)
def test_a_widening_of_an_acknowledged_exception_raises_it_again(env, first: dict, patch: dict) -> None:
    base = now_ms()
    kw = dict(first)
    if kw.pop("_days", None):
        kw["expires_at"] = iso(base + first["_days"] * DAY_MS)
    rid = _rid(env.create(**kw))
    _ack(env, rid)
    assert env.mongo.rules.docs[rid]["ack"]["by"] == "admin-1"
    p = dict(patch)
    if p.pop("_days", None):
        p["expires_at"] = iso(base + patch["_days"] * DAY_MS)
    r = env.client.patch(f"{BASE}/{rid}", json={"rev": 1, **p})
    assert r.status_code == 200, r.text
    row = env.item(rid)
    assert row["state"] == "open" and row["count"] == 2 and "acked_by" not in row
    assert "acknowledged_by_name" not in row["labels"] and "self_acknowledged" not in row["labels"]
    doc = env.exc(rid)
    assert doc["generation"] == 2 and doc["ack"] is None
    archived = env.mongo.exceptions.docs[f"{rid}#1"]
    assert archived["ack"]["by"] == "admin-1" and archived["archived_at"] is not None
    assert env.mongo.rules.docs[rid]["ack"] is None and r.json()["rule"]["ack"] is None


def test_a_widening_of_an_unacknowledged_exception_only_refreshes_its_labels(env) -> None:
    rid = _rid(env.create(verdict="rbi"))
    env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "verdict": "allow"})
    row = env.item(rid)
    assert row["count"] == 1 and row["labels"]["verdict"] == "allow" and env.exc(rid)["generation"] == 1
    assert f"{rid}#1" not in env.mongo.exceptions.docs


def test_a_target_change_is_a_new_exception(env) -> None:
    rid = _rid(env.create())
    r = env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "target": host("other.example")})
    assert r.status_code == 200, r.text
    assert env.exc(rid)["generation"] == 2 and env.exc(rid)["target"] == "other.example"
    assert env.mongo.exceptions.docs[f"{rid}#1"]["target"] == "example.com"
    row = env.item(rid)
    assert row["count"] == 2 and row["labels"]["target"] == "other.example"


def test_a_narrowing_of_an_acknowledged_exception_keeps_the_acknowledgement(env) -> None:
    rid = _rid(env.create())
    _ack(env, rid)
    env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "verdict": "rbi"})
    row = env.item(rid)
    assert row["state"] == "acknowledged" and row["labels"]["verdict"] == "rbi"
    assert row["labels"]["acknowledged_by_name"] == "admin-1" and env.exc(rid)["generation"] == 1


def test_a_rule_back_to_allow_after_an_end_is_a_new_exception(env) -> None:
    rid = _rid(env.create())
    env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "verdict": "block"})
    env.client.patch(f"{BASE}/{rid}", json={"rev": 2, "verdict": "allow"})
    doc = env.exc(rid)
    assert doc["generation"] == 2 and doc["ended_at"] is None
    row = env.item(rid)
    assert row["severity"] == "warning" and row["labels"]["ended_unacked"] is False and row["count"] == 2


# --- the store and the leader task ------------------------------------------------------------------------


def test_init_mongo_declares_the_exception_indexes_without_a_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import AsyncMock, MagicMock

    import motor.motor_asyncio as motor_aio

    from sidecar.tests.test_w11_s04_identity_rules_reader import _IndexDB

    calls: list = []
    client = MagicMock()
    client.admin.command = AsyncMock(return_value={"ok": 1})
    client.__getitem__.return_value = _IndexDB(calls)
    monkeypatch.setattr(motor_aio, "AsyncIOMotorClient", MagicMock(return_value=client))
    monkeypatch.setattr("sidecar.app.rbi.migrations.migrate_legacy_rbi_session_ids", AsyncMock(return_value=0))
    saved = {n: getattr(database_mod, n) for n in vars(database_mod) if n.endswith("_collection") or n == "mongo_client"}
    try:
        asyncio.run(database_mod.init_mongo())
        assert getattr(database_mod.identity_rule_exceptions_collection, "name", None) == "identity_rule_exceptions"
    finally:
        for n, v in saved.items():
            setattr(database_mod, n, v)
    mine = [(keys, kw) for name, keys, kw in calls if name == "identity_rule_exceptions"]
    assert mine == [
        ([("tenant_id", 1), ("groups.ref", 1)], {"name": "identity_rule_exceptions_by_group"}),
        ([("ended_at", 1), ("until", 1)], {"name": "identity_rule_exceptions_due"}),
        ([("inbox_pending", 1)], {"name": "identity_rule_exceptions_pending"}),
    ]


def test_the_sweep_is_a_leader_task_that_stops_with_the_leadership(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "identity_rules_d1_sweep" in app_main._LEADER_BACKGROUND_TASK_NAMES
    src = inspect.getsource(app_main._start_leader_background_workers)
    assert 'name="identity_rules_d1_sweep"' in src and "identity_rules_d1_sweep_task()" in src
    monkeypatch.setattr(database_mod, "background_leader", False)
    asyncio.run(asyncio.wait_for(d1().sweep_task(), timeout=5))


def test_the_sweep_prunes_nothing(env) -> None:
    rid = _rid(env.create())
    env.client.delete(f"{BASE}/{rid}")
    env.sweep(now_ms=now_ms() + 400 * DAY_MS)
    assert rid in env.mongo.exceptions.docs
    assert "delete" not in inspect.getsource(d1().sweep_once).replace("deleted", "")


def test_the_module_does_not_read_the_rule_collection_itself() -> None:
    src = inspect.getsource(importlib.import_module("sidecar.app.identity.more_than_group"))
    assert "identity_rules_collection" not in src and "read_rules" not in src
