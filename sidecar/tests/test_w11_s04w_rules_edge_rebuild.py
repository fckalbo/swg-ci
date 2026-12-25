"""W11 M6, RULINGS (CTO) W11 M6 (1) and the restore check.

(1) A person or group rule write reaches the edge without waiting for the periodic build: after the rev bump commits,
in the same request, s4's write path bumps ``swg:policy_generation`` (the edge's change number) and calls
``schedule_edge_policy_rebuild`` once, without waiting for the build. A write that did not commit schedules none;
the D1 acknowledge (no rev bump) schedules none.

Restore: ``identity_rules_rev`` must never repeat a value. The console restore (``backup_api``) restores Redis policy
keys only and never touches the rules or their counter; the only path that puts the counter back is a whole-database
``mongorestore`` of ``scripts/appliance/run-automated-backup.sh``'s archive (an operator step; no script does it).
The counter's clock floor (``max(rev + 1, now in ms)``, the CTO's option (a)) moves a write after such a restore past
every rev issued before it, while the clock moves forward (``test_w11_s04w_rules_rev_floor.py``).
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
from pymongo.errors import AutoReconnect

from sidecar.app import config as config_mod
from sidecar.app.auth import get_tenant_key
from sidecar.app.edge_policy import hooks
from sidecar.tests.identity_rules_env import BASE, GROUP, api, body, host  # noqa: F401 - api is a fixture
from sidecar.tests.test_w11_s04_store_timeout_fence import (  # noqa: F401 - fast is a fixture
    STORE_TIMEOUT,
    _do,
    _failed_row,
    _seed_rule,
    fast,
)

REPO = Path(__file__).resolve().parents[2]
GEN_KEY = get_tenant_key("swg:policy_generation", tenant_id="global")


@pytest.fixture
def edge(api, monkeypatch: pytest.MonkeyPatch):
    calls: list[str] = []
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "schedule_edge_policy_rebuild", lambda tenant_id="global": calls.append(tenant_id))
    api.rebuilds = calls
    return api


def gen(api) -> int:
    return int(api.redis.kv.get(GEN_KEY) or 0)


def _create(api, **kw):
    return api.client.post(BASE, json=body(**kw))


# --- a write schedules exactly one rebuild ----------------------------------------------------------------


@pytest.mark.parametrize("op", ["create", "update", "delete"])
def test_a_write_schedules_exactly_one_rebuild_after_its_rev_bump(edge, op: str) -> None:
    rule = None if op == "create" else _seed_rule(edge)
    calls_before, gen_before, rev_before = len(edge.rebuilds), gen(edge), edge.mongo.rev()
    r = _do(edge, op, rule)
    assert r.status_code in (200, 201), r.text
    assert edge.mongo.rev() == rev_before + 1
    assert edge.rebuilds[calls_before:] == ["global"]
    assert gen(edge) == gen_before + 1  # the change number the rebuild covers


@pytest.mark.parametrize("op", ["create", "update", "delete"])
def test_a_write_that_landed_after_its_timeout_schedules_one(edge, fast, op: str) -> None:
    rule = None if op == "create" else _seed_rule(edge)
    calls_before = len(edge.rebuilds)
    edge.mongo.delays["after_commit"] = 1.0
    r = _do(edge, op, rule)
    assert r.status_code in (200, 201), r.text
    assert edge.rebuilds[calls_before:] == ["global"]


@pytest.mark.parametrize("where", ["commit", "after_commit"])
@pytest.mark.parametrize("scheduling", ["ok", "raises"])
def test_a_write_the_fence_cannot_place_schedules_one_and_answers_as_before(
    edge, fast, monkeypatch: pytest.MonkeyPatch, where: str, scheduling: str
) -> None:
    """The fence's "unknown" (``rules.py`` ``_transact``): the write may have landed, so one rebuild is scheduled; the
    answer stays the fence's 503 ``store_timeout`` with the failed trail row, and a rebuild that cannot be scheduled
    changes nothing of it."""
    if scheduling == "raises":
        def boom(tenant_id="global"):
            edge.rebuilds.append(tenant_id)
            raise RuntimeError("no loop (test)")

        monkeypatch.setattr(hooks, "schedule_edge_policy_rebuild", boom)
    gen_before = gen(edge)
    edge.mongo.delays[where] = 1.0
    edge.mongo.fail[("identity_rule_writes", "fence")] = AutoReconnect("mongo down (test)")
    r = _create(edge)
    assert r.status_code == 503 and r.json()["detail"] == STORE_TIMEOUT, r.text
    assert _failed_row(edge, "create")["failure"] == {"outcome": "unknown", "error": "AutoReconnect"}
    assert edge.trail.states("identity_rule.create") == ["started", "failed"]
    assert edge.rebuilds == ["global"]
    assert gen(edge) == gen_before + 1


def test_a_group_rule_write_schedules_one_too(edge) -> None:
    assert _create(edge, scope="group", subject=GROUP).status_code == 201
    assert edge.rebuilds == ["global"]


# --- a failed write schedules none ------------------------------------------------------------------------


@pytest.mark.parametrize("case", ["store_down", "duplicate", "refused_body", "trail_down", "rev_mismatch",
                                  "not_found", "timeout_not_landed"])
def test_a_failed_write_schedules_none(edge, fast, case: str) -> None:
    rule = _seed_rule(edge) if case in ("duplicate", "rev_mismatch", "timeout_not_landed") else None
    calls_before, gen_before, rev_before = len(edge.rebuilds), gen(edge), edge.mongo.rev()
    if case == "store_down":
        edge.mongo.fail[("identity_rules", "insert_one")] = AutoReconnect("mongo down (test)")
        r = _create(edge, target=host("other.example"))
    elif case == "duplicate":
        r = _create(edge)
    elif case == "refused_body":
        r = _create(edge, subject="not-a-guid")
    elif case == "trail_down":
        edge.trail.down = True
        r = _create(edge, target=host("other.example"))
    elif case == "rev_mismatch":
        r = edge.client.patch(f"{BASE}/{rule['id']}", json={"rev": rule["rev"] + 5, "verdict": "monitor"})
    elif case == "not_found":
        r = edge.client.request("DELETE", f"{BASE}/ir_0000000000000000", json={"reason": "x"})
    else:
        edge.mongo.delays["commit"] = 1.0
        r = _do(edge, "update", rule)
    assert r.status_code >= 400, r.text
    assert edge.mongo.rev() == rev_before
    assert edge.rebuilds[calls_before:] == []
    assert gen(edge) == gen_before


def test_with_the_edge_off_a_write_schedules_none(api, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(hooks, "schedule_edge_policy_rebuild", lambda tenant_id="global": calls.append(tenant_id))
    assert config_mod.EDGE_POLICY_ENABLED is False  # conftest: no edge in unit tests
    assert _create(api).status_code == 201
    assert calls == []


def test_a_rebuild_that_cannot_be_scheduled_never_fails_the_committed_write(edge, monkeypatch) -> None:
    def boom(tenant_id="global"):
        raise RuntimeError("no loop (test)")

    monkeypatch.setattr(hooks, "schedule_edge_policy_rebuild", boom)
    r = _create(edge)
    assert r.status_code == 201, r.text
    assert edge.trail.states("identity_rule.create") == ["started", "completed"]


# --- restore: the counter never repeats -----------------------------------------------------------------------


def test_the_console_restore_never_touches_the_rules_or_their_counter() -> None:
    """``POST /api/backup/restore`` restores Redis policy keys, flags and the AI policy; nothing of identity_rules."""
    text = (REPO / "sidecar" / "app" / "backup_api.py").read_text(encoding="utf-8")
    assert "identity_rule" not in text


def test_only_the_whole_database_dump_carries_the_counter() -> None:
    """The automated backup dumps the whole database (the counter included); the DR drill restores the audit only."""
    backup = (REPO / "scripts" / "appliance" / "run-automated-backup.sh").read_text(encoding="utf-8")
    drill = (REPO / "scripts" / "appliance" / "pilot-dr-backup-restore-drill.sh").read_text(encoding="utf-8")
    assert 'mongodump --quiet --uri="${MONGO_LOCAL_URI}" --db="${DB}"' in backup
    assert 'mongorestore' in drill and '--nsInclude="${DB}.admin_audit"' in drill


def test_after_a_whole_database_restore_the_next_write_moves_the_rev_past_every_earlier_rev(api) -> None:
    """The clock moves forward (one ms per write here); the counter comes back with the dump."""
    start = 1_766_000_000_000
    api.clock.now = start
    assert _create(api, target=host("a.example")).status_code == 201
    backup = (copy.deepcopy(api.mongo.rules.docs), copy.deepcopy(api.mongo.revs.docs))  # the nightly dump
    assert api.mongo.rev() == start
    for i, name in enumerate(("b.example", "c.example"), start=1):
        api.clock.now = start + i
        assert _create(api, target=host(name)).status_code == 201
    highest = api.mongo.rev()
    assert highest == start + 2  # the edge has published it
    api.mongo.rules.docs, api.mongo.revs.docs = backup  # mongorestore --drop of that dump
    assert api.mongo.rev() == start  # without the floor the next write would be start + 1: a rev already used
    api.clock.now = start + 3
    r = _create(api, target=host("d.example"))
    assert r.status_code == 201, r.text
    assert r.json()["rule"]["rev"] == start + 3 and start + 3 > highest
