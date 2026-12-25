"""W11 slice 4 round 2b: acknowledging a D1 item ("D1 acknowledgement: field names fixed", shapes §6, lead Q5/Q6).

``POST /api/v1/identity/rules/{rule_id}/acknowledge``: admin or superadmin, console session only, through
``guarded_admin_change`` (trail row first; trail down is 503 and nothing changes). One trail row
``identity_rule.more_than_group.acknowledged {rule_id, rule_ids[], count, person_key, self_acknowledged,
acknowledged_after_end}``; ``ack {by, by_name, at, self_acknowledged, acknowledged_after_end}`` on the exception and
on the rule; the inbox row acknowledged with its three ack labels. Idempotent. The bell's ``/inbox/{id}/ack`` on a
rules row is the same action with the same row, and writes no ``notification.acknowledged`` row; ``close`` on a
rules row is 409. The acknowledge writes a receipt and goes through the fence but does not move the tenant rev.
"""

from __future__ import annotations

import asyncio
import importlib

import pytest
from fastapi import HTTPException

from sidecar.app import admin_audit_chain
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.tests.identity_rules_d1_env import api, d1, env  # noqa: F401 - fixtures
from sidecar.tests.identity_rules_env import BASE, DAY_MS, ISO_RE, PERSON, body, iso, now_ms

ACTION = "identity_rule.more_than_group.acknowledged"
BELL = "/admin/notifications/inbox"


def _rules():
    return importlib.import_module("sidecar.app.identity.rules")


def _raise(env, **kw) -> str:
    kw.setdefault("verdict", "allow")
    r = env.client.post(BASE, json=body(**kw))
    assert r.status_code == 201, r.text
    return r.json()["rule"]["id"]


def _as(env, roles: list[str], user: str = "admin-1") -> None:
    env.who.roles, env.who.user = roles, user


def _ack(env, rid: str):
    return env.client.post(f"{BASE}/{rid}/acknowledge")


def _acks(env) -> list[dict]:
    return [r for r in env.trail.rows if r["action"] == ACTION]


@pytest.mark.parametrize("role", ["admin", "superadmin"])
def test_an_admin_acknowledges_once_with_the_fixed_fields(env, role: str) -> None:
    rid = _raise(env)
    _as(env, [role])
    r = _ack(env, rid)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["rule_id"] == rid and out["already"] is False
    ack = out["ack"]
    assert set(ack) == {"by", "by_name", "at", "self_acknowledged", "acknowledged_after_end"}
    assert (ack["by"], ack["by_name"], ack["self_acknowledged"], ack["acknowledged_after_end"]) == (
        "admin-1", "admin-1", False, False
    )
    assert ISO_RE.fullmatch(ack["at"])
    stored = env.exc(rid)["ack"]
    assert isinstance(stored["at"], int) and stored["by"] == "admin-1"
    assert env.mongo.rules.docs[rid]["ack"] == stored
    assert env.client.get(f"{BASE}/{rid}").json()["rule"]["ack"] == ack
    row = env.item(rid)
    assert row["state"] == "acknowledged" and row["acked_by"] == "admin-1" and row.get("acked_at") is not None
    labels = row["labels"]
    assert (labels["acknowledged_by_name"], labels["self_acknowledged"], labels["acknowledged_after_end"]) == (
        "admin-1", False, False
    )
    rows = _acks(env)
    assert [x["details"]["state"] for x in rows] == ["started", "completed"]
    assert rows[0]["details"] == {
        "rule_id": rid,
        "rule_ids": [rid],
        "count": 1,
        "person_key": PERSON,
        "self_acknowledged": False,
        "acknowledged_after_end": False,
        "state": "started",
    }
    assert rows[1]["details"] == {**rows[0]["details"], "state": "completed"}


@pytest.mark.parametrize("role", ["auditor", "policy_editor", "soc_analyst", "helpdesk"])
def test_other_roles_are_refused(env, role: str) -> None:
    rid = _raise(env)
    _as(env, [role])
    assert _ack(env, rid).status_code == 403
    assert env.exc(rid)["ack"] is None and _acks(env) == []


def test_an_api_token_is_refused_even_as_admin(env) -> None:
    rid = _raise(env)
    _as(env, ["admin"], "token:t1")  # api_tokens.is_api_token_identity: a token principal
    for path in (f"{BASE}/{rid}/acknowledge", f"{BELL}/rules.more_than_group:{rid}/ack"):
        r = env.client.post(path)
        assert r.status_code == 403 and r.json()["detail"] == "This action requires an interactive console session"
    assert env.exc(rid)["ack"] is None and _acks(env) == []


def test_trail_down_is_503_and_nothing_changes(env) -> None:
    rid = _raise(env)
    _as(env, ["admin"])
    env.trail.down = True
    r = _ack(env, rid)
    assert r.status_code == 503
    assert env.exc(rid)["ack"] is None and "ack" not in env.mongo.rules.docs[rid] and env.item(rid)["state"] == "open"


def test_a_second_acknowledge_is_already_with_no_new_row(env) -> None:
    rid = _raise(env)
    _as(env, ["admin"])
    first = _ack(env, rid).json()
    _as(env, ["superadmin"], "boss")
    again = _ack(env, rid)
    assert again.status_code == 200 and again.json() == {"rule_id": rid, "already": True, "ack": first["ack"]}
    assert len(_acks(env)) == 2  # started + completed of the first only


def test_self_acknowledgement_is_recorded(env) -> None:
    _as(env, ["admin"], "admin-1")
    rid = _raise(env)  # made by admin-1
    out = _ack(env, rid).json()
    assert out["ack"]["self_acknowledged"] is True
    assert env.item(rid)["labels"]["self_acknowledged"] is True
    assert _acks(env)[0]["details"]["self_acknowledged"] is True


def test_acknowledged_after_a_delete(env) -> None:
    rid = _raise(env)
    env.client.delete(f"{BASE}/{rid}")
    _as(env, ["admin"])
    out = _ack(env, rid).json()
    assert out["ack"]["acknowledged_after_end"] is True
    row = env.item(rid)
    assert row["state"] == "acknowledged" and row["labels"]["acknowledged_after_end"] is True
    assert row["labels"]["ended_unacked"] is False and ISO_RE.fullmatch(row["labels"]["ended_at"])


def test_acknowledged_after_its_end_time_before_the_sweep(env, monkeypatch: pytest.MonkeyPatch) -> None:
    exp = now_ms() + DAY_MS
    rid = _raise(env, expires_at=iso(exp))
    monkeypatch.setattr(_rules(), "_now_ms", lambda: exp + 5)
    _as(env, ["admin"])
    assert _ack(env, rid).json()["ack"]["acknowledged_after_end"] is True


def test_an_acknowledge_moves_the_rev_by_zero_and_still_writes_a_receipt(env) -> None:
    rid = _raise(env)
    assert env.mongo.rev() == 1 and len(env.mongo.receipts()) == 1
    _as(env, ["admin"])
    _ack(env, rid)
    assert env.mongo.rev() == 1 and env.mongo.rules.docs[rid]["rev"] == 1
    receipts = env.mongo.receipts()
    assert len(receipts) == 2
    ack_receipt = next(d for d in receipts if d["op"] == "acknowledge")
    assert ack_receipt["rev"] is None and ack_receipt["rule_id"] == rid
    _as(env, ["policy_editor"], "editor-1")
    env.client.patch(f"{BASE}/{rid}", json={"rev": 1, "reason": "still needed"})
    env.client.delete(f"{BASE}/{rid}")
    assert env.mongo.rev() == 3  # create, update and delete each move it by one


def test_the_rev_keyword_is_on_the_transaction_helper() -> None:
    import inspect

    sig = inspect.signature(_rules()._transact)
    assert sig.parameters["bump_rev"].default is True and sig.parameters["bump_rev"].kind is inspect.Parameter.KEYWORD_ONLY


def test_an_acknowledge_that_landed_before_its_timeout_answers_normally(env, monkeypatch: pytest.MonkeyPatch) -> None:
    rid = _raise(env)
    monkeypatch.setattr(_rules(), "WRITE_TIMEOUT_SECONDS", 0.2)
    env.mongo.delays["after_commit"] = 0.5
    _as(env, ["admin"])
    r = _ack(env, rid)
    assert r.status_code == 200 and r.json()["already"] is False
    assert [x["details"]["state"] for x in _acks(env)] == ["started", "completed"]


def test_an_acknowledge_that_did_not_land_is_503_trailed_not_found_at_check(env, monkeypatch: pytest.MonkeyPatch) -> None:
    rid = _raise(env)
    monkeypatch.setattr(_rules(), "WRITE_TIMEOUT_SECONDS", 0.2)
    env.mongo.delays[("identity_rule_exceptions", "find_one_and_update")] = 1.0
    _as(env, ["admin"])
    r = _ack(env, rid)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "store_unavailable"
    failed = _acks(env)[-1]["details"]
    assert failed["state"] == "failed" and failed["failure"]["outcome"] == "not_found_at_check"
    assert env.exc(rid)["ack"] is None


def test_no_rule_is_404_and_a_rule_without_an_exception_is_409(env) -> None:
    _as(env, ["admin"])
    assert _ack(env, "ir_00000000000000ff").status_code == 404
    _as(env, ["policy_editor"], "editor-1")
    blocked = env.client.post(BASE, json=body(verdict="block")).json()["rule"]["id"]
    _as(env, ["admin"])
    r = _ack(env, blocked)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_acknowledge"
    assert _acks(env) == []


def test_two_acknowledges_at_once_make_one_completed_row(env) -> None:
    rid = _raise(env)
    rules = _rules()
    admins = [Identity(tenant_id="global", user_id=u, claims={}, roles=["admin"]) for u in ("a1", "a2")]

    async def both() -> list:
        return await asyncio.gather(*(rules.acknowledge_more_than_group(rid, request=None, principal=p) for p in admins))

    outs = asyncio.run(both())  # the two calls interleave on one loop, as two requests do
    assert sorted(o["already"] for o in outs) == [False, True]
    assert outs[0]["ack"] == outs[1]["ack"] and outs[0]["ack"]["by"] in ("a1", "a2")
    states = [r["details"]["state"] for r in _acks(env)]
    assert states[:2] == ["started", "started"]  # both were under way before either ended
    assert sorted(states[2:]) == ["completed", "failed"]
    assert env.exc(rid)["ack"]["by"] == outs[0]["ack"]["by"]


# --- the bell ----------------------------------------------------------------------------------------------


@pytest.fixture
def bell_audit(monkeypatch: pytest.MonkeyPatch) -> list:
    """The bell's own ``notification.acknowledged`` writer, as it would write it."""
    rows: list = []

    async def append(_coll, *, meta_coll, user_id, tenant_id, action, details):
        rows.append({"action": action, "details": details})
        return {}

    monkeypatch.setattr(database_mod, "admin_audit_collection", object())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", object())
    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", append)
    return rows


def test_the_bell_ack_on_a_rules_row_is_the_rule_acknowledge(env, bell_audit) -> None:
    rid = _raise(env)
    _as(env, ["admin"])
    r = env.client.post(f"{BELL}/rules.more_than_group:{rid}/ack")
    assert r.status_code == 200 and r.json() == {
        "id": f"rules.more_than_group:{rid}", "state": "acknowledged", "already": False
    }
    assert [x["details"]["state"] for x in _acks(env)] == ["started", "completed"]
    assert bell_audit == []  # no notification.acknowledged row
    assert env.item(rid)["state"] == "acknowledged" and env.exc(rid)["ack"]["by"] == "admin-1"
    again = env.client.post(f"{BELL}/rules.more_than_group:{rid}/ack")
    assert again.json()["already"] is True and len(_acks(env)) == 2


@pytest.mark.parametrize("item_id", ["rules.more_than_group_x:1", "rules.more_than_group", "am:disk", "rules:1"])
def test_any_other_id_takes_the_normal_ack_and_its_row(env, bell_audit, item_id: str) -> None:
    asyncio.run(_open(item_id))
    _as(env, ["admin"])
    r = env.client.post(f"{BELL}/{item_id}/ack")
    assert r.status_code == 200 and r.json() == {"id": item_id, "state": "acknowledged"}
    assert bell_audit == [{"action": "notification.acknowledged", "details": {"id": item_id}}]
    assert _acks(env) == []


def test_the_bell_ack_on_an_import_key_is_404_on_this_branch(env, bell_audit) -> None:
    _as(env, ["admin"])
    assert env.client.post(f"{BELL}/rules.more_than_group.import:imp1/ack").status_code == 404
    assert bell_audit == [] and _acks(env) == []


def test_close_on_a_rules_row_is_409_and_other_rows_close_as_before(env, bell_audit) -> None:
    rid = _raise(env)
    _as(env, ["admin"])
    r = env.client.post(f"{BELL}/rules.more_than_group:{rid}/close", json={"reason": "done"})
    assert r.status_code == 409 and r.json()["detail"] == {"code": "rules_item_not_closable"}
    assert env.item(rid)["state"] == "open"
    asyncio.run(_open("am:disk"))
    ok = env.client.post(f"{BELL}/am:disk/close", json={"reason": "fixed the disk"})
    assert ok.status_code == 200 and ok.json()["state"] == "resolved"


async def _open(key: str) -> None:
    from sidecar.app.notifications import inbox

    await inbox.upsert_firing(key, source="alertmanager", name="HostDiskSpaceCritical", severity="critical")


def test_the_acknowledge_core_refuses_a_token_principal_itself() -> None:
    token = Identity(tenant_id="global", user_id="token:t1", claims={"api_token_id": "t1"}, roles=["admin"])
    with pytest.raises(HTTPException) as exc:
        asyncio.run(_rules().acknowledge_more_than_group("ir_0000000000000001", request=None, principal=token))
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException):
        asyncio.run(d1().acknowledge_from_bell("rules.more_than_group:x", request=None, principal=token))

