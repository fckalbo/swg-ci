"""W11 slice 4 round 1, T-R-02: who may read and write person and group web rules.

Writes (POST, PATCH, DELETE): the ``policy_editor`` gate (policy_editor, admin, superadmin), console session
only: a console API token is refused with 403 "interactive" whatever its role, before the token is looked up
(``api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES``). Reads (GET list and one): the ``auditor`` gate (auditor,
policy_editor, admin, superadmin), tokens allowed. Real JWTs and real tokens through ``admin_identity``; the
trail is the real chain on the in-memory audit collection (``session_env``).

Round 2b: the D1 acknowledge (``POST .../{rule_id}/acknowledge``) is the ``admin`` gate (admin, superadmin),
console session only, the same exact-entry way.
"""

from __future__ import annotations

import copy

import pytest
from fastapi.testclient import TestClient

from sidecar.app import api_tokens
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import role_table
from sidecar.app.auth import CONSOLE_ROLES
from sidecar.tests.identity_rules_env import BASE, body, host, reset_breaker, set_rev_clock, stored_row
from sidecar.tests.identity_rules_fakes import FakeMongo
from sidecar.tests.test_w11_a35_role_table import TOKEN_ROLES, walk_env  # noqa: F401 - walk_env is a fixture

INTERACTIVE = "This action requires an interactive console session"
WRITERS = {"policy_editor", "admin", "superadmin"}
READERS = {"auditor", "policy_editor", "admin", "superadmin"}
WRITES = {
    ("POST", "/api/v1/identity/rules"),
    ("PATCH", "/api/v1/identity/rules/{rule_id}"),
    ("DELETE", "/api/v1/identity/rules/{rule_id}"),
}
READS = {("GET", "/api/v1/identity/rules"), ("GET", "/api/v1/identity/rules/{rule_id}")}
ACK = ("POST", "/api/v1/identity/rules/{rule_id}/acknowledge")
ACKERS = {"admin", "superadmin"}


@pytest.fixture
def roles_env(walk_env, monkeypatch: pytest.MonkeyPatch):
    reset_breaker(monkeypatch)
    mongo = FakeMongo()
    monkeypatch.setattr(database_mod, "identity_rules_collection", mongo.rules, raising=False)
    monkeypatch.setattr(database_mod, "identity_rules_rev_collection", mongo.revs, raising=False)
    monkeypatch.setattr(database_mod, "identity_rule_writes_collection", mongo.writes, raising=False)
    monkeypatch.setattr(database_mod, "identity_rule_exceptions_collection", mongo.exceptions, raising=False)
    seed = stored_row(1, target=host("seed.example"))
    mongo.rules.docs[seed["_id"]] = seed
    mongo.revs.docs["global"] = {"_id": "global", "rev": 1}
    set_rev_clock(monkeypatch)  # W11 M6: the rev floor's clock at 0 (plain +1)
    client = TestClient(app_main.app, raise_server_exceptions=False)
    yield client, walk_env, mongo, database_mod.admin_audit_collection
    assert mongo.outside_writes == []


def _write_calls(i: int) -> list[tuple[str, str, dict]]:
    return [
        ("POST", BASE, {"json": body(target=host(f"w{i}.example"))}),
        ("PATCH", f"{BASE}/ir_0000000000000001", {"json": {"rev": 1, "verdict": "monitor"}}),
        ("DELETE", f"{BASE}/ir_0000000000000001", {}),
    ]


def test_the_role_table_rows_of_the_rule_routes() -> None:
    rows = {(r["method"], r["path"]): r for r in role_table.build_table(app_main.app)["rows"]}
    for key in WRITES:
        assert rows[key]["kind"] == role_table.KIND_CONSOLE, key
        assert rows[key]["gate"] == "policy_editor", key
        assert rows[key]["tokens"] == role_table.TOKENS_REFUSED, key
    for key in READS:
        assert rows[key]["gate"] == "auditor", key
        assert rows[key]["tokens"] == role_table.TOKENS_ALLOWED, key
    assert rows[ACK]["kind"] == role_table.KIND_CONSOLE
    assert rows[ACK]["gate"] == "admin" and rows[ACK]["tokens"] == role_table.TOKENS_REFUSED
    assert {k for k in rows if k[1].startswith(BASE)} == WRITES | READS | {ACK}


def test_the_writes_are_exact_interactive_only_entries_and_the_reads_are_not() -> None:
    assert WRITES | {ACK} <= api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES
    for method, template in WRITES | {ACK}:
        path = template.replace("{rule_id}", "ir_0000000000000001")
        assert api_tokens.route_requires_interactive_session(method, path), (method, path)
        assert not api_tokens.path_requires_interactive_session(path)
    for method, template in READS:
        path = template.replace("{rule_id}", "ir_0000000000000001")
        assert not api_tokens.route_requires_interactive_session(method, path), (method, path)


@pytest.mark.parametrize("role", sorted(CONSOLE_ROLES))
def test_console_writes_follow_the_policy_editor_gate(roles_env, role: str) -> None:
    client, creds, mongo, audit = roles_env
    hdr = creds[f"console:{role}"]
    statuses = []
    for method, path, kw in _write_calls(0):
        r = client.request(method, path, headers=hdr, **kw)
        statuses.append(r.status_code)
        if role not in WRITERS:
            assert r.json().get("detail") == "Insufficient permissions", (method, r.text)
    if role in WRITERS:
        assert statuses == [201, 200, 200], statuses
        actions = [(row["action"], row["details"]["state"]) for row in audit.rows if row["action"].startswith("identity_rule.")]
        assert actions == [
            ("identity_rule.create", "started"),
            ("identity_rule.create", "completed"),
            ("identity_rule.update", "started"),
            ("identity_rule.update", "completed"),
            ("identity_rule.delete", "started"),
            ("identity_rule.delete", "completed"),
        ]
        assert all(row.get("entry_hash") for row in audit.rows if row["action"].startswith("identity_rule."))
    else:
        assert statuses == [403, 403, 403], statuses
        assert list(mongo.rules.docs) == ["ir_0000000000000001"] and mongo.rev() == 1


@pytest.mark.parametrize("role", TOKEN_ROLES)
def test_a_token_is_refused_on_every_write_whatever_its_role(roles_env, role: str) -> None:
    client, creds, mongo, audit = roles_env
    before = (copy.deepcopy(mongo.rules.docs), mongo.rev(), len(audit.rows))
    for method, path, kw in _write_calls(1):
        r = client.request(method, path, headers=creds[f"token:{role}"], **kw)
        assert r.status_code == 403, (method, r.text)
        assert r.json().get("detail") == INTERACTIVE, (method, r.text)
    assert (mongo.rules.docs, mongo.rev(), len(audit.rows)) == before
    assert mongo.transactions == []


@pytest.mark.parametrize("persona", [*(f"console:{r}" for r in sorted(CONSOLE_ROLES)), *(f"token:{r}" for r in TOKEN_ROLES)])
def test_reads_follow_the_auditor_gate_and_admit_tokens(roles_env, persona: str) -> None:
    client, creds, _mongo, _audit = roles_env
    role = persona.split(":", 1)[1]
    for path in (BASE, f"{BASE}/ir_0000000000000001"):
        r = client.get(path, headers=creds[persona])
        if role in READERS:
            assert r.status_code == 200, (persona, path, r.text)
        else:
            assert r.status_code == 403, (persona, path, r.text)


def test_no_credential_is_401_everywhere(roles_env) -> None:
    client, _creds, mongo, _audit = roles_env
    for method, path, kw in [*_write_calls(2), ("GET", BASE, {}), ("GET", f"{BASE}/ir_0000000000000001", {})]:
        assert client.request(method, path, **kw).status_code == 401, (method, path)
    assert mongo.rev() == 1


@pytest.mark.parametrize("role", sorted(CONSOLE_ROLES))
def test_the_acknowledge_follows_the_admin_gate(roles_env, role: str) -> None:
    client, creds, mongo, audit = roles_env
    r = client.post(f"{BASE}/ir_0000000000000001/acknowledge", headers=creds[f"console:{role}"])
    if role in ACKERS:  # the seeded rule is a block: nothing to acknowledge, and no trail row
        assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_acknowledge", r.text
    else:
        assert r.status_code == 403 and r.json().get("detail") == "Insufficient permissions", r.text
    assert not [row for row in audit.rows if row["action"].startswith("identity_rule.")]


@pytest.mark.parametrize("role", TOKEN_ROLES)
def test_a_token_is_refused_on_the_acknowledge_whatever_its_role(roles_env, role: str) -> None:
    client, creds, mongo, audit = roles_env
    r = client.post(f"{BASE}/ir_0000000000000001/acknowledge", headers=creds[f"token:{role}"])
    assert r.status_code == 403 and r.json().get("detail") == INTERACTIVE, r.text
    assert mongo.transactions == [] and mongo.exceptions.docs == {}
