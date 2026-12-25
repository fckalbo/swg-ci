"""W11 s4 round 2b, FINDING W11-PREFS-TOKEN-ROLES (P2): only a console session records the roles behind rules mail.

``PUT /admin/notifications/preferences`` writes ``console_roles`` and ``console_roles_at`` (CTO 2b Q4 (b)) for a
console session only. An API token's save records nothing, so a token's roles never feed the rules mail check
(``preferences.recorded_roles``). W8's three pins, plus the fail-closed reading of ``save_prefs``:

1. a token PUT on a fresh row leaves both fields absent;
2. a token PUT after an interactive save leaves them unchanged, not cleared;
3. a PUT body's ``console_roles`` / ``console_roles_at`` are never stored, from a token or a session;
4. after a token PUT on a fresh row, ``rules`` is saved off and locked (``save_prefs`` normalizes with ``()``).

Token shapes: the one ``api_tokens.resolve_api_token`` builds (``token:<id>``, ``api_token_id`` claim), and the two
halves ``is_api_token_identity`` reads on their own (the ``token:`` id, the claim on any id).
"""

from __future__ import annotations

from datetime import datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app.notifications import preferences
from sidecar.tests.test_directory_reconcile import ad  # noqa: F401 (fixture used by test_w8c_bell)
from sidecar.tests.test_w8c_bell import db  # noqa: F401 (fixture: the in-memory Mongo)

PREFS = "/admin/notifications/preferences"
OFF = {"frequency": "off", "channels": [], "locked": True}
TOKENS = {
    "resolved": ("token:t1", {"api_token_id": "t1", "api_token_name": "ci", "token_owner": "ana"}),
    "id-only": ("token:t1", {}),
    "claim-only": ("svc", {"api_token_id": "t1"}),
}


@pytest.fixture(autouse=True)
def fresh_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(preferences, "_roles_memo", {}, raising=False)
    monkeypatch.setattr(preferences, "_roles_backoff_until", 0.0, raising=False)


def _client(roles: list[str], user: str, claims: dict | None = None) -> TestClient:
    from sidecar.app.notifications import routes

    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id=user, claims=dict(claims or {}), roles=list(roles)
    )
    return TestClient(app)


def _row(db, uid: str) -> dict:
    row = db["notification_prefs"].by_id(uid)
    assert row is not None, uid
    return row


def _put(roles: list[str], user: str, body: dict, claims: dict | None = None):
    with _client(roles, user, claims) as c:
        r = c.put(PREFS, json=body)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("shape", sorted(TOKENS))
def test_1_a_token_put_on_a_fresh_row_records_no_roles(db, shape: str) -> None:
    user, claims = TOKENS[shape]
    _put(["admin"], user, {"categories": {"devices": {"frequency": "weekly"}}}, claims)
    row = _row(db, user)
    assert "console_roles" not in row and "console_roles_at" not in row
    assert row["categories"]["devices"]["frequency"] == "weekly"  # the save itself happened


def test_2_a_token_put_after_an_interactive_save_leaves_the_roles_unchanged(db) -> None:
    _put(["admin"], "ana", {})
    saved = dict(_row(db, "ana"))
    assert saved["console_roles"] == ["admin"] and isinstance(saved["console_roles_at"], datetime)
    # A token that carries the claim on the person's id: neither overwritten nor cleared.
    _put(["superadmin"], "ana", {"categories": {"devices": {"frequency": "weekly"}}}, {"api_token_id": "t1"})
    row = _row(db, "ana")
    assert row["console_roles"] == saved["console_roles"] and row["console_roles_at"] == saved["console_roles_at"]
    assert row["categories"]["devices"]["frequency"] == "weekly"


@pytest.mark.parametrize("who", ["session", *sorted(TOKENS)])
def test_3_roles_in_the_body_are_never_stored(db, who: str) -> None:
    body = {"console_roles": ["superadmin"], "console_roles_at": "2099-01-01T00:00:00Z"}
    if who == "session":
        user, claims = "ana", None
    else:
        user, claims = TOKENS[who]
    _put(["admin"], user, body, claims)
    row = _row(db, user)
    assert row.get("console_roles") != ["superadmin"]
    assert row.get("console_roles_at") != "2099-01-01T00:00:00Z"
    if who == "session":  # only the server writes them: the session's own roles, at the server's time
        assert row["console_roles"] == ["admin"] and isinstance(row["console_roles_at"], datetime)


@pytest.mark.parametrize("shape", sorted(TOKENS))
def test_4_a_token_put_saves_rules_off_and_locked(db, shape: str) -> None:
    user, claims = TOKENS[shape]
    out = _put(["admin"], user, {"categories": {"rules": {"frequency": "immediate", "channels": ["email"]}}}, claims)
    assert out["categories"]["rules"] == OFF
    assert _row(db, user)["categories"]["rules"] == OFF
    assert preferences.recorded_roles(_row(db, user)) == set()  # so rules mail never goes to this row
