"""W2-E F-012: an admin cannot take over a superadmin.

Only a superadmin may reset, delete, demote, lock or change the roles of a superadmin. An admin
manages admin and lower and never grants a role above its own. Every refusal is written to the
audit trail as ``admin.users.refused``.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, as_user, cookie_header, login, parallel, refused_rows, session_env


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    return session_env(
        monkeypatch,
        tmp_path,
        [
            account("root", ["superadmin"]),
            account("root2", ["superadmin"]),
            account("adm1", ["admin"]),
            account("adm2", ["admin"]),
            account("pe1", ["policy_editor"]),
        ],
    )


def _sid(client: TestClient, username: str) -> str:
    st, sid = login(client, username)
    assert st == 200 and sid
    return sid


ADMIN_ON_SUPERADMIN = [
    pytest.param("PUT", "/admin/users/root2/password", {"new_password": "takeover-pass-123"}, "password", id="reset"),
    pytest.param("DELETE", "/admin/users/root2", None, "delete", id="delete"),
    pytest.param("PUT", "/admin/users/root2/roles", {"roles": ["auditor"]}, "roles", id="role_change"),
    pytest.param("PUT", "/admin/users/root2/disabled", {"disabled": True}, "disabled", id="lock"),
]


@pytest.mark.parametrize("method,path,body,operation", ADMIN_ON_SUPERADMIN)
def test_admin_gets_403_on_superadmin(env, method, path, body, operation) -> None:
    _redis, users, audit, _inbox = env
    before = dict(users.docs["root2"])
    with TestClient(app_main.app) as client:
        adm = _sid(client, "adm1")
        r = as_user(client, adm, method, path, json=body) if body is not None else as_user(client, adm, method, path)
    assert r.status_code == 403
    assert users.docs.get("root2") == before, "the superadmin account must be unchanged"
    rows = refused_rows(audit)
    assert rows, "the refusal must be audited as admin.users.refused"
    details = rows[-1].get("details") or {}
    assert details.get("username") == "root2"
    assert details.get("operation") == operation
    assert rows[-1].get("user_id") == "adm1"


def test_superadmin_keeps_its_password_after_admin_attempt(env) -> None:
    """R09: refused with 403 and the superadmin still signs in with its password."""
    with TestClient(app_main.app) as client:
        adm = _sid(client, "adm1")
        r = as_user(client, adm, "PUT", "/admin/users/root2/password", json={"new_password": "takeover-pass-123"})
        assert r.status_code == 403
        assert login(client, "root2")[0] == 200
        assert login(client, "root2", "takeover-pass-123")[0] == 401


@pytest.mark.parametrize("method,path,body,operation", ADMIN_ON_SUPERADMIN)
def test_superadmin_gets_200_on_superadmin(env, method, path, body, operation) -> None:
    _redis, users, audit, _inbox = env
    with TestClient(app_main.app) as client:
        root = _sid(client, "root")
        r = as_user(client, root, method, path, json=body) if body is not None else as_user(client, root, method, path)
    assert r.status_code == 200
    assert not refused_rows(audit)


def test_admin_cannot_grant_superadmin(env) -> None:
    _redis, users, audit, _inbox = env
    with TestClient(app_main.app) as client:
        adm = _sid(client, "adm1")
        r = as_user(client, adm, "PUT", "/admin/users/pe1/roles", json={"roles": ["superadmin"]})
        c = as_user(
            client,
            adm,
            "POST",
            "/admin/users",
            json={"username": "sneaky", "password": "elevated-console-9a", "roles": ["superadmin"]},
        )
    assert r.status_code == 403
    assert c.status_code == 403
    assert users.docs["pe1"]["roles"] == ["policy_editor"]
    assert "sneaky" not in users.docs
    ops = [(row.get("details") or {}).get("operation") for row in refused_rows(audit)]
    assert ops == ["roles", "create"]


def test_admin_manages_admin_and_lower(env) -> None:
    _redis, users, audit, _inbox = env
    with TestClient(app_main.app) as client:
        adm = _sid(client, "adm1")
        assert as_user(client, adm, "PUT", "/admin/users/adm2/password", json={"new_password": "fresh-pass-12345"}).status_code == 200
        assert as_user(client, adm, "PUT", "/admin/users/pe1/roles", json={"roles": ["admin"]}).status_code == 200
        assert as_user(client, adm, "PUT", "/admin/users/adm2/disabled", json={"disabled": True}).status_code == 200
        assert as_user(client, adm, "DELETE", "/admin/users/adm2").status_code == 200
    assert users.docs["pe1"]["roles"] == ["admin"]
    assert "adm2" not in users.docs
    assert not refused_rows(audit)


def test_policy_editor_cannot_manage_users(env) -> None:
    with TestClient(app_main.app) as client:
        pe = _sid(client, "pe1")
        assert as_user(client, pe, "PUT", "/admin/users/adm1/roles", json={"roles": ["auditor"]}).status_code == 403
        assert as_user(client, pe, "PUT", "/admin/users/adm1/password", json={"new_password": "fresh-pass-12345"}).status_code == 403


def test_last_superadmin_cannot_be_demoted_or_locked(env) -> None:
    _redis, users, _audit, _inbox = env
    users.docs.pop("root2")
    with TestClient(app_main.app) as client:
        root = _sid(client, "root")
        assert as_user(client, root, "PUT", "/admin/users/root/roles", json={"roles": ["admin"]}).status_code == 400
        assert as_user(client, root, "PUT", "/admin/users/root/disabled", json={"disabled": True}).status_code == 400
    assert users.docs["root"]["roles"] == ["superadmin"]
    assert not users.docs["root"].get("disabled")


def test_role_change_validates_roles(env) -> None:
    with TestClient(app_main.app) as client:
        root = _sid(client, "root")
        assert as_user(client, root, "PUT", "/admin/users/pe1/roles", json={"roles": []}).status_code in (400, 422)
        assert as_user(client, root, "PUT", "/admin/users/pe1/roles", json={"roles": ["viewer"]}).status_code == 400
        assert as_user(client, root, "PUT", "/admin/users/nobody/roles", json={"roles": ["auditor"]}).status_code == 404


# --- Fix round 1, review P2-1: the last enabled superadmin survives parallel requests --------


def _put(client: TestClient, sid: str, path: str, body: dict):
    return lambda: client.put(path, json=body, headers=cookie_header(sid)).status_code


def _delete(client: TestClient, sid: str, path: str):
    return lambda: client.delete(path, headers=cookie_header(sid)).status_code


@pytest.fixture
def two_superadmins(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    env = session_env(
        monkeypatch,
        tmp_path,
        [account("root", ["superadmin"]), account("root2", ["superadmin"]), account("adm1", ["admin"]), account("adm2", ["admin"])],
    )
    return env


def _signed_in(client: TestClient, *names: str) -> list[str]:
    sids = [_sid(client, n) for n in names]
    for sid in sids:  # warm the per-request account cache, as a browser already in use has
        assert client.get("/admin/auth-check", headers=cookie_header(sid)).status_code == 200
    return sids


def test_parallel_mutual_lock_leaves_one_superadmin(two_superadmins) -> None:
    users, audit = two_superadmins[1], two_superadmins[2]
    users.latency = 0.01  # Motor round-trip
    with TestClient(app_main.app) as client:
        root, root2 = _signed_in(client, "root", "root2")
        codes = parallel(
            [
                _put(client, root, "/admin/users/root2/disabled", {"disabled": True}),
                _put(client, root2, "/admin/users/root/disabled", {"disabled": True}),
            ]
        )
    assert sorted(codes) == [200, 400]
    assert len(users.enabled_superadmins()) == 1
    assert [r["details"]["reason"] for r in refused_rows(audit)] == ["last_superadmin"]


def test_one_superadmin_sending_two_requests_keeps_a_superadmin(two_superadmins) -> None:
    """Lock the other superadmin and demote yourself, in parallel."""
    users = two_superadmins[1]
    users.latency = 0.01
    with TestClient(app_main.app) as client:
        (root,) = _signed_in(client, "root")
        codes = parallel(
            [
                _put(client, root, "/admin/users/root2/disabled", {"disabled": True}),
                _put(client, root, "/admin/users/root/roles", {"roles": ["admin"]}),
            ]
        )
    assert sorted(codes) == [200, 400]
    assert len(users.enabled_superadmins()) == 1


def test_parallel_mutual_delete_leaves_one_superadmin(two_superadmins) -> None:
    users = two_superadmins[1]
    users.latency = 0.01
    with TestClient(app_main.app) as client:
        root, root2 = _signed_in(client, "root", "root2")
        codes = parallel(
            [_delete(client, root, "/admin/users/root2"), _delete(client, root2, "/admin/users/root")]
        )
    assert sorted(codes) == [200, 400]
    assert len(users.enabled_superadmins()) == 1


def test_parallel_demote_and_lock_leaves_one_superadmin(two_superadmins) -> None:
    users = two_superadmins[1]
    users.latency = 0.01
    with TestClient(app_main.app) as client:
        root, root2 = _signed_in(client, "root", "root2")
        codes = parallel(
            [
                _put(client, root, "/admin/users/root2/roles", {"roles": ["auditor"]}),
                _put(client, root2, "/admin/users/root/disabled", {"disabled": True}),
            ]
        )
    assert sorted(codes) == [200, 400]
    assert len(users.enabled_superadmins()) == 1


def test_write_lands_only_on_the_roles_the_guard_saw(two_superadmins) -> None:
    """An admin's reset must not land on an account a superadmin promoted after the guard read it."""
    users = two_superadmins[1]
    before = users.docs["adm2"]["password_hash"]
    with TestClient(app_main.app) as client:
        (adm,) = _signed_in(client, "adm1")

        def _promote_after_read(name):
            if name == "adm2":
                users.docs["adm2"]["roles"] = ["superadmin"]
                users.after_find = None

        users.after_find = _promote_after_read
        r = client.put("/admin/users/adm2/password", json={"new_password": "fresh-pass-12345"}, headers=cookie_header(adm))
    assert r.status_code == 409
    assert users.docs["adm2"]["password_hash"] == before


def test_self_lock_and_last_superadmin_refusals_are_audited(two_superadmins) -> None:
    """Review P4-2: the 400 refusals are in the audit trail too."""
    users, audit = two_superadmins[1], two_superadmins[2]
    users.docs.pop("root2")
    with TestClient(app_main.app) as client:
        (root,) = _signed_in(client, "root")
        assert client.put("/admin/users/root/disabled", json={"disabled": True}, headers=cookie_header(root)).status_code == 400
        assert client.put("/admin/users/root/roles", json={"roles": ["admin"]}, headers=cookie_header(root)).status_code == 400
    reasons = [r["details"]["reason"] for r in refused_rows(audit)]
    assert reasons == ["self", "last_superadmin"]


def test_superadmin_can_end_an_operators_sessions(two_superadmins) -> None:
    """Review P2-3 follow-up: a superadmin cuts an operator (local or SSO subject) off at once."""
    with TestClient(app_main.app) as client:
        root, adm = _signed_in(client, "root", "adm1")
        assert client.delete("/admin/users/adm1/sessions", headers=cookie_header(adm)).status_code == 403
        r = client.delete("/admin/users/adm1/sessions", headers=cookie_header(root))
        assert r.status_code == 200
        assert client.get("/admin/auth-check", headers=cookie_header(adm)).status_code == 401
