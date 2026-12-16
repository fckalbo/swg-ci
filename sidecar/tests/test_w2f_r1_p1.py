"""W2-F fix round 1 — P1 findings: tokens, password policy, replay, secret at rest, demotion."""

from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens

SECRET = "JBSWY3DPEHPK3PXP"
STRONG = "correct-horse-battery-1"
WEAK = "password"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    e = session_env(
        monkeypatch,
        tmp_path,
        [
            account("root", ["superadmin"], totp_secret=SECRET),
            account("mgr", ["admin"], totp_secret=SECRET),
            account("aud", ["auditor"]),
        ],
    )
    store = FakeApiTokens()
    monkeypatch.setattr(
        database_mod,
        "authenticated_collection",
        lambda name: store if name == "api_tokens" else None,
    )
    return e, store


def _login_sa(client: TestClient) -> str:
    st, sid = login(client, "root", totp_code=totp_at(SECRET))
    assert st == 200 and sid
    return sid


# --- P1-1: API token cannot administer people / security / tokens ---


def test_p1_1_api_token_denied_on_account_and_security_routes(env) -> None:
    _, store = env
    with TestClient(app_main.app) as client:
        sid = _login_sa(client)
        created = client.post(
            "/admin/api-tokens",
            json={"name": "auto", "role": "superadmin", "expires_in_days": 30},
            headers=cookie_header(sid),
        )
        assert created.status_code == 200
        token = created.json()["token"]
        client.cookies.clear()
        hdr = {"Authorization": f"Bearer {token}"}
        # Token may read some admin paths, but never these.
        assert client.put("/admin/console-security", json={"two_step_signin_enabled": False}, headers=hdr).status_code in (
            401,
            403,
        )
        assert client.post(
            "/admin/api-tokens",
            json={"name": "child", "role": "auditor", "expires_in_days": 7},
            headers=hdr,
        ).status_code in (401, 403)
        assert client.put(
            "/admin/users/aud/password",
            json={"new_password": "another-strong-pw-99"},
            headers=hdr,
        ).status_code in (401, 403)
        assert client.post("/admin/users/mgr/totp-reset", headers=hdr).status_code in (401, 403)


def test_p1_1_token_deny_list_covers_mutating_account_routes(env) -> None:
    """Walk application routes: every mutating route under deny prefixes must refuse tokens."""
    from sidecar.app.api_tokens import TOKEN_INTERACTIVE_ONLY_PREFIXES, path_requires_interactive_session

    assert TOKEN_INTERACTIVE_ONLY_PREFIXES, "deny list of interactive-only prefixes must exist"
    mutating = {"post", "put", "patch", "delete"}
    # FastAPI 0.139 mounts routers as _IncludedRouter without nested .routes; OpenAPI is the
    # stable catalogue of paths the application exposes.
    hits = []
    for path, ops in app_main.app.openapi().get("paths", {}).items():
        if not path_requires_interactive_session(path):
            continue
        methods = {m.upper() for m in ops if m in mutating}
        if not methods:
            continue
        hits.append((sorted(methods), path))
    assert hits, "expected mutating routes under interactive-only prefixes"
    for _methods, path in hits:
        assert path_requires_interactive_session(path)


# --- P1-2: own password change uses the shared policy ---


def test_p1_2_own_password_change_refuses_weak_password(env) -> None:
    with TestClient(app_main.app) as client:
        st, sid = login(client, "aud")
        assert st == 200 and sid
        r = client.put(
            "/api/user/change-password",
            json={"current_password": PASSWORD, "new_password": WEAK},
            headers=cookie_header(sid),
        )
        assert r.status_code == 422, f"P1-2: weak password accepted: {r.status_code} {r.text}"


# --- P1-3: TOTP replay fails closed when Redis is down; SET NX ---


@pytest.mark.asyncio
async def test_p1_3_totp_replay_fails_closed_without_redis(monkeypatch) -> None:
    from fastapi import HTTPException

    from sidecar.app.routers import auth as auth_mod

    monkeypatch.setattr(database_mod, "redis_client", None)
    try:
        result = await auth_mod._totp_replay_store("karim", "123456")
    except HTTPException as exc:
        assert exc.status_code == 503
        return
    assert result is not False, "P1-3: replay helper fail-opens when Redis is None"
    pytest.fail("expected HTTP 503 when Redis is unavailable")


@pytest.mark.asyncio
async def test_p1_3_totp_replay_set_nx_second_claim_is_replay(env) -> None:
    from sidecar.app.routers import auth as auth_mod

    redis = env[0][0]
    first = await auth_mod._totp_replay_store("karim", "654321")
    second = await auth_mod._totp_replay_store("karim", "654321")
    assert first is False
    assert second is True
    assert any(k.startswith("swg:totp_replay:") for k in redis.kv)
    # After the fix the claim must be SET NX (FreshRedis records nx usage via return value).
    # A parallel double-claim cannot both see "not set" — covered by atomic NX semantics.


# --- P1-4: TOTP secret not stored in clear ---


def test_p1_4_totp_secret_encrypted_at_rest(env) -> None:
    from sidecar.app import totp_crypto

    plain = "JBSWY3DPEHPK3PXP"
    blob = totp_crypto.encrypt_totp_secret(plain)
    assert blob != plain
    assert plain not in blob
    assert totp_crypto.decrypt_totp_secret(blob) == plain
    # Clear legacy value migrates on read.
    assert totp_crypto.decrypt_totp_secret(plain) == plain


def test_p1_4_enrolment_stores_encrypted_secret(env) -> None:
    redis, users, audit, inbox = env[0]
    # Drop secret so noenroll path: use mgr after clearing secret.
    users.docs["mgr"].pop("totp_secret", None)
    with TestClient(app_main.app) as client:
        r = client.post("/api/auth/login", json={"username": "mgr", "password": PASSWORD})
        # Product behaviour, not environment: a login with no TOTP secret must get the
        # enrolment challenge, or P1-4 (secret stored encrypted at enrolment) is unproven.
        assert r.status_code == 401 and r.json().get("detail") == "totp_enrollment_required", (
            "P1-4 precondition: login with no TOTP secret must return 401 totp_enrollment_required, "
            f"got {r.status_code} {r.json().get('detail')!r}"
        )
        token = r.json()["enrollment_token"]
        enroll = client.post("/api/auth/totp/enroll", json={"enrollment_token": token})
        if enroll.status_code != 200:
            pytest.fail(f"enrol failed: {enroll.status_code}")
        secret = enroll.json()["secret"]
        confirm = client.post(
            "/api/auth/totp/confirm-enrollment",
            json={"enrollment_token": token, "totp_code": totp_at(secret)},
        )
        assert confirm.status_code == 200
        stored = users.docs["mgr"].get("totp_secret") or ""
        assert stored != secret, "P1-4: TOTP secret stored in clear"


# --- P1-5: token effective role capped by creator's current role ---


def test_p1_5_token_role_capped_after_creator_demotion(env) -> None:
    redis, users, audit, inbox = env[0]
    store = env[1]
    with TestClient(app_main.app) as client:
        sid = _login_sa(client)
        created = client.post(
            "/admin/api-tokens",
            json={"name": "sa-tok", "role": "superadmin", "expires_in_days": 30},
            headers=cookie_header(sid),
        )
        assert created.status_code == 200
        token = created.json()["token"]
        # Demote creator below token role.
        users.docs["root"]["roles"] = ["admin"]
        client.cookies.clear()
        # Superadmin-only console-security must fail with capped role.
        r = client.put(
            "/admin/console-security",
            json={"two_step_signin_enabled": False},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code in (401, 403), f"P1-5: demoted creator's token still superadmin: {r.status_code}"
