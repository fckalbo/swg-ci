"""W2-F fix round 2 — bearer JWT binding, TOTP decrypt fail-closed, forced-change order."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import totp_crypto
from sidecar.app.jwt_tokens import issue_access_token, issue_classify_service_token, issue_pilot_device_token
from sidecar.app.totp_auth import totp_at
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env

SECRET = "JBSWY3DPEHPK3PXP"
TMP = "winter-tide-console-42"
NEW = "spring-tide-console-99"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    return session_env(
        monkeypatch,
        tmp_path,
        [
            account("karim", ["superadmin"], totp_secret=SECRET),
            account("admin2", ["admin"], totp_secret=SECRET),
        ],
    )


def _sa(client: TestClient) -> str:
    st, sid = login(client, "karim", totp_code=totp_at(SECRET))
    assert st == 200 and sid
    return sid


# --- P1: Bearer JWT must die on account / second-step changes ---


def _jwt_after_second_step(sub: str, roles: list[str]) -> str:
    """Mint a console JWT that claims a completed second step (post-fix API)."""
    try:
        return issue_access_token(sub=sub, tenant_id="global", roles=roles, second_step=True)
    except TypeError:
        # Pre-fix: no second_step kwarg — lab JWT as in the reviewer's probe.
        return issue_access_token(sub=sub, tenant_id="global", roles=roles)


def test_r2_p1_bearer_jwt_refused_after_totp_reset(env) -> None:
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        jwt_tok = _jwt_after_second_step("admin2", ["admin"])
        # Pre-change may be 200 (with second_step) or 401 (legacy mint); after reset must be 401.
        client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"})
        assert client.post("/admin/users/admin2/totp-reset", headers=cookie_header(sid)).status_code == 200
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"})
        assert r.status_code == 401, f"P1: bearer JWT survived totp-reset: {r.status_code}"


def test_r2_p1_bearer_jwt_refused_after_password_reset(env) -> None:
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        jwt_tok = _jwt_after_second_step("admin2", ["admin"])
        assert client.put(
            "/admin/users/admin2/password",
            json={"new_password": TMP},
            headers=cookie_header(sid),
        ).status_code == 200
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"})
        assert r.status_code == 401, f"P1: bearer JWT survived password reset: {r.status_code}"


def test_r2_p1_bearer_jwt_refused_after_role_change(env) -> None:
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        jwt_tok = _jwt_after_second_step("admin2", ["admin"])
        assert client.put(
            "/admin/users/admin2/roles",
            json={"roles": ["auditor"]},
            headers=cookie_header(sid),
        ).status_code == 200
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"})
        assert r.status_code == 401, f"P1: bearer JWT survived role change: {r.status_code}"


def test_r2_p1_bearer_jwt_refused_after_lock(env) -> None:
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        jwt_tok = _jwt_after_second_step("admin2", ["admin"])
        assert client.put(
            "/admin/users/admin2/disabled",
            json={"disabled": True},
            headers=cookie_header(sid),
        ).status_code == 200
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"})
        assert r.status_code == 401, f"P1: bearer JWT survived lock: {r.status_code}"


def test_r2_p1_bearer_jwt_refused_after_delete(env) -> None:
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        jwt_tok = _jwt_after_second_step("admin2", ["admin"])
        assert client.delete("/admin/users/admin2", headers=cookie_header(sid)).status_code == 200
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"})
        assert r.status_code == 401, f"P1: bearer JWT survived delete: {r.status_code}"


def test_r2_p1_bearer_jwt_without_second_step_refused_when_required(env) -> None:
    """A lab JWT that never passed the second step must not work for a 2FA account."""
    with TestClient(app_main.app) as client:
        # Explicitly omit second_step (lab / generate_jwt.py style).
        jwt_tok = issue_access_token(sub="admin2", tenant_id="global", roles=["admin"])
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"})
        assert r.status_code == 401, (
            f"P1: JWT without second_step claim accepted for 2FA account: {r.status_code}"
        )


@pytest.mark.asyncio
async def test_r2_p1_non_admin_tokens_still_work(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Classify and pilot JWTs are not console accounts — must keep verifying as before."""
    from sidecar.app import auth as auth_mod
    from sidecar.app import jwt_tokens as jt
    from sidecar.app.auth import _load_jwt_public_key
    from sidecar.app.jwt_support import decode_local_service_jwt

    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    jt._load_jwt_private_key.cache_clear()

    # jwt_tokens.py:55-64 issue_classify_service_token — Wasm → sidecar classify path
    classify = issue_classify_service_token()
    ident = await auth_mod.verify_classify_token_async(classify)
    assert ident.user_id == "envoy-wasm"

    # jwt_tokens.py:67-88 issue_pilot_device_token — pilot connector device identity
    pilot = issue_pilot_device_token(device_id="dev-r2", tenant_id="global", gen=1)
    claims = decode_local_service_jwt(
        pilot,
        public_key_pem=_load_jwt_public_key(),
        options={"verify_exp": True, "verify_signature": True},
        audience=config_mod.JWT_AUDIENCE_PILOT,
    )
    assert claims.get("typ") == "pilot_device"
    assert claims.get("device_id") == "dev-r2"


# --- P2: decrypt failure must be 503, never 500 ---


def test_r2_p2_totp_decrypt_failure_is_503_not_500(env, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    redis, users, audit, inbox = env
    # Encrypt under the current key, then point JWT path at different key material.
    from sidecar.app.totp_crypto import encrypt_totp_secret, clear_key_cache

    users.docs["admin2"]["totp_secret"] = encrypt_totp_secret(SECRET)
    other = tmp_path / "other-priv.pem"
    # Minimal distinct PEM-looking bytes (not a valid signing key for issue, but different IKM).
    other.write_bytes(b"-----BEGIN PRIVATE KEY-----\nDIFFERENT-KEY-MATERIAL-FOR-HKDF\n-----END PRIVATE KEY-----\n")
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(other))
    clear_key_cache()

    with TestClient(app_main.app) as client:
        r = client.post(
            "/api/auth/login",
            json={"username": "admin2", "password": PASSWORD, "totp_code": "123456"},
        )
        assert r.status_code == 503, f"P2: expected 503 on decrypt failure, got {r.status_code} {r.text}"
        assert r.status_code != 500
        detail = str(r.json().get("detail") or r.text).lower()
        assert "second step" in detail or "appliance" in detail


# --- Residual: enrolled forced-change must verify second step before committing password ---


def test_r2_residual_forced_change_does_not_commit_password_without_totp(env) -> None:
    redis, users, audit, inbox = env
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        assert client.put(
            "/admin/users/admin2/password",
            json={"new_password": TMP},
            headers=cookie_header(sid),
        ).status_code == 200
        old_hash = users.docs["admin2"]["password_hash"]
        forced = client.post(
            "/api/auth/forced-password-change",
            json={"username": "admin2", "current_password": TMP, "new_password": NEW},
        )
        assert forced.status_code == 401
        assert forced.json().get("detail") in ("totp_required",) or "totp" in str(forced.json())
        # Password must be unchanged — attacker with only the temp password cannot lock the owner out.
        assert users.docs["admin2"]["password_hash"] == old_hash, (
            "residual: password committed before second step was proven"
        )
        assert users.docs["admin2"].get("must_change_password") is True
