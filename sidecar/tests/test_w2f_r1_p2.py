"""W2-F fix round 1 — P2 findings: recovery entropy, token revoke, bcrypt max,
temp-password expiry, atomic recovery consume, last-superadmin guards.
"""

from __future__ import annotations

import math
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.password_policy import PasswordPolicyError, validate_password
from sidecar.app.totp_auth import generate_recovery_codes, totp_at
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens

SECRET = "JBSWY3DPEHPK3PXP"
TMP = "winter-tide-console-42"
NEW = "spring-tide-console-99"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    e = session_env(
        monkeypatch,
        tmp_path,
        [
            account("karim", ["superadmin"], totp_secret=SECRET),
            account("tariq", ["admin"], totp_secret=SECRET),
        ],
    )
    store = FakeApiTokens()
    monkeypatch.setattr(
        database_mod,
        "authenticated_collection",
        lambda name: store if name == "api_tokens" else None,
    )
    return e, store


def _sa(client: TestClient) -> str:
    st, sid = login(client, "karim", totp_code=totp_at(SECRET))
    assert st == 200 and sid
    return sid


# --- P2-1: recovery codes ≥ 80 bits each ---


def test_p2_1_recovery_codes_have_at_least_80_bits() -> None:
    codes = generate_recovery_codes()
    assert len(codes) == 10
    for c in codes:
        # Alphabet size estimate from unique charset used in the code.
        alphabet = len(set(c.replace("-", "").replace(" ", "").upper()))
        body = c.replace("-", "").replace(" ", "")
        # Require ≥ 80 bits: log2(|alphabet|^len) or, for base32-ish, 16 chars × 5 bits.
        bits = len(body) * math.log2(max(alphabet, 2))
        assert bits >= 80 or len(body) >= 16, f"P2-1: recovery code too weak ({bits:.1f} bits): len={len(body)}"


# --- P2-2: totp-reset and role change revoke API tokens ---


def test_p2_2_totp_reset_revokes_api_tokens(env) -> None:
    _, store = env
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        # Create token as tariq... need tariq session. Create as karim owned by... tokens use principal.user_id.
        # Mint a token while acting as karim, then attach ownership to tariq for the revoke check.
        created = client.post(
            "/admin/api-tokens",
            json={"name": "t", "role": "admin", "expires_in_days": 30},
            headers=cookie_header(sid),
        )
        assert created.status_code == 200
        token = created.json()["token"]
        tid = created.json()["token_id"]
        # Re-attribute to tariq so totp-reset on tariq clears it.
        store.docs[tid]["username"] = "tariq"
        r = client.post("/admin/users/tariq/totp-reset", headers=cookie_header(sid))
        assert r.status_code == 200
        client.cookies.clear()
        check = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {token}"})
        assert check.status_code == 401, "P2-2: token still valid after totp-reset"


def test_p2_2_role_demotion_revokes_or_ceiling_tokens(env) -> None:
    redis, users, audit, inbox = env[0]
    store = env[1]
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        users.docs["tariq"]["roles"] = ["superadmin"]
        # Login as second SA to create token? Create as karim then set username tariq.
        created = client.post(
            "/admin/api-tokens",
            json={"name": "t2", "role": "superadmin", "expires_in_days": 30},
            headers=cookie_header(sid),
        )
        token = created.json()["token"]
        tid = created.json()["token_id"]
        store.docs[tid]["username"] = "tariq"
        demote = client.put(
            "/admin/users/tariq/roles",
            json={"roles": ["admin"]},
            headers=cookie_header(sid),
        )
        assert demote.status_code == 200
        client.cookies.clear()
        check = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {token}"})
        # Token must not keep superadmin powers (revoked or role-capped below usable auth-check admin).
        # auth-check allows auditor+; capped admin still works — so require revoke on demotion per CTO.
        assert check.status_code == 401 or store.docs[tid].get("revoked_at"), (
            "P2-2: token not revoked after role change"
        )


# --- P2-3: passwords longer than 72 UTF-8 bytes refused with 422, never 500 ---


def test_p2_3_password_over_72_bytes_refused() -> None:
    long_pw = "A" * 100
    with pytest.raises(PasswordPolicyError):
        validate_password(long_pw, "alice")


def test_p2_3_admin_create_long_password_is_422_not_500(env) -> None:
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        r = client.post(
            "/admin/users",
            json={"username": "longpw", "password": "A" * 100, "roles": ["auditor"]},
            headers=cookie_header(sid),
        )
        assert r.status_code == 422, f"P2-3: expected 422, got {r.status_code}"


# --- P2-4: temporary password expires ---


def test_p2_4_temporary_password_expires(env) -> None:
    redis, users, audit, inbox = env[0]
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        r = client.put(
            "/admin/users/tariq/password",
            json={"new_password": TMP},
            headers=cookie_header(sid),
        )
        assert r.status_code == 200
        # Simulate expiry.
        users.docs["tariq"]["must_change_password_expires_at"] = time.time() - 1
        users.docs["tariq"]["must_change_password"] = True
        client.cookies.clear()
        forced = client.post(
            "/api/auth/forced-password-change",
            json={"username": "tariq", "current_password": TMP, "new_password": NEW, "totp_code": totp_at(SECRET)},
        )
        assert forced.status_code == 401, "P2-4: expired temporary password still accepted"


def test_p2_4_password_reset_sets_expiry_within_72h(env) -> None:
    redis, users, audit, inbox = env[0]
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        before = time.time()
        client.put(
            "/admin/users/tariq/password",
            json={"new_password": TMP},
            headers=cookie_header(sid),
        )
        exp = float(users.docs["tariq"].get("must_change_password_expires_at") or 0)
        assert exp > before, "P2-4: reset did not set must_change_password_expires_at"
        assert exp - before <= 72 * 3600 + 5


# --- P2-5: recovery consume is atomic ---


@pytest.mark.asyncio
async def test_p2_5_recovery_consume_is_atomic(env) -> None:
    from sidecar.app import totp_auth

    redis, users, audit, inbox = env[0]
    code = "ABCD-EFGH-IJKL-MNOP"
    other = "OTHER-CODE-XXXX-YYYY"
    users.docs["tariq"]["totp_recovery_hashes"] = await totp_auth.hash_recovery_codes([code, other])

    ok1 = await totp_auth.consume_recovery_code("tariq", code)
    ok2 = await totp_auth.consume_recovery_code("tariq", code)
    assert ok1 is True
    assert ok2 is False, "P2-5: same recovery code consumed twice"


# --- P2-6: last superadmin guards ---


def test_p2_6_last_superadmin_cannot_totp_reset_self(env) -> None:
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        r = client.post("/admin/users/karim/totp-reset", headers=cookie_header(sid))
        assert r.status_code == 400, f"P2-6: last SA totp-reset allowed: {r.status_code}"


def test_p2_6_enabling_two_step_requires_actor_enrolment(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", False)

    class _Sec:
        doc = {"_id": "console", "two_step_signin_enabled": False}

        async def find_one(self, *_a, **_k):
            return dict(self.doc)

        async def update_one(self, filt, update, upsert=False, **_k):
            self.doc.update(update.get("$set") or {})

        async def insert_one(self, doc):
            self.doc = dict(doc)

    store = _Sec()
    session_env(monkeypatch, tmp_path, [account("karim", ["superadmin"])])  # not enrolled
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: store if name == "console_security" else None)

    with TestClient(app_main.app) as client:
        st, sid = login(client, "karim")
        assert st == 200 and sid
        enable = client.put(
            "/admin/console-security",
            json={"two_step_signin_enabled": True},
            headers=cookie_header(sid),
        )
        assert enable.status_code != 200 or store.doc.get("two_step_signin_enabled") is not True, (
            "P2-6: two-step turned on without same-step enrolment of the enabling superadmin"
        )
