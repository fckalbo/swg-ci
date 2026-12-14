"""W2-F fix round 4 — every console JWT path uses binding; bind by auth_epoch."""

from __future__ import annotations

import ast
import time
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import email_emitter
from sidecar.app.jwt_tokens import (
    issue_access_token,
    issue_classify_service_token,
    issue_pilot_device_token,
)
from sidecar.app.totp_auth import totp_at
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from unittest.mock import AsyncMock

SECRET = "JBSWY3DPEHPK3PXP"
_APP_ROOT = Path(__file__).resolve().parents[1] / "app"

# Product call sites that may verify an admin-audience JWT into an Identity.
# Only the console resolver (and the session cookie path that already binds via auth_epoch)
# may call them; every HTTP admin route must go through get_admin_identity.
_CONSOLE_IDENTITY_VERIFIERS = frozenset(
    {
        "verify_admin_token_async",
        "verify_token_with_fallback",
        "verify_token_with_fallback_async",
    }
)
_ALLOWED_VERIFIER_FILES = frozenset(
    {
        # Definitions
        "auth.py",
        # Single HTTP resolver for console Bearer / Basic
        "admin_identity.py",
        # Session cookie path — binds via session auth_epoch, not the Bearer helper
        "admin_session.py",
    }
)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    return session_env(
        monkeypatch,
        tmp_path,
        [
            account("karim", ["superadmin"], totp_secret=SECRET, auth_epoch=1),
            account("admin2", ["admin"], totp_secret=SECRET, auth_epoch=1),
        ],
    )


def _sa(client: TestClient) -> str:
    st, sid = login(client, "karim", totp_code=totp_at(SECRET))
    assert st == 200 and sid
    return sid


def _jwt_bound(sub: str, roles: list[str], *, auth_epoch: int, second_step: bool = True) -> str:
    return issue_access_token(
        sub=sub,
        tenant_id="global",
        roles=roles,
        second_step=second_step,
        auth_epoch=auth_epoch,
    )


# --- P2: email ingest must use the same console resolver ---


def test_r4_p2_email_ingest_refuses_stale_console_jwt(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stale console JWT is refused on auth-check and on email ingest alike."""
    monkeypatch.setattr(config_mod, "FF_EMAIL_LINK_EMITTER", True)
    monkeypatch.setattr(config_mod, "FF_CORRELATOR_ENABLED", True)
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        jwt_tok = _jwt_bound("admin2", ["admin"], auth_epoch=1)
        assert client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"}).status_code == 200
        assert client.post("/admin/users/admin2/totp-reset", headers=cookie_header(sid)).status_code == 200
        assert client.get("/admin/auth-check", headers={"Authorization": f"Bearer {jwt_tok}"}).status_code == 401
        r = client.post(
            "/api/v1/integrations/email/link",
            json={"email_id": "r4-stale", "host": "phish.example.lab"},
            headers={"Authorization": f"Bearer {jwt_tok}"},
        )
        assert r.status_code == 401, f"P2: email ingest accepted stale console JWT: {r.status_code} {r.text}"


def test_r4_p2_email_emitter_token_still_works(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Mail emitter shared secret is not a console JWT — must keep working without binding."""
    monkeypatch.setattr(config_mod, "FF_EMAIL_LINK_EMITTER", True)
    monkeypatch.setattr(config_mod, "FF_CORRELATOR_ENABLED", True)
    monkeypatch.setattr(email_emitter.corr_events, "emit_event", AsyncMock(return_value="trace-r4"))
    case_doc = {
        "_id": "case-r4",
        "tenant_id": "global",
        "trace_id": "trace-r4",
        "status": "open",
        "email_refs": [{"email_id": "eid-r4", "kind": "email.link", "host": "phish.example.lab"}],
        "timeline": [],
        "hosts": ["phish.example.lab"],
        "sources": ["email"],
    }

    async def _upsert(_evt):
        return case_doc

    monkeypatch.setattr(email_emitter.corr_store, "upsert_from_event", _upsert)
    monkeypatch.setattr(email_emitter.corr_store, "get_by_trace", AsyncMock(return_value=case_doc))
    monkeypatch.setattr(
        email_emitter.corr_store,
        "serialize_case",
        lambda doc: {"case_id": "case-r4", "email_refs": doc.get("email_refs") or [], "trace_id": doc.get("trace_id")},
    )
    with TestClient(app_main.app) as client:
        sid = _sa(client)
        acc = client.post(
            "/admin/integrations/email/accept",
            json={"source_label": "lab-mailer", "rotate_token": True},
            headers=cookie_header(sid),
        )
        assert acc.status_code == 200, acc.text
        emitter_token = acc.json()["emitter_token"]
        r = client.post(
            "/api/v1/integrations/email/link",
            json={"email_id": "eid-r4", "host": "phish.example.lab", "link_url": "https://phish.example.lab/x"},
            headers={"X-SWG-Email-Emitter-Token": emitter_token},
        )
        assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_r4_p2_classify_and_pilot_tokens_unaffected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Non-console identities keep their own verifiers."""
    from sidecar.app.jwt_support import decode_local_service_jwt
    from sidecar.app import jwt_tokens as jt

    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    jt._load_jwt_private_key.cache_clear()

    classify = issue_classify_service_token()
    ident = await auth_mod.verify_classify_token_async(classify)
    assert ident.user_id == "envoy-wasm"

    pilot = issue_pilot_device_token(device_id="dev-r4", tenant_id="global", gen=2)
    claims = decode_local_service_jwt(
        pilot,
        public_key_pem=RSA_PUBLIC_KEY_PATH.read_text(),
        options={"verify_exp": True, "verify_signature": True},
        audience=config_mod.JWT_AUDIENCE_PILOT,
        issuer=config_mod.JWT_ISSUER or None,
    )
    assert claims["device_id"] == "dev-r4"


def test_r4_p2_console_verifiers_only_in_resolver() -> None:
    """Fail if a console-identity verifier is called outside the single resolver / session path."""
    offenders: list[str] = []
    for path in sorted(_APP_ROOT.rglob("*.py")):
        rel = path.relative_to(_APP_ROOT).as_posix()
        base = path.name
        src = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src, filename=str(path))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = None
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            if name not in _CONSOLE_IDENTITY_VERIFIERS:
                continue
            # Definitions of the helpers themselves live in auth.py — skip the def bodies' inner calls
            # that wire verify_admin_token_async → verify_token_with_fallback_async.
            if base in _ALLOWED_VERIFIER_FILES:
                continue
            # Appeals / block page use verify_token_with_fallback* for classify/appeal audiences —
            # allow only when the call does not pass the admin audience.
            if name in {"verify_token_with_fallback", "verify_token_with_fallback_async"}:
                admin_aud = False
                for kw in node.keywords:
                    if kw.arg == "expected_audience":
                        admin_aud = True  # any explicit audience kw — check source line for admin
                line = src.splitlines()[node.lineno - 1] if node.lineno <= len(src.splitlines()) else ""
                if "JWT_AUDIENCE_ADMIN" in line or "swg-admin-api" in line or admin_aud and "ADMIN" in ast.dump(node):
                    offenders.append(f"{rel}:{node.lineno}:{name}")
                elif "JWT_AUDIENCE_ADMIN" in src[max(0, node.lineno - 3) : node.lineno + 200]:
                    # nearby expected_audience=config.JWT_AUDIENCE_ADMIN
                    window = "\n".join(src.splitlines()[max(0, node.lineno - 1) : node.lineno + 8])
                    if "JWT_AUDIENCE_ADMIN" in window or "swg-admin-api" in window:
                        offenders.append(f"{rel}:{node.lineno}:{name}")
                continue
            offenders.append(f"{rel}:{node.lineno}:{name}")
    assert not offenders, (
        "console-identity verifiers must only be used from get_admin_identity / admin_session; "
        f"found: {offenders}"
    )


# --- P3: auth_epoch binding closes the same-second window ---


def test_r4_p3_same_second_epoch_binding(env) -> None:
    """Token minted in the same second as an account change dies when auth_epoch moves."""
    users = database_mod.admin_users_collection
    now = time.time()
    # Force whole-second equality for the legacy iat path.
    users.docs["admin2"]["auth_changed_at"] = float(int(now))
    users.docs["admin2"]["auth_epoch"] = 3
    # Legacy-shaped mint (no auth_epoch claim) with iat == auth_changed_at would survive iat<.
    # Epoch-bearing mint at epoch 3 must die when epoch bumps to 4 in the same second.
    tok = _jwt_bound("admin2", ["admin"], auth_epoch=3)
    payload = jwt.decode(tok, options={"verify_signature": False})
    assert payload.get("auth_epoch") == 3
    users.docs["admin2"]["auth_epoch"] = 4
    users.docs["admin2"]["auth_changed_at"] = float(int(now))  # same second
    with TestClient(app_main.app) as client:
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 401, f"P3: same-second epoch bump left JWT alive: {r.status_code}"

        fresh = _jwt_bound("admin2", ["admin"], auth_epoch=4)
        ok = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {fresh}"})
        assert ok.status_code == 200, f"P3: post-change epoch token refused: {ok.status_code} {ok.text}"


def test_r4_p3_legacy_token_without_epoch_uses_iat(env) -> None:
    """Upgrade: tokens without auth_epoch keep the time comparison until the account changes."""
    users = database_mod.admin_users_collection
    users.docs["admin2"]["auth_epoch"] = 9
    users.docs["admin2"]["auth_changed_at"] = 0
    legacy = issue_access_token(sub="admin2", tenant_id="global", roles=["admin"], second_step=True)
    # No auth_epoch kw → claim absent
    claims = jwt.decode(legacy, options={"verify_signature": False})
    assert "auth_epoch" not in claims
    with TestClient(app_main.app) as client:
        assert client.get("/admin/auth-check", headers={"Authorization": f"Bearer {legacy}"}).status_code == 200
        users.docs["admin2"]["auth_changed_at"] = time.time() + 10
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {legacy}"})
        assert r.status_code == 401
