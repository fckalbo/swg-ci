"""W4-R: directory group → console role mapping (C14 / K-48).

Failing first: mapping store, groups claim union, refresh demotion, break-glass
local superadmin when the directory/IdP path is down, and no escalation without
superadmin.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from unittest.mock import AsyncMock
from urllib.error import URLError
from urllib.parse import parse_qs

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.fake_oidc_idp import (
    CLIENT_ID,
    IDP_KEY_PEM,
    ISSUER,
    JWKS_URL,
    KID,
    SUB,
    TOKEN_URL,
    _Resp,
    access_token,
    fake_idp,  # noqa: F401
)
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

GROUPS_CLAIM = "groups"


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}

    async def get(self, key: str):
        return self.kv.get(key)

    async def set(self, key: str, value: str, ex=None, nx=False, xx=False):
        if nx and key in self.kv:
            return False
        if xx and key not in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, key: str):
        self.kv.pop(key, None)

    async def ping(self):
        return True

    async def aclose(self):
        return None

    async def eval(self, script, numkeys=0, *args, **_k):
        # Compare-and-delete lock release (W9-4 R3d role-map write lock): delete only our token.
        if numkeys >= 1 and len(args) >= 2 and "del" in str(script):
            if self.kv.get(args[0]) == args[1]:
                self.kv.pop(args[0], None)
                return 1
            return 0
        return 1

    async def incr(self, key: str) -> int:
        cur = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(cur)
        return cur


def _token_with_groups(*, roles: list[str], groups: list[str], sub: str = SUB) -> str:
    raw = access_token(roles=roles, sub=sub)
    claims = jwt.decode(raw, options={"verify_signature": False})
    claims[GROUPS_CLAIM] = list(groups)
    out = jwt.encode(claims, IDP_KEY_PEM, algorithm="RS256", headers={"kid": KID})
    return out.decode() if isinstance(out, bytes) else out


def test_groups_claim_name_is_groups() -> None:
    """Keycloak group membership mapper claim name must be ``groups`` (proved)."""
    from sidecar.app.identity import console_role_map as crm

    assert crm.GROUPS_CLAIM == GROUPS_CLAIM


def test_console_roles_includes_soc_analyst() -> None:
    assert "soc_analyst" in auth_mod.CONSOLE_ROLES


def test_unknown_group_is_inert(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.identity import console_role_map as crm

    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())

    async def _run() -> list[str]:
        await crm.upsert_mapping(
            tenant_id="global",
            group="SOC-Analysts",
            role="soc_analyst",
            actor="root",
            confirm_superadmin=False,
        )
        claims = {
            "sub": "u1",
            "tenant_id": "global",
            "realm_access": {"roles": ["offline_access"]},
            GROUPS_CLAIM: ["Unknown-Team", "Not-Mapped"],
        }
        return await crm.effective_console_roles(claims)

    assert asyncio.run(_run()) == []


def test_mapped_group_unions_with_idp_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.identity import console_role_map as crm

    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())

    async def _run() -> set[str]:
        await crm.upsert_mapping(
            tenant_id="global",
            group="SOC-Analysts",
            role="soc_analyst",
            actor="root",
            confirm_superadmin=False,
        )
        claims = {
            "sub": "u1",
            "tenant_id": "global",
            "realm_access": {"roles": ["auditor", "offline_access"]},
            GROUPS_CLAIM: ["SOC-Analysts"],
        }
        return set(await crm.effective_console_roles(claims))

    assert asyncio.run(_run()) == {"auditor", "soc_analyst"}


def test_never_trust_groups_outside_verified_claims() -> None:
    from sidecar.app.identity import console_role_map as crm

    assert crm.groups_from_claims({"not": "a token"}) == []
    assert crm.groups_from_claims({GROUPS_CLAIM: "SOC"}) == []
    assert crm.groups_from_claims({GROUPS_CLAIM: ["SOC-Analysts"]}) == ["SOC-Analysts"]


def test_superadmin_mapping_requires_second_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.identity import console_role_map as crm

    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())

    with pytest.raises(ValueError, match="confirm"):
        asyncio.run(
            crm.upsert_mapping(
                tenant_id="global",
                group="BreakGlass",
                role="superadmin",
                actor="root",
                confirm_superadmin=False,
            )
        )

    out = asyncio.run(
        crm.upsert_mapping(
            tenant_id="global",
            group="BreakGlass",
            role="superadmin",
            actor="root",
            confirm_superadmin=True,
        )
    )
    assert out["role"] == "superadmin"


def test_mapping_routes_superadmin_only_and_audited(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_lifespan_deps(monkeypatch)
    redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(app_main.database, "redis_client", redis)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(
        "sidecar.app.rbi_service.reconcile_sessions_after_goblin_restart",
        AsyncMock(return_value=0),
    )
    audits: list[str] = []

    async def _guarded(request, *, user_id, tenant_id, action, started_details, perform, completed_details=None):
        audits.append(action)
        return await perform()

    monkeypatch.setattr(
        "sidecar.app.identity.console_role_map.guarded_admin_change",
        _guarded,
    )

    admin_tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="ops")
    super_tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")

    with TestClient(app_main.app) as client:
        denied = client.put(
            "/api/v1/admin/identity/console-role-map",
            json={"group": "SOC-Analysts", "role": "soc_analyst"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert denied.status_code == 403

        ok = client.put(
            "/api/v1/admin/identity/console-role-map",
            json={"group": "SOC-Analysts", "role": "soc_analyst"},
            headers={"Authorization": f"Bearer {super_tok}"},
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body.get("effect") == "next_sign_in" or "next" in str(body).lower()

        listed = client.get(
            "/api/v1/admin/identity/console-role-map",
            headers={"Authorization": f"Bearer {super_tok}"},
        )
        assert listed.status_code == 200
        assert any(m.get("group") == "SOC-Analysts" for m in listed.json().get("mappings", []))

    assert any("console_role_map" in a for a in audits)


def test_removed_mapping_drops_role_on_next_refresh(env) -> None:
    """SSO re-check must drop mapped soc while keeping an IdP auditor role."""
    from sidecar.app.identity import console_role_map as crm

    (_sess_env), idp, wall = env
    asyncio.run(
        crm.upsert_mapping(
            tenant_id="global",
            group="SOC-Analysts",
            role="soc_analyst",
            actor="root",
            confirm_superadmin=False,
        )
    )
    # IdP auditor kept; soc only from the directory group mapping.
    idp.roles = ["auditor"]
    idp.groups = ["SOC-Analysts"]

    with TestClient(app_main.app) as client:
        body = {
            "access_token": _token_with_groups(roles=idp.roles, groups=idp.groups),
            "refresh_token": "rt-initial",
        }
        client.cookies.clear()
        r = client.post("/api/auth/sso-session", json=body)
        assert r.status_code == 200, r.text
        sid = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
        assert sid
        body = r.json()
        roles = body.get("roles") or (body.get("user") or {}).get("roles") or []
        assert "soc_analyst" in roles
        assert "auditor" in roles

        asyncio.run(crm.remove_mapping(tenant_id="global", group="SOC-Analysts", actor="root"))
        wall[0] += 301
        r2 = client.get("/admin/auth-check", headers=cookie_header(sid))
        assert r2.status_code == 200, r2.text
        roles2 = r2.json().get("roles") or []
        assert "soc_analyst" not in roles2
        assert "auditor" in roles2


def test_local_breakglass_superadmin_works_when_directory_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Local break-glass superadmin must still sign in when IdP/directory is unreachable."""
    session_env(monkeypatch, tmp_path, [account("breakglass", ["superadmin"])])
    monkeypatch.setattr(
        auth_mod,
        "refresh_oidc_tokens",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("directory down")),
    )
    with TestClient(app_main.app) as client:
        st, sid = login(client, "breakglass")
        assert st == 200 and sid
        r = client.get("/admin/auth-check", headers=cookie_header(sid))
        assert r.status_code == 200
        assert "superadmin" in (r.json().get("roles") or [])


def test_non_superadmin_cannot_escalate_via_mapping_api(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_lifespan_deps(monkeypatch)
    redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(app_main.database, "redis_client", redis)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(
        "sidecar.app.rbi_service.reconcile_sessions_after_goblin_restart",
        AsyncMock(return_value=0),
    )
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["soc_analyst"], sub="alice")
    with TestClient(app_main.app) as client:
        r = client.put(
            "/api/v1/admin/identity/console-role-map",
            json={"group": "Evil", "role": "superadmin", "confirm_superadmin": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r.status_code == 403


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake_idp):
    e = session_env(monkeypatch, tmp_path, [account("localadmin", ["admin"])])
    wall = [time.time()]
    monkeypatch.setattr(session_mod, "_now", lambda: wall[0], raising=False)
    fake_idp.groups = []
    fake_idp._n = 0

    def urlopen_groups(req, timeout=None):
        url = req.full_url
        if url == JWKS_URL:
            fake_idp.jwks_calls += 1
            return _Resp(json.dumps(fake_idp.jwks).encode())
        if url == TOKEN_URL:
            form = parse_qs((req.data or b"").decode())
            fake_idp.refresh_calls.append(form["refresh_token"][0])
            if fake_idp.mode == "down":
                raise URLError("idp unreachable (stub)")
            if fake_idp.mode == "refuse":
                from urllib.error import HTTPError
                import io

                body = json.dumps({"error": "invalid_grant"}).encode()
                raise HTTPError(url, 400, "Bad Request", {}, io.BytesIO(body))
            fake_idp._n += 1
            out = {
                "access_token": _token_with_groups(
                    roles=list(fake_idp.roles),
                    groups=list(getattr(fake_idp, "groups", []) or []),
                    sub=fake_idp.sub,
                ),
                "refresh_token": f"rt-rotated-{fake_idp._n}",
                "expires_in": 300,
                "token_type": "Bearer",
            }
            return _Resp(json.dumps(out).encode())
        raise URLError(f"unexpected URL in test: {url}")

    monkeypatch.setattr(fake_idp, "urlopen", urlopen_groups)
    return e, fake_idp, wall
