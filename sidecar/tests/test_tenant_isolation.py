"""Multi-tenant header enforcement and HTTP generate_jwt gate."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from sidecar.app import admin_scripts as scripts_mod
from sidecar.app import config as config_mod
from sidecar.app import admin_identity as admin_identity_mod
from sidecar.app.edge_policy.routes import router as edge_policy_router
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH


def _admin_token(*, tenant_id: str = "global", roles: list[str] | None = None) -> str:
    pem = RSA_PRIVATE_KEY_PATH.read_text()
    now = datetime.now(UTC)
    payload = {
        "sub": "tester",
        "tenant_id": tenant_id,
        "roles": roles or ["auditor"],
        "aud": config_mod.JWT_AUDIENCE_ADMIN,
        "iss": config_mod.JWT_ISSUER,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
    }
    return jwt.encode(payload, pem, algorithm="RS256")


@pytest.fixture
def edge_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """Minimal app with edge-policy routes and patched admin identity."""
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(RSA_PUBLIC_KEY_PATH))
    monkeypatch.setattr(config_mod, "JWT_REQUIRE_AUDIENCE", True)

    app = FastAPI()
    app.include_router(edge_policy_router)

    async def _identity(request: Request):
        auth = request.headers.get("Authorization", "")
        if not auth.lower().startswith("bearer "):
            from fastapi import HTTPException, status

            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="auth required")
        token = auth[7:].strip()
        from sidecar.app.auth import verify_admin_token_async

        ident = await verify_admin_token_async(token, default_tenant="global")
        from sidecar.app.auth import enforce_tenant_header_matches_identity

        enforce_tenant_header_matches_identity(request, ident)
        return ident

    app.dependency_overrides[admin_identity_mod.get_admin_identity] = _identity
    return TestClient(app)


def test_tenant_header_spoof_rejected(edge_client: TestClient) -> None:
    token = _admin_token(tenant_id="tenant-a", roles=["auditor"])
    res = edge_client.get(
        "/admin/edge-policy/status",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-Id": "tenant-b"},
    )
    assert res.status_code == 403


def test_auditor_can_read_edge_policy_status(edge_client: TestClient) -> None:
    token = _admin_token(roles=["auditor"])
    res = edge_client.get("/admin/edge-policy/status", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200


def test_auditor_cannot_rebuild_edge_policy(edge_client: TestClient) -> None:
    token = _admin_token(roles=["auditor"])
    res = edge_client.post("/admin/edge-policy/rebuild", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 403


def test_generate_jwt_http_blocked_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "ALLOW_HTTP_GENERATE_JWT", False)
    assert scripts_mod._http_generate_jwt_allowed() is False
