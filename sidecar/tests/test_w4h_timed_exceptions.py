"""W4-H / F-053 rest: timed site allows (everyone at the gateway).

Max 30 days, default 24 h; requester notice (inbox + email-or-not-sent);
audit grant / revoke; person/group scope refused (never widens silently).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.identity.timed_exceptions import SCOPE_PERSON_GROUP_REFUSAL
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def admin_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="karim")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        yield client, headers, redis


def test_grant_defaults_to_24h(admin_client) -> None:
    client, headers, _redis = admin_client
    before = datetime.now(timezone.utc)
    r = client.post(
        "/api/v1/admin/identity/timed-exceptions",
        json={
            "scope_kind": "everyone",
            "scope": "everyone",
            "domain": "needed.example",
            "requester_user_id": "alice@example.com",
        },
        headers=headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("ok") is True
    assert body["exception"]["scope_kind"] == "everyone"
    exp = datetime.fromisoformat(body["exception"]["expires_at"].replace("Z", "+00:00"))
    delta = exp - before
    assert timedelta(hours=23, minutes=50) <= delta <= timedelta(hours=24, minutes=10)
    mail = body.get("mail") or {}
    assert mail.get("status") in {"sent", "not_sent"}
    if mail.get("status") == "not_sent":
        assert "not sent" in str(mail.get("message") or "").lower()
    assert body.get("notice") is not None


def test_grant_rejects_over_30_days(admin_client) -> None:
    client, headers, _redis = admin_client
    r = client.post(
        "/api/v1/admin/identity/timed-exceptions",
        json={
            "scope_kind": "everyone",
            "scope": "everyone",
            "domain": "needed.example",
            "hours": 30 * 24 + 1,
            "requester_user_id": "bob@example.com",
        },
        headers=headers,
    )
    assert r.status_code == 422, r.text


def test_revoke(admin_client) -> None:
    client, headers, _redis = admin_client
    created = client.post(
        "/api/v1/admin/identity/timed-exceptions",
        json={
            "scope_kind": "everyone",
            "scope": "everyone",
            "domain": "needed.example",
            "hours": 12,
            "requester_user_id": "alice@example.com",
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    eid = created.json()["exception"]["id"]
    r = client.delete(f"/api/v1/admin/identity/timed-exceptions/{eid}", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json().get("ok") is True


def test_helpdesk_cannot_grant_timed_exception(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["helpdesk"], sub="nadia")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/api/v1/admin/identity/timed-exceptions",
            json={
                "scope_kind": "everyone",
                "scope": "everyone",
                "domain": "needed.example",
                "requester_user_id": "alice@example.com",
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 403


def test_person_scoped_grant_refused_plain_message(admin_client) -> None:
    """Never widen a person grant to everyone; refuse with the CTO message."""
    client, headers, _redis = admin_client
    r = client.post(
        "/api/v1/admin/identity/timed-exceptions",
        json={
            "scope_kind": "user",
            "scope": "alice@example.com",
            "domain": "needed.example",
            "requester_user_id": "alice@example.com",
        },
        headers=headers,
    )
    assert r.status_code == 422, r.text
    detail = r.json().get("detail")
    assert detail == SCOPE_PERSON_GROUP_REFUSAL
    assert "everyone" in str(detail).lower()
    assert "one person" in str(detail).lower()


def test_group_scoped_grant_refused_plain_message(admin_client) -> None:
    client, headers, _redis = admin_client
    r = client.post(
        "/api/v1/admin/identity/timed-exceptions",
        json={
            "scope_kind": "group",
            "scope": "Finance",
            "domain": "needed.example",
            "requester_user_id": "bob@example.com",
        },
        headers=headers,
    )
    assert r.status_code == 422, r.text
    assert r.json().get("detail") == SCOPE_PERSON_GROUP_REFUSAL


@pytest.mark.asyncio
async def test_timed_exception_expiry_writes_audit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P2: when a timed exception's end time passes, audit timed_exception.expiry."""
    from unittest.mock import AsyncMock

    from sidecar.app.identity import timed_exceptions as te_mod
    from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
    from sidecar.tests.test_logs_api import _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    audits: list[dict] = []

    async def _capture_audit(coll, *, meta_coll, user_id, tenant_id, action, details):
        audits.append({"action": action, "details": details, "user_id": user_id})
        return {"seq": len(audits)}

    monkeypatch.setattr(database_mod, "admin_audit_collection", object())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", object())
    monkeypatch.setattr(
        "sidecar.app.admin_audit_chain.append_admin_audit_entry",
        _capture_audit,
    )
    monkeypatch.setattr(te_mod, "_unpublish_allow", AsyncMock())

    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    row = {
        "id": "te_expired1",
        "scope_kind": "everyone",
        "scope": "everyone",
        "domain": "was-allowed.example",
        "expires_at": past,
        "requester_user_id": "alice@example.com",
        "status": "active",
    }
    await te_mod._save("global", [row])
    expired = await te_mod.reconcile_expired_timed_exceptions(tenant_id="global")
    assert len(expired) == 1
    assert expired[0]["status"] == "expired"
    assert any(a["action"] == "timed_exception.expiry" for a in audits)
    expiry = next(a for a in audits if a["action"] == "timed_exception.expiry")
    assert expiry["details"]["domain"] == "was-allowed.example"
    assert expiry["details"]["id"] == "te_expired1"
