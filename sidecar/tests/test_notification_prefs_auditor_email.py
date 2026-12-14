"""W3-C1 P-g: an auditor's alert-mail preference accepts only their own address."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.notifications import preferences as prefs_mod
from sidecar.tests.conftest import FakeRedis, RSA_PUBLIC_KEY_PATH, mint_rs256_token
from sidecar.tests.test_logs_api import _patch_lifespan_deps


class _FakePrefsColl:
    def __init__(self) -> None:
        self.docs: dict[str, dict] = {}

    async def find_one(self, query):
        return self.docs.get(query.get("_id"))

    async def update_one(self, query, update, upsert=False):
        _id = query.get("_id")
        cur = dict(self.docs.get(_id) or {})
        cur.update(update.get("$set") or {})
        self.docs[_id] = cur
        return True


@pytest.fixture
def prefs_coll(monkeypatch: pytest.MonkeyPatch):
    coll = _FakePrefsColl()
    monkeypatch.setattr(prefs_mod, "_coll", lambda: coll)
    return coll


def _auditor_token(monkeypatch, tmp_path, *, email: str) -> str:
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    return mint_rs256_token(
        roles=["auditor"],
        tenant_id="t-acme",
        sub="nadia",
        extra_claims={"email": email},
    )


def test_auditor_cannot_set_another_email(monkeypatch: pytest.MonkeyPatch, tmp_path, prefs_coll) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    tok = _auditor_token(monkeypatch, tmp_path, email="nadia@example.com")
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/notifications/preferences",
            headers={"Authorization": f"Bearer {tok}"},
            json={"email": "other@evil.example", "categories": {}},
        )
    # Server must refuse or coerce to the account's own address — never keep the foreign one.
    if r.status_code == 200:
        assert r.json()["email"] == "nadia@example.com"
        assert r.json()["email"] != "other@evil.example"
    else:
        assert r.status_code in (403, 422)


def test_auditor_may_keep_own_email(monkeypatch: pytest.MonkeyPatch, tmp_path, prefs_coll) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    tok = _auditor_token(monkeypatch, tmp_path, email="nadia@example.com")
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/notifications/preferences",
            headers={"Authorization": f"Bearer {tok}"},
            json={"email": "nadia@example.com", "categories": {}},
        )
    assert r.status_code == 200
    assert r.json()["email"] == "nadia@example.com"


def _auditor_token_no_email(monkeypatch, tmp_path) -> str:
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    return mint_rs256_token(
        roles=["auditor"],
        tenant_id="t-acme",
        sub="nadia",
        # No email / preferred_username claim — caller cannot prove ownership of any address.
    )


def test_auditor_without_email_claim_refuses_client_email(
    monkeypatch: pytest.MonkeyPatch, tmp_path, prefs_coll
) -> None:
    """No usable email on the token: refuse any client-supplied email (422); never store a foreign address."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    tok = _auditor_token_no_email(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/notifications/preferences",
            headers={"Authorization": f"Bearer {tok}"},
            json={"email": "other@evil.example", "categories": {}},
        )
    assert r.status_code == 422, r.text
    stored = prefs_coll.docs.get("nadia")
    if stored:
        assert stored.get("email") != "other@evil.example"
