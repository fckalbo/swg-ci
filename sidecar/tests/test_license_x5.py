"""Phase 4 / X5: revoked.json (jti) + clock high-water."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sidecar.app import config as config_mod
from sidecar.app.licensing import clock_guard, revocation, verify
from sidecar.app.licensing.schema import LicenseStatus

ROOT = Path(__file__).resolve().parents[2]


def _pem_pair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


def _payload(**overrides):
    base = {
        "lic_id": "lic-x5-1",
        "deployment_id": "default",
        "issued_at": 1_700_000_000,
        "expires_at": 2_000_000_000,
        "max_users": 50,
        "max_endpoints": 50,
        "enabled_features": ["category_blocking"],
        "pack_type": "business",
        "jti": "jti-alive-1",
        "issuer": "amastan-vendor",
    }
    base.update(overrides)
    return base


@pytest.fixture
def vendor_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = _pem_pair()
    path = tmp_path / "vendor_ed25519.pub"
    path.write_text(pub, encoding="utf-8")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(path))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEYRING_DIR", "")
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", False)
    verify._load_vendor_public_key.cache_clear()
    yield priv, path
    verify._load_vendor_public_key.cache_clear()
    revocation.clear_revoked_cache()


def test_revoked_jti_refused(vendor_key, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = vendor_key
    revoked = tmp_path / "revoked.json"
    revoked.write_text(
        json.dumps({"revoked_jtis": ["jti-leaked"], "revoked_lic_ids": [], "updated_at": 1}),
        encoding="utf-8",
    )
    monkeypatch.setattr(config_mod, "SWG_LICENSE_REVOKED_PATH", str(revoked))
    revocation.clear_revoked_cache()
    token = verify.issue_license_token_for_tests(
        _payload(jti="jti-leaked"), private_key_pem=priv, kid="amastan-2026-1"
    )
    payload, status, msg = verify.verify_license_token(token, public_key_path=str(pub), now=1_800_000_000)
    assert status == LicenseStatus.INVALID
    assert "revoked" in msg.lower()
    assert payload.jti == "jti-leaked"


def test_renewal_new_jti_ok_when_old_revoked(vendor_key, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = vendor_key
    revoked = tmp_path / "revoked.json"
    revoked.write_text(
        json.dumps({"revoked_jtis": ["jti-old"], "revoked_lic_ids": [], "updated_at": 1}),
        encoding="utf-8",
    )
    monkeypatch.setattr(config_mod, "SWG_LICENSE_REVOKED_PATH", str(revoked))
    revocation.clear_revoked_cache()
    token = verify.issue_license_token_for_tests(
        _payload(lic_id="lic-x5-1", jti="jti-new"), private_key_pem=priv, kid="amastan-2026-1"
    )
    _payload_out, status, _msg = verify.verify_license_token(
        token, public_key_path=str(pub), now=1_800_000_000
    )
    assert status == LicenseStatus.ACTIVE


def test_lic_id_hard_kill(vendor_key, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = vendor_key
    revoked = tmp_path / "revoked.json"
    revoked.write_text(
        json.dumps({"revoked_jtis": [], "revoked_lic_ids": ["lic-kill"], "updated_at": 1}),
        encoding="utf-8",
    )
    monkeypatch.setattr(config_mod, "SWG_LICENSE_REVOKED_PATH", str(revoked))
    revocation.clear_revoked_cache()
    token = verify.issue_license_token_for_tests(
        _payload(lic_id="lic-kill", jti="jti-any"), private_key_pem=priv, kid="amastan-2026-1"
    )
    _p, status, msg = verify.verify_license_token(token, public_key_path=str(pub), now=1_800_000_000)
    assert status == LicenseStatus.INVALID
    assert "lic-kill" in msg


@pytest.mark.asyncio
async def test_clock_rollback_refuses(monkeypatch: pytest.MonkeyPatch):
    class FakeRedis:
        def __init__(self):
            self.store = {clock_guard.HIGHWATER_KEY: "1900000000"}

        async def get(self, key):
            return self.store.get(key)

        async def set(self, key, value):
            self.store[key] = value

    monkeypatch.setattr(clock_guard.database, "redis_client", FakeRedis())
    monkeypatch.setattr(config_mod, "SWG_LICENSE_CLOCK_SKEW_SECONDS", 300)
    reason = await clock_guard.check_and_bump_clock(1_700_000_000)
    assert reason is not None
    assert "rolled back" in reason.lower()


@pytest.mark.asyncio
async def test_clock_forward_bumps(monkeypatch: pytest.MonkeyPatch):
    class FakeRedis:
        def __init__(self):
            self.store = {clock_guard.HIGHWATER_KEY: "100"}

        async def get(self, key):
            return self.store.get(key)

        async def set(self, key, value):
            self.store[key] = value

    fake = FakeRedis()
    monkeypatch.setattr(clock_guard.database, "redis_client", fake)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_CLOCK_SKEW_SECONDS", 300)
    reason = await clock_guard.check_and_bump_clock(1_800_000_000)
    assert reason is None
    assert fake.store[clock_guard.HIGHWATER_KEY] == "1800000000"


class _KV:
    def __init__(self, **data):
        self.data = dict(data)

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value):
        self.data[key] = value

    async def incr(self, key):
        self.data[key] = int(self.data.get(key) or 0) + 1
        return self.data[key]


def _clock_client(monkeypatch, *, audit_ok: bool, role: str = "superadmin"):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from sidecar.app import admin_audit_chain
    from sidecar.app import rbac
    from sidecar.app.auth import Identity
    from sidecar.app.licensing import routes

    kv = _KV(**{clock_guard.HIGHWATER_KEY: "4000000000"})  # clock "ran ahead" to 2096
    audited: list[dict] = []

    async def fake_append(coll, *, meta_coll, user_id, tenant_id, action, details):
        if not audit_ok:
            raise RuntimeError("mongo down")
        audited.append({"action": action, "details": details, "user_id": user_id})

    monkeypatch.setattr(clock_guard.database, "redis_client", kv)
    monkeypatch.setattr(clock_guard.database, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(clock_guard.database, "admin_audit_meta_collection", object(), raising=False)
    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", fake_append)
    app = FastAPI()
    app.include_router(routes.router)

    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="root-admin", claims={}, roles=[role]
    )
    return TestClient(app), kv, audited


def test_clock_reset_audited_then_clears_rollback(monkeypatch: pytest.MonkeyPatch):
    client, kv, audited = _clock_client(monkeypatch, audit_ok=True)
    assert client.get("/admin/license/clock").json()["rolled_back"] is True
    r = client.post("/admin/license/clock/reset", json={"reason": "VM snapshot revert on lab"})
    assert r.status_code == 200, r.text
    assert r.json()["previous"] == 4_000_000_000
    assert int(kv.data[clock_guard.HIGHWATER_KEY]) < 4_000_000_000
    assert audited and audited[0]["action"] == "license.clock_reset"
    assert audited[0]["details"]["highwater"] == 4_000_000_000
    assert client.get("/admin/license/clock").json()["rolled_back"] is False


def test_clock_reset_refused_when_audit_fails(monkeypatch: pytest.MonkeyPatch):
    client, kv, _ = _clock_client(monkeypatch, audit_ok=False)
    r = client.post("/admin/license/clock/reset", json={"reason": "VM snapshot revert on lab"})
    assert r.status_code == 503
    assert kv.data[clock_guard.HIGHWATER_KEY] == "4000000000"


def test_clock_reset_needs_reason(monkeypatch: pytest.MonkeyPatch):
    client, kv, _ = _clock_client(monkeypatch, audit_ok=True)
    assert client.post("/admin/license/clock/reset", json={"reason": "x"}).status_code == 422
    assert kv.data[clock_guard.HIGHWATER_KEY] == "4000000000"


def test_clock_reset_superadmin_only(monkeypatch: pytest.MonkeyPatch):
    client, kv, audited = _clock_client(monkeypatch, audit_ok=True, role="policy_editor")
    r = client.post("/admin/license/clock/reset", json={"reason": "VM snapshot revert on lab"})
    assert r.status_code == 403
    assert kv.data[clock_guard.HIGHWATER_KEY] == "4000000000" and not audited
