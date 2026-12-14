"""V2 core feature verification — licensing, categories, shadow IT."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sidecar.app.analytics.shadow_catalog import BaselineRisk, lookup_baseline
from sidecar.app.licensing.guard import require_feature
from sidecar.app.licensing.keys import category_block_key, get_licensed_tenant_key
from sidecar.app.licensing.manager import LicenseManager
from sidecar.app.licensing.schema import Feature, LicenseStatus
from sidecar.app.licensing.verify import issue_license_token_for_tests, verify_license_token
from sidecar.app.edge_policy.snapshot_builder import _strip_premium_from_manifest


def _generate_ed25519_pem_pair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        Encoding.PEM,
        PrivateFormat.PKCS8,
        NoEncryption(),
    ).decode()
    public_pem = private.public_key().public_bytes(
        Encoding.PEM,
        PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


def _base_payload(**overrides: object) -> dict:
    now = int(time.time())
    payload = {
        "lic_id": "lic-test-001",
        "deployment_id": "dep-local",
        "customer_name": "Test Corp",
        "tenant_id": "global",
        "issued_at": now - 3600,
        "expires_at": now + 86400 * 30,
        "max_users": 500,
        "enabled_features": [
            "category_blocking",
            "shadow_it_analytics",
            "msp_fleet",
        ],
        "jti": "test-jti-1",
    }
    payload.update(overrides)
    return payload


@pytest.fixture
def ed25519_keys(tmp_path: Path) -> tuple[Path, str, str]:
    private_pem, public_pem = _generate_ed25519_pem_pair()
    pub_path = tmp_path / "vendor_ed25519.pub"
    pub_path.write_text(public_pem, encoding="utf-8")
    return pub_path, private_pem, public_pem


def test_license_active_state(ed25519_keys: tuple[Path, str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    pub_path, private_pem, _ = ed25519_keys
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(pub_path))
    from sidecar.app.licensing import verify as verify_mod

    verify_mod._load_vendor_public_key.cache_clear()

    payload = _base_payload()
    token = issue_license_token_for_tests(payload, private_key_pem=private_pem)
    mgr = LicenseManager(public_key_path=str(pub_path))
    decoded, status, msg = mgr.verify_token(token)
    assert status == LicenseStatus.ACTIVE
    assert decoded.lic_id == "lic-test-001"
    assert "category_blocking" in decoded.enabled_features
    assert "active" in msg.lower()


def test_license_expired_state(ed25519_keys: tuple[Path, str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    pub_path, private_pem, _ = ed25519_keys
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(pub_path))
    from sidecar.app.licensing import verify as verify_mod

    verify_mod._load_vendor_public_key.cache_clear()

    now = int(time.time())
    payload = _base_payload(issued_at=now - 86400 * 60, expires_at=now - 3600, grace_until=now - 1800)
    token = issue_license_token_for_tests(payload, private_key_pem=private_pem)
    _, status, msg = verify_license_token(token, public_key_path=str(pub_path), now=now)
    assert status == LicenseStatus.EXPIRED
    assert "expired" in msg.lower()


def test_license_tampered_state(ed25519_keys: tuple[Path, str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    pub_path, private_pem, _ = ed25519_keys
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(pub_path))
    from sidecar.app.licensing import verify as verify_mod

    verify_mod._load_vendor_public_key.cache_clear()

    token = issue_license_token_for_tests(_base_payload(max_users=10), private_key_pem=private_pem)
    parts = token.split(".")
    assert len(parts) == 4
    tampered = ".".join([parts[0], parts[1], parts[2], parts[3][::-1]])
    _, status, msg = verify_license_token(tampered, public_key_path=str(pub_path))
    assert status == LicenseStatus.INVALID
    assert "signature" in msg.lower() or "tampered" in msg.lower()


@pytest.mark.asyncio
async def test_license_manager_activate(fake_redis, ed25519_keys, monkeypatch: pytest.MonkeyPatch) -> None:
    pub_path, private_pem, _ = ed25519_keys
    from sidecar.app import config as config_mod, database as db_mod
    from sidecar.app.licensing import verify as verify_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(pub_path))
    verify_mod._load_vendor_public_key.cache_clear()
    db_mod.redis_client = fake_redis

    token = issue_license_token_for_tests(_base_payload(), private_key_pem=private_pem)
    mgr = LicenseManager(public_key_path=str(pub_path))
    ctx = await mgr.activate(token)
    assert ctx.status == LicenseStatus.ACTIVE
    ctx2 = await mgr.get_context(force_refresh=True)
    assert ctx2.is_valid
    assert ctx2.has_feature(Feature.CATEGORY_BLOCKING)


def test_licensed_tenant_key_namespacing() -> None:
    key = get_licensed_tenant_key(
        "swg:category:block",
        "gambling",
        tenant_id="t-acme",
        lic_id="lic-demo-001",
    )
    assert key == "swg:license:lic-demo-001:tenant:t-acme:swg:category:block:gambling"
    assert category_block_key("social_media", tenant_id="t-acme", lic_id="lic-x") == (
        "swg:license:lic-x:tenant:t-acme:swg:category:block:social_media"
    )


def test_shadow_catalog_baseline_lookup() -> None:
    key, tier, score = lookup_baseline("www.dropbox.com")
    assert key == "dropbox.com"
    assert tier == BaselineRisk.HIGH
    assert score >= 70

    key2, tier2, score2 = lookup_baseline("contoso.sharepoint.com")
    assert key2 == "sharepoint.com"
    assert tier2 == BaselineRisk.LOW
    assert score2 <= 25


def test_strip_premium_from_manifest() -> None:
    manifest = {
        "version": 1,
        "premium": {"category_blocking": {"total_domains": 42}},
        "category_blocking": {"enabled": True},
    }
    cleaned = _strip_premium_from_manifest(manifest)
    assert "premium" not in cleaned
    assert "category_blocking" not in cleaned


@pytest.mark.asyncio
async def test_require_feature_raises_without_license(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import HTTPException

    from sidecar.app import config as config_mod
    from sidecar.app.licensing.schema import LicenseContext, LicenseStatus

    async def _missing() -> LicenseContext:
        return LicenseContext(status=LicenseStatus.MISSING, message="No license")

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr("sidecar.app.licensing.guard.get_license_context", _missing)

    # CATEGORY_BLOCKING is in the Community Lite default set even with no
    # licence file. Gate a pack-locked feature so MISSING still raises 402.
    dep = require_feature(Feature.DLP_SCANNING)
    missing = LicenseContext(status=LicenseStatus.MISSING, message="No license")
    with pytest.raises(HTTPException) as exc:
        await dep(ctx=missing)
    assert exc.value.status_code == 402
