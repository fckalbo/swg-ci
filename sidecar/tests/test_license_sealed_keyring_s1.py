"""S1: sealed images trust only keyring ``{kid}.pub`` files (no vendor pub fallback)."""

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

from sidecar.app import config as config_mod
from sidecar.app.licensing.schema import LicenseStatus
from sidecar.app.licensing import verify

# The keyring holds a fixture key under the customer kid, never a committed config/license/keyring file: the
# founder's licence key is kid amastan-2026-2 (CTO ruling LICENCE KID), and these tests must not depend on
# which key the repo holds.
CUSTOMER_KID = "amastan-2026-2"


def _pem_pair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


def _payload() -> dict:
    now = int(time.time())
    return {
        "lic_id": "lic-s1",
        "deployment_id": "dep-s1",
        "customer_name": "S1",
        "customer_id": "cus-s1",
        "tenant_id": "global",
        "issued_at": now - 60,
        "expires_at": now + 86400,
        "max_users": 25,
        "enabled_features": [],
        "jti": "jti-s1",
    }


@pytest.fixture
def sealed_keyring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    keyring = tmp_path / "keyring"
    keyring.mkdir()
    _, fixture_pub = _pem_pair()
    (keyring / f"{CUSTOMER_KID}.pub").write_text(fixture_pub, encoding="utf-8")
    vendor_pub = tmp_path / "vendor_ed25519.pub"
    vendor_pub.write_text("-----BEGIN PUBLIC KEY-----\ninvalid\n-----END PUBLIC KEY-----\n", encoding="utf-8")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(vendor_pub))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEYRING_DIR", str(keyring))
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", True)
    verify._load_vendor_public_key.cache_clear()
    yield keyring
    verify._load_vendor_public_key.cache_clear()


def test_sealed_wrong_key_for_amastan_kid_invalid(sealed_keyring) -> None:
    wrong_priv, _ = _pem_pair()
    token = verify.issue_license_token_for_tests(_payload(), private_key_pem=wrong_priv, kid=CUSTOMER_KID)
    _, status, msg = verify.verify_license_token(token)
    assert status == LicenseStatus.INVALID
    assert "signature" in msg.lower() or "tampered" in msg.lower()


def test_sealed_unknown_kid_no_fallback(sealed_keyring) -> None:
    priv, pub = _pem_pair()
    (sealed_keyring / "other-kid.pub").write_text(pub, encoding="utf-8")
    token = verify.issue_license_token_for_tests(_payload(), private_key_pem=priv, kid="not-in-keyring")
    _, status, msg = verify.verify_license_token(token)
    assert status == LicenseStatus.INVALID
    assert "unknown licence key" in msg.lower()


@pytest.mark.parametrize("lab_kid", ["", "lab", "test"])
def test_sealed_lab_kids_invalid(sealed_keyring, lab_kid: str) -> None:
    priv, _ = _pem_pair()
    token = verify.issue_license_token_for_tests(_payload(), private_key_pem=priv, kid=lab_kid)
    _, status, _ = verify.verify_license_token(token)
    assert status == LicenseStatus.INVALID


def test_sealed_valid_token_from_keyring_pub(sealed_keyring) -> None:
    priv, pub = _pem_pair()
    kid = "customer-unit"
    (sealed_keyring / f"{kid}.pub").write_text(pub, encoding="utf-8")
    token = verify.issue_license_token_for_tests(_payload(), private_key_pem=priv, kid=kid)
    _, status, _ = verify.verify_license_token(token)
    assert status == LicenseStatus.ACTIVE