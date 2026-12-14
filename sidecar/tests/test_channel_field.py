"""Tests for multi-channel classify and license max_endpoints."""

from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sidecar.app.channel import channel_fail_open, normalize_channel
from sidecar.app.licensing.schema import LicensePayload
from sidecar.app.licensing.verify import issue_license_token_for_tests, verify_license_token
from sidecar.app.models import ClassifyRequest


def test_normalize_channel_defaults() -> None:
    assert normalize_channel(None) == "web"
    assert normalize_channel("") == "web"
    assert normalize_channel("EMAIL") == "email"
    assert normalize_channel("bogus") == "web"


def test_classify_request_channel_validation() -> None:
    req = ClassifyRequest(url="https://example.com", channel="api")
    assert req.channel == "api"
    with pytest.raises(ValueError):
        ClassifyRequest(url="https://example.com", channel="sms")


def test_license_payload_max_endpoints_default() -> None:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-1",
        issued_at=now - 60,
        expires_at=now + 3600,
    )
    assert payload.max_endpoints == 50


def test_license_token_without_max_endpoints_still_valid(tmp_path) -> None:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    pub_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    pub_path = tmp_path / "vendor_ed25519.pub"
    pub_path.write_text(pub_pem, encoding="utf-8")

    now = int(time.time())
    claims = {
        "lic_id": "lic-legacy",
        "issued_at": now - 60,
        "expires_at": now + 3600,
        "max_users": 10,
    }
    token = issue_license_token_for_tests(claims, private_key_pem=private_pem)
    payload, status, _msg = verify_license_token(token, public_key_path=str(pub_path))
    assert status.value == "ACTIVE"
    assert payload is not None
    assert payload.max_endpoints == 50


def test_channel_fail_open_email_default_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config

    monkeypatch.setattr(config, "FAIL_OPEN", True)
    monkeypatch.setattr(config, "FAIL_OPEN_DEGRADED", True)  # web channel reads the per-channel setting
    monkeypatch.setattr(config, "EMAIL_FAIL_OPEN", False)
    assert channel_fail_open("web") is True
    assert channel_fail_open("email") is False
