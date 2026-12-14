"""Backend audit 2026-11: production edge cases for hostnames, licences and seats.

Passing tests pin behaviour a customer box relies on. ``xfail(strict=True)`` tests pin a
known bug from ``backend-audit.md`` (ID in the reason): they turn into a failure (XPASS)
the day the bug is fixed, so whoever fixes it removes the marker.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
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
from sidecar.app.categories.service import normalize_domain as categories_normalize
from sidecar.app.classifier_utils import (
    extract_hostname,
    normalize_hostname_idna,
    www_alias_hosts,
)
from sidecar.app.licensing import revocation, verify
from sidecar.app.licensing.schema import LicenseStatus
from sidecar.app.pilot.license_view import endpoint_consumes_seat

# ---------------------------------------------------------------- hostnames


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("HTTP://EXAMPLE.COM./path", "example.com"),
        ("https://Example.com:8443/x", "example.com"),
        ("https://bücher.example/", "xn--bcher-kva.example"),
        ("https://xn--bcher-kva.example/", "xn--bcher-kva.example"),
        ("https://example。com/", "example.com"),  # ideographic full stop (UTS-46)
        ("not a url", ""),
        ("", ""),
    ],
)
def test_extract_hostname_normalises_case_dot_idn(url: str, expected: str) -> None:
    assert extract_hostname(url) == expected


@pytest.mark.xfail(strict=True, reason="BE-S01: userinfo before @ is taken as the host")
@pytest.mark.parametrize(
    "url",
    ["http://good.example:x@evil.example/", "http://good.example@evil.example/"],
)
def test_extract_hostname_ignores_userinfo(url: str) -> None:
    assert extract_hostname(url) == "evil.example"


@pytest.mark.xfail(strict=True, reason="BE-S02: IPv6 literal split on ':' becomes '[2001'")
def test_extract_hostname_ipv6_literal() -> None:
    assert extract_hostname("http://[2001:db8::1]:8080/") == "2001:db8::1"


def test_www_alias_folds_only_first_www_label() -> None:
    assert set(www_alias_hosts("WWW.Example.COM.")) == {"www.example.com", "example.com"}
    assert set(www_alias_hosts("example.com")) == {"example.com", "www.example.com"}


def test_www_alias_skips_ipv4_literal() -> None:
    assert www_alias_hosts("10.0.0.1") == ["10.0.0.1"]


@pytest.mark.xfail(strict=True, reason="BE-S03: category store keeps trailing dot / U-label")
@pytest.mark.parametrize("raw", ["example.com.", "Bücher.example"])
def test_category_domain_normaliser_matches_classify(raw: str) -> None:
    assert categories_normalize(raw) == normalize_hostname_idna(raw)


def test_category_domain_normaliser_strips_url_and_port() -> None:
    assert categories_normalize("https://Shop.Example:8443/cart") == "shop.example"


# ---------------------------------------------------------------- licence time window


def _pem_pair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    return (
        private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
    )


ISSUED = 1_700_000_000
EXPIRES = 1_800_000_000
GRACE = EXPIRES + 7 * 86400


def _payload(**overrides):
    base = {
        "lic_id": "lic-edge-1",
        "deployment_id": "default",
        "issued_at": ISSUED,
        "expires_at": EXPIRES,
        "grace_until": GRACE,
        "max_users": 25,
        "max_endpoints": 25,
        "enabled_features": ["category_blocking"],
        "pack_type": "business",
        "jti": "jti-edge-1",
        "issuer": "amastan-vendor",
    }
    base.update(overrides)
    return base


@pytest.fixture
def signer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = _pem_pair()
    pub_path = tmp_path / "vendor_ed25519.pub"
    pub_path.write_text(pub, encoding="utf-8")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(pub_path))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEYRING_DIR", "")
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_REVOKED_PATH", str(tmp_path / "absent.json"))
    verify._load_vendor_public_key.cache_clear()
    revocation.clear_revoked_cache()

    def sign(**overrides) -> str:
        return verify.issue_license_token_for_tests(
            _payload(**overrides), private_key_pem=priv, kid="amastan-2026-1"
        )

    yield sign, str(pub_path)
    verify._load_vendor_public_key.cache_clear()
    revocation.clear_revoked_cache()


@pytest.mark.parametrize(
    ("now", "status"),
    [
        (EXPIRES, LicenseStatus.ACTIVE),
        (EXPIRES + 1, LicenseStatus.GRACE),
        (GRACE, LicenseStatus.GRACE),
        (GRACE + 1, LicenseStatus.EXPIRED),
    ],
)
def test_licence_expiry_and_grace_boundaries(signer, now: int, status: LicenseStatus) -> None:
    sign, pub = signer
    _, got, _ = verify.verify_license_token(sign(), public_key_path=pub, now=now)
    assert got == status


def test_edited_licence_payload_is_invalid(signer) -> None:
    sign, pub = signer
    token = sign()
    prefix, head, body, sig = token.split(".")
    import base64

    raw = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    raw["max_users"] = 500
    forged = base64.urlsafe_b64encode(json.dumps(raw).encode()).decode().rstrip("=")
    _, got, _ = verify.verify_license_token(f"{prefix}.{head}.{forged}.{sig}", public_key_path=pub, now=ISSUED + 1)
    assert got == LicenseStatus.INVALID


def test_garbage_licence_is_invalid_not_500(signer) -> None:
    _, pub = signer
    for token in ["", "a.b", "SWG-LIC-v2.a.b.c", "SWG-LIC-v2.!!!.???.***"]:
        _, got, _ = verify.verify_license_token(token, public_key_path=pub, now=ISSUED + 1)
        assert got == LicenseStatus.INVALID


@pytest.mark.xfail(strict=True, reason="BE-S13: issued_at in the future is not checked (clock behind)")
def test_licence_issued_in_future_is_not_active(signer) -> None:
    sign, pub = signer
    _, got, _ = verify.verify_license_token(sign(), public_key_path=pub, now=ISSUED - 30 * 86400)
    assert got != LicenseStatus.ACTIVE


# ---------------------------------------------------------------- revocation file shapes


@pytest.mark.xfail(strict=True, reason="BE-S14: a JSON list in revoked.json raises AttributeError")
def test_revocation_file_list_shape_does_not_raise(tmp_path: Path) -> None:
    path = tmp_path / "revoked.json"
    path.write_text("[]", encoding="utf-8")
    revocation.clear_revoked_cache()
    try:
        assert revocation.revocation_reason("jti-1", "lic-1", path=str(path)) is None
    finally:
        revocation.clear_revoked_cache()


@pytest.mark.xfail(strict=True, reason="BE-S14: a string revoked_jtis is iterated per character")
def test_revocation_string_field_is_not_per_character(tmp_path: Path) -> None:
    path = tmp_path / "revoked.json"
    path.write_text(json.dumps({"revoked_jtis": "abc"}), encoding="utf-8")
    revocation.clear_revoked_cache()
    try:
        assert revocation.revocation_reason("a", "", path=str(path)) is None
    finally:
        revocation.clear_revoked_cache()


def test_revocation_padded_ids_match(tmp_path: Path) -> None:
    path = tmp_path / "revoked.json"
    path.write_text(json.dumps({"revoked_jtis": [" jti-x "], "revoked_lic_ids": []}), encoding="utf-8")
    revocation.clear_revoked_cache()
    try:
        assert revocation.revocation_reason("jti-x", "", path=str(path))
    finally:
        revocation.clear_revoked_cache()


# ---------------------------------------------------------------- seats


NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
CUTOFF = NOW - timedelta(days=7)


def test_seat_counts_fresh_heartbeat_and_naive_datetime() -> None:
    assert endpoint_consumes_seat({"status": "active", "last_heartbeat": NOW}, stale_cutoff=CUTOFF)
    naive = (NOW - timedelta(hours=1)).replace(tzinfo=None)
    assert endpoint_consumes_seat({"status": "active", "last_heartbeat": naive}, stale_cutoff=CUTOFF)


def test_seat_not_counted_when_stale_or_inactive() -> None:
    old = NOW - timedelta(days=30)
    assert not endpoint_consumes_seat({"status": "active", "last_heartbeat": old}, stale_cutoff=CUTOFF)
    assert not endpoint_consumes_seat({"status": "revoked", "last_heartbeat": NOW}, stale_cutoff=CUTOFF)
    assert not endpoint_consumes_seat({"status": "active"}, stale_cutoff=CUTOFF)


@pytest.mark.xfail(strict=True, reason="BE-S15: ISO-string heartbeat counts as a live seat whatever its age")
def test_seat_string_heartbeat_respects_cutoff() -> None:
    doc = {"status": "active", "last_heartbeat": "2020-01-01T00:00:00+00:00"}
    assert not endpoint_consumes_seat(doc, stale_cutoff=CUTOFF)
