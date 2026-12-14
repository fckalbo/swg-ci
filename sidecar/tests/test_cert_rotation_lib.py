"""Unit tests for scripts/cert_rotation_lib.py (expiry and identity helpers)."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

import cert_rotation_lib as crl  # noqa: E402


def test_days_to_expiry_fractional():
    """Verify days to expiry fractional."""
    now = dt.datetime(2026, 5, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
    not_after = dt.datetime(2026, 5, 3, 0, 0, 0, tzinfo=dt.timezone.utc)
    d = crl.days_to_expiry(not_after, now=now)
    assert 1.4 < d < 1.6  # ~1.5 days


def test_days_to_expiry_naive_not_after_assumed_utc():
    """Verify days to expiry naive not after assumed utc."""
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    naive = dt.datetime(2026, 1, 11)  # no tz
    d = crl.days_to_expiry(naive, now=now)
    assert d == pytest.approx(10.0, abs=0.001)


def _issue_self_signed(cn: str, san_dns: str | None) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        .not_valid_after(dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc))
    )
    if san_dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san_dns)]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256())


def test_primary_identity_prefers_san():
    """Verify primary identity prefers san."""
    cert = _issue_self_signed("wrong.example", "app.example.com")
    assert crl.primary_identity_dns(cert) == "app.example.com"


def test_primary_identity_falls_back_to_cn():
    """Verify primary identity falls back to cn."""
    cert = _issue_self_signed("Only.CN.EXAMPLE", None)
    assert crl.primary_identity_dns(cert) == "only.cn.example"
