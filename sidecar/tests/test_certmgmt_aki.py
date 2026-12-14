"""F-078: issued leaves carry SKI/AKI; Admin UI default lifetime is 397 days."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtensionOID

from scripts.runtime.certmgmt import ca_store, crypto


def _write_ca(tmp_path: Path) -> tuple[Path, Path]:
    cert_pem, key_pem = crypto.generate_ca_pem(valid_days=365)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(cert_pem, encoding="utf-8")
    ca_key.write_text(key_pem, encoding="utf-8")
    return ca_crt, ca_key


def _leaf_cert(chain_pem: str) -> x509.Certificate:
    head, _sep, _rest = chain_pem.partition("-----END CERTIFICATE-----")
    pem = (head + "-----END CERTIFICATE-----\n").encode("utf-8")
    return x509.load_pem_x509_certificate(pem)


def test_issue_leaf_pem_includes_ski_and_aki(tmp_path: Path) -> None:
    ca_crt, ca_key = _write_ca(tmp_path)
    chain_pem, _key_pem = crypto.issue_leaf_pem("mgmt.example.test", ca_crt, ca_key, validity_days=30)
    leaf = _leaf_cert(chain_pem)
    ski = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    aki = leaf.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value
    assert ski.digest is not None
    assert aki.key_identifier is not None


def test_admin_ui_valid_days_default_is_397(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ADMIN_UI_VALID_DAYS", raising=False)
    assert ca_store.admin_ui_valid_days() == 397


def test_admin_ui_leaf_uses_397_day_lifetime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ADMIN_UI_VALID_DAYS", raising=False)
    ca_crt, ca_key = _write_ca(tmp_path)
    days = ca_store.admin_ui_valid_days()
    chain_pem, _ = crypto.issue_leaf_pem(
        "192.0.2.10",
        ca_crt,
        ca_key,
        ip_sans=["192.0.2.10"],
        validity_days=days,
    )
    leaf = _leaf_cert(chain_pem)
    now = datetime.now(timezone.utc)
    try:
        not_after = leaf.not_valid_after_utc
    except AttributeError:
        not_after = leaf.not_valid_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        else:
            not_after = not_after.astimezone(timezone.utc)
    delta = not_after - now
    assert timedelta(days=396) <= delta <= timedelta(days=398)