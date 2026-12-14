"""Validation for operator-supplied CA / leaf certificate parameters."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import params as cert_params  # noqa: E402
from sidecar.app.certificates import CaStageBody, LeafRotateBody  # noqa: E402


def test_ca_params_requires_common_name():
    with pytest.raises(cert_params.ParamError, match="common_name"):
        cert_params.validate_ca_params({})
    with pytest.raises(cert_params.ParamError, match="common_name"):
        cert_params.validate_ca_params({"common_name": "   "})


def test_ca_params_rejects_bad_country_and_huge_validity():
    with pytest.raises(cert_params.ParamError, match="country"):
        cert_params.validate_ca_params({"common_name": "Lab CA", "country": "USA"})
    with pytest.raises(cert_params.ParamError, match="validity_years"):
        cert_params.validate_ca_params({"common_name": "Lab CA", "validity_years": 99})
    with pytest.raises(cert_params.ParamError, match="key_size"):
        cert_params.validate_ca_params({"common_name": "Lab CA", "key_size": 1024})


def test_ca_params_happy_path_defaults():
    out = cert_params.validate_ca_params(
        {
            "common_name": "Custom MITM CA",
            "organization": "Acme",
            "country": "gb",
        }
    )
    assert out["common_name"] == "Custom MITM CA"
    assert out["organization"] == "Acme"
    assert out["country"] == "GB"
    assert out["validity_years"] == 10
    assert out["key_size"] == 2048


def test_leaf_params_empty_is_legacy():
    assert cert_params.validate_leaf_params(None) == {}
    assert cert_params.validate_leaf_params({}) == {}
    assert cert_params.validate_leaf_params({"dns_sans": [], "ip_sans": []}) == {}


def test_leaf_params_rejects_bad_ip_and_validity():
    with pytest.raises(cert_params.ParamError, match="ip_sans"):
        cert_params.validate_leaf_params({"ip_sans": ["not-an-ip"]})
    with pytest.raises(cert_params.ParamError, match="validity_days"):
        cert_params.validate_leaf_params({"validity_days": 9000})


def test_leaf_params_accepts_sans():
    out = cert_params.validate_leaf_params(
        {
            "common_name": "swg.local",
            "dns_sans": ["swg.local", "localhost"],
            "ip_sans": ["127.0.0.1"],
            "validity_days": 45,
        }
    )
    assert out["common_name"] == "swg.local"
    assert out["dns_sans"] == ["swg.local", "localhost"]
    assert out["ip_sans"] == ["127.0.0.1"]
    assert out["validity_days"] == 45


def test_sidecar_ca_stage_body_validation():
    with pytest.raises(ValidationError):
        CaStageBody(common_name="")
    with pytest.raises(ValidationError):
        CaStageBody(common_name="OK", country="XYZ")
    with pytest.raises(ValidationError):
        CaStageBody(common_name="OK", validity_years=50)
    ok = CaStageBody(common_name="Lab CA", country="us", key_size=4096)
    assert ok.country == "US"
    assert ok.key_size == 4096


def test_sidecar_leaf_body_empty_payload():
    assert LeafRotateBody().to_payload() == {}
    body = LeafRotateBody(dns_sans="a.example, b.example", ip_sans=["10.0.0.1"])
    payload = body.to_payload()
    assert payload["dns_sans"] == ["a.example", "b.example"]
    assert payload["ip_sans"] == ["10.0.0.1"]


def test_generate_ca_pem_uses_operator_fields(tmp_path):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    from certmgmt.crypto import generate_ca_pem

    pem, key = generate_ca_pem(
        common_name="Operator Root CA",
        valid_days=365,
        organization="Acme Corp",
        organizational_unit="Security",
        country="DE",
        key_size=2048,
    )
    assert "BEGIN CERTIFICATE" in pem
    assert "BEGIN PRIVATE KEY" in key
    cert = x509.load_pem_x509_certificate(pem.encode())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "Operator Root CA"
    assert cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value == "Acme Corp"
    assert cert.subject.get_attributes_for_oid(NameOID.COUNTRY_NAME)[0].value == "DE"


def test_issue_leaf_pem_includes_sans(tmp_path):
    from cryptography import x509

    from certmgmt.crypto import generate_ca_pem, issue_leaf_pem

    ca_pem, ca_key = generate_ca_pem(common_name="Tmp CA", valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key_path = tmp_path / "ca.key"
    ca_crt.write_text(ca_pem)
    ca_key_path.write_text(ca_key)

    chain, _leaf_key = issue_leaf_pem(
        "swg.local",
        ca_crt,
        ca_key_path,
        dns_sans=["gateway.lab", "localhost"],
        ip_sans=["192.168.122.79"],
        validity_days=14,
    )
    leaf = x509.load_pem_x509_certificate(chain.encode())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns = {n.value for n in san if isinstance(n, x509.DNSName)}
    ips = {str(n.value) for n in san if isinstance(n, x509.IPAddress)}
    assert "swg.local" in dns
    assert "gateway.lab" in dns
    assert "192.168.122.79" in ips


def test_start_ca_rotation_stages_custom_cn(tmp_path):
    from certmgmt import ca_lifecycle

    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text("placeholder")
    ca_key.write_text("placeholder")

    meta = ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "Staged Lab CA", "country": "US", "validity_years": 5},
    )
    assert meta["status"] == "pending_confirm"
    assert meta["subject_cn"] == "Staged Lab CA"
    assert meta["fingerprint_sha256"]
    assert ":" in meta["fingerprint_sha256"]
    staged = tmp_path / ".ca-rotate" / "ca.crt.new"
    assert staged.is_file()
    state = ca_lifecycle.rotation_state(ca_crt)
    assert state["status"] == "pending_confirm"
    assert state["fingerprint_sha256"] == meta["fingerprint_sha256"]
