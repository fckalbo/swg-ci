"""W1-E / F-022 (sidecar side): the Windows bundle ships this appliance's public CA.

``SWG_AGENT_WINDOWS_DIR`` holds whatever ``ca.crt`` the packager put there (the repo's lab
CA, F-022). The agent's :8443 probe trusts only that file, so the bundle must carry the CA
that signed ``certs/sidecar-8443.pem``: ``SWG_CERTS_DIR/ca.crt``. No fallback to the lab CA.
"""

from __future__ import annotations

import datetime as dt
import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from sidecar.app.pilot import agent_package

LAB_CA = b"-----BEGIN CERTIFICATE-----\nLABCA\n-----END CERTIFICATE-----\n"


def _ca_pem() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Appliance CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _package(tmp_path: Path) -> Path:
    pkg = tmp_path / "SWG-Agent-Windows"
    pkg.mkdir()
    for name in agent_package._REQUIRED_WINDOWS:
        (pkg / name).write_bytes(b"x" * 8)
    (pkg / "ca.crt").write_bytes(LAB_CA)
    return pkg


def _zip_ca(payload: bytes) -> bytes:
    with zipfile.ZipFile(BytesIO(payload)) as zf:
        names = zf.namelist()
        assert names.count("ca.crt") == 1
        return zf.read("ca.crt")


def test_bundle_ca_is_the_appliance_ca(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    certs = tmp_path / "certs"
    certs.mkdir()
    appliance_ca = _ca_pem()
    (certs / "ca.crt").write_bytes(appliance_ca)
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    payload, filename = agent_package.build_agent_zip_bytes()
    assert filename == "SWG-Agent-Windows.zip"
    assert _zip_ca(payload) == appliance_ca
    assert _zip_ca(payload) == (certs / "ca.crt").read_bytes()


def test_bundle_refused_without_certs_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    monkeypatch.delenv("SWG_CERTS_DIR", raising=False)
    with pytest.raises(FileNotFoundError, match="appliance CA"):
        agent_package.build_agent_zip_bytes()


def test_bundle_refused_when_appliance_ca_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    certs = tmp_path / "certs"
    certs.mkdir()
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    with pytest.raises(FileNotFoundError, match="appliance CA"):
        agent_package.build_agent_zip_bytes()


def test_bundle_refused_when_appliance_ca_not_a_certificate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "ca.crt").write_bytes(LAB_CA)
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    with pytest.raises(ValueError, match="appliance CA"):
        agent_package.build_agent_zip_bytes()


def test_download_route_tells_admin_why(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from sidecar.app import main as app_main
    from sidecar.tests.test_admin_routes_coverage import _audit_setup
    from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    monkeypatch.delenv("SWG_CERTS_DIR", raising=False)
    from sidecar.tests.test_pilot_agent_package import _mock_box_identity

    _mock_box_identity(monkeypatch)
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/endpoints/windows-agent/download", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 503
    assert "appliance CA" in r.json()["detail"]
