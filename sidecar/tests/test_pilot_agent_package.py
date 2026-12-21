"""Tests for Windows agent package info and download routes."""

from __future__ import annotations

import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.app.licensing.identity import BoxIdentity
from sidecar.app.pilot import agent_package
from sidecar.tests.test_agent_package_appliance_ca import _ca_pem
from sidecar.tests.test_admin_routes_coverage import _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _write_minimal_package(tmp_path: Path) -> Path:
    pkg = tmp_path / "SWG-Agent-Windows"
    pkg.mkdir()
    for name in agent_package._REQUIRED_WINDOWS:
        (pkg / name).write_bytes(b"x" * 8)
    (pkg / "README.txt").write_text("test", encoding="utf-8")
    return pkg


def _mock_box_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    key = Ed25519PrivateKey.generate()
    box = BoxIdentity(
        deployment_id="dep-0123456789abcdef",
        private_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        public_pem=key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        created_at=0,
    )
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(return_value=box))


def _write_appliance_ca(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> bytes:
    """W1-E / F-022: the bundle ships SWG_CERTS_DIR/ca.crt, so the build needs a real PEM CA."""
    certs = tmp_path / "certs"
    certs.mkdir()
    pem = _ca_pem()
    (certs / "ca.crt").write_bytes(pem)
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    return pem


def test_agent_package_info_available(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    pkg = _write_minimal_package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    _write_appliance_ca(monkeypatch, tmp_path)
    info = agent_package.agent_package_info()
    assert info["available"] is True
    assert info["bytes"] > 0
    assert info["download_filename"] == "SWG-Agent-Windows.zip"


def test_build_agent_zip_bytes(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    pkg = _write_minimal_package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    appliance_ca = _write_appliance_ca(monkeypatch, tmp_path)
    payload, filename = agent_package.build_agent_zip_bytes()
    assert filename == "SWG-Agent-Windows.zip"
    with zipfile.ZipFile(BytesIO(payload)) as zf:
        names = set(zf.namelist())
        assert zf.read("ca.crt") == appliance_ca
    assert "SWG-Agent.exe" in names
    assert "Install-SWG-Agent.bat" in names


def test_build_agent_zip_refused_without_appliance_ca(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """No appliance CA: the build is refused and the message tells the admin why and what to do."""
    pkg = _write_minimal_package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    certs = tmp_path / "certs"
    certs.mkdir()
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    with pytest.raises(FileNotFoundError) as exc:
        agent_package.build_agent_zip_bytes()
    msg = str(exc.value)
    assert "Cannot build the Windows agent bundle" in msg
    assert "appliance CA" in msg and str(certs / "ca.crt") in msg
    assert "stack prepare" in msg


def test_build_linux_agent_zip_includes_native_subdir(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    pkg = tmp_path / "SWG-Agent-Linux"
    pkg.mkdir()
    (pkg / "swg-agent").write_bytes(b"bin")
    native = pkg / "native"
    native.mkdir()
    (native / "fanotifyd").write_bytes(b"fan")
    (native / "nft").write_bytes(b"nft")
    monkeypatch.setenv("SWG_AGENT_LINUX_DIR", str(pkg))
    # W7-LINUX P1a: a Linux bundle is built only once released, and carries the appliance pin.
    monkeypatch.setenv("SWG_AGENT_LINUX_RELEASED", "1")
    # W7-LINUX L7: and the appliance's data address (appliance-address.json).
    monkeypatch.setattr(agent_package.config, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(agent_package.config, "SWG_DATA_IP", "203.0.113.79")
    appliance_ca = _write_appliance_ca(monkeypatch, tmp_path)
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    payload, filename = agent_package.build_linux_agent_zip_bytes(box_public_pem=key)
    assert filename == "SWG-Agent-Linux.zip"
    with zipfile.ZipFile(BytesIO(payload)) as zf:
        names = set(zf.namelist())
        assert zf.read("ca.crt") == appliance_ca
        assert zf.read("box-public-key.pem") == key
    assert "swg-agent" in names
    assert "native/fanotifyd" in names
    assert "native/nft" in names


# policy_editor satisfies auditor-level reads (rbac.principal_has_required_role); a plain user must not.
@pytest.mark.parametrize("roles,expected", [(["auditor"], 200), (["policy_editor"], 200), (["user"], 403)])
def test_windows_agent_info_rbac(
    monkeypatch: pytest.MonkeyPatch, tmp_path, roles: list[str], expected: int
) -> None:
    pkg = _write_minimal_package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    _write_appliance_ca(monkeypatch, tmp_path)
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=roles)
    with TestClient(app_main.app) as client:
        r = client.get("/admin/endpoints/windows-agent", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == expected
    if expected == 200:
        assert r.json()["available"] is True


@pytest.mark.parametrize("roles,expected", [(["admin"], 200), (["auditor"], 403)])
def test_windows_agent_download_rbac(
    monkeypatch: pytest.MonkeyPatch, tmp_path, roles: list[str], expected: int
) -> None:
    pkg = _write_minimal_package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    _write_appliance_ca(monkeypatch, tmp_path)
    if expected == 200:
        _mock_box_identity(monkeypatch)
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=roles)
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/endpoints/windows-agent/download",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == expected
    if expected == 200:
        assert r.headers.get("content-type", "").startswith("application/zip")
        assert "SWG-Agent-Windows.zip" in r.headers.get("content-disposition", "")


def test_agent_package_info_says_why_without_appliance_ca(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Fix round 2 (P3-4): the info the Download button reads says the bundle cannot be built, and why."""
    pkg = _write_minimal_package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    monkeypatch.delenv("SWG_CERTS_DIR", raising=False)
    info = agent_package.agent_package_info()
    assert info["available"] is False
    assert "Cannot build the Windows agent bundle" in info["message"]
    assert "appliance CA" in info["message"]
    assert info["files"]  # the packaged files are still listed
