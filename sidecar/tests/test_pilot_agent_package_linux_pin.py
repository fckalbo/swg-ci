"""W7-LINUX P1a: the Linux bundle carries this appliance's pin, and nothing offers an unproven agent.

The agent refuses to enrol from a bundle without ``ca.crt`` and ``box-public-key.pem`` (F-002 /
F-022). The Windows builder injects both and refuses a missing or bad CA; the Linux builder zipped
the package directory as it was, so a current agent could not enrol from it. The Linux agent is
also not proven yet: until its release flag is set the appliance neither lists nor serves it, and
the macOS agent is refused outright. Keys and CAs here are generated; nothing is a real key.
"""

from __future__ import annotations

import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.app.pilot import agent_package
from sidecar.tests.test_admin_routes_coverage import _audit_setup
from sidecar.tests.test_agent_package_appliance_ca import LAB_CA, _ca_pem
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps
from sidecar.tests.test_pilot_agent_package import _mock_box_identity

RELEASE_FLAG = "SWG_AGENT_LINUX_RELEASED"


@pytest.fixture(autouse=True)
def _data_address(monkeypatch: pytest.MonkeyPatch) -> None:
    """W7-LINUX L7: a Linux bundle names the appliance's data address (appliance-address.json)."""
    from sidecar.app import config

    monkeypatch.setattr(config, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config, "SWG_DATA_IP", "203.0.113.79")


def _box_pem() -> bytes:
    return Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _linux_package(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    pkg = tmp_path / "SWG-Agent-Linux"
    pkg.mkdir()
    (pkg / "swg-agent").write_bytes(b"bin")
    (pkg / "swg-agent-cli").write_bytes(b"cli")
    (pkg / "ca.crt").write_bytes(LAB_CA)  # left by the packager: never shipped
    (pkg / "box-public-key.pem").write_bytes(_box_pem())  # left by the packager, or planted
    monkeypatch.setenv("SWG_AGENT_LINUX_DIR", str(pkg))
    return pkg


def _appliance_ca(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> bytes:
    certs = tmp_path / "certs"
    certs.mkdir()
    pem = _ca_pem()
    (certs / "ca.crt").write_bytes(pem)
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    return pem


def _zip_files(payload: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(BytesIO(payload)) as zf:
        names = zf.namelist()
        assert len(names) == len(set(names)), names
        return {name: zf.read(name) for name in names}


# --- not released: neither listed nor served ---------------------------------------------------


def test_linux_agent_is_not_offered_until_released(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _linux_package(monkeypatch, tmp_path)
    _appliance_ca(monkeypatch, tmp_path)
    monkeypatch.delenv(RELEASE_FLAG, raising=False)
    info = agent_package.agent_linux_info()
    assert info["available"] is False
    assert info["released"] is False
    assert info["reason"] == "not_released"
    assert "not available yet" in info["message"]
    with pytest.raises(FileNotFoundError, match="not available yet"):
        agent_package.build_linux_agent_zip_bytes(box_public_pem=_box_pem())


def test_no_systemsagent_wording(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SWG_AGENT_LINUX_DIR", raising=False)
    monkeypatch.delenv("SWG_AGENT_DARWIN_DIR", raising=False)
    for info in agent_package.agent_packages_summary().values():
        assert "SystemsAgent" not in str(info.get("message") or "")


# --- released: the bundle carries the pin, exactly like the Windows one -------------------------


def test_released_linux_bundle_carries_the_appliance_pin(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _linux_package(monkeypatch, tmp_path)
    appliance_ca = _appliance_ca(monkeypatch, tmp_path)
    monkeypatch.setenv(RELEASE_FLAG, "1")
    key = _box_pem()
    payload, filename = agent_package.build_linux_agent_zip_bytes(box_public_pem=key)
    assert filename == "SWG-Agent-Linux.zip"
    files = _zip_files(payload)
    assert files["ca.crt"] == appliance_ca  # never the packaged lab CA
    assert files["box-public-key.pem"] == key  # never the packaged or planted key
    assert files["swg-agent"] == b"bin"
    info = agent_package.agent_linux_info()
    assert info["available"] is True and info["released"] is True and info["ca_available"] is True


def test_released_linux_bundle_keeps_subdirectories(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pkg = _linux_package(monkeypatch, tmp_path)
    (pkg / "native").mkdir()
    (pkg / "native" / "helper").write_bytes(b"h")
    _appliance_ca(monkeypatch, tmp_path)
    monkeypatch.setenv(RELEASE_FLAG, "1")
    payload, _ = agent_package.build_linux_agent_zip_bytes(box_public_pem=_box_pem())
    assert _zip_files(payload)["native/helper"] == b"h"


def test_released_linux_bundle_refused_without_appliance_ca(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _linux_package(monkeypatch, tmp_path)
    certs = tmp_path / "certs"
    certs.mkdir()
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    monkeypatch.setenv(RELEASE_FLAG, "1")
    with pytest.raises(FileNotFoundError) as exc:
        agent_package.build_linux_agent_zip_bytes(box_public_pem=_box_pem())
    assert "Cannot build the Linux agent bundle" in str(exc.value)
    assert str(certs / "ca.crt") in str(exc.value)
    info = agent_package.agent_linux_info()
    assert info["available"] is False and info["reason"] == "ca_missing"


def test_released_linux_bundle_refused_with_a_bad_ca(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _linux_package(monkeypatch, tmp_path)
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "ca.crt").write_bytes(LAB_CA)  # not a parseable certificate
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    monkeypatch.setenv(RELEASE_FLAG, "1")
    with pytest.raises(ValueError, match="Cannot build the Linux agent bundle"):
        agent_package.build_linux_agent_zip_bytes(box_public_pem=_box_pem())


def test_released_linux_bundle_refused_without_or_with_a_bad_box_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _linux_package(monkeypatch, tmp_path)
    _appliance_ca(monkeypatch, tmp_path)
    monkeypatch.setenv(RELEASE_FLAG, "1")
    ec_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    for bad in (None, ec_pem, b"not a key"):
        with pytest.raises(ValueError, match="appliance key"):
            agent_package.build_linux_agent_zip_bytes(box_public_pem=bad)


# --- macOS: refused ------------------------------------------------------------------------------


def test_macos_agent_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pkg = tmp_path / "SWG-Agent-Darwin"
    pkg.mkdir()
    (pkg / "swg-agent").write_bytes(b"bin")
    monkeypatch.setenv("SWG_AGENT_DARWIN_DIR", str(pkg))
    _appliance_ca(monkeypatch, tmp_path)
    monkeypatch.setenv(RELEASE_FLAG, "1")  # the Linux flag never releases macOS
    info = agent_package.agent_darwin_info()
    assert info["available"] is False
    assert info["reason"] == "not_supported"
    with pytest.raises(FileNotFoundError, match="not available"):
        agent_package.build_darwin_agent_zip_bytes()


# --- the download routes -------------------------------------------------------------------------


def _admin_get(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, path: str):
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        return client.get(path, headers={"Authorization": f"Bearer {tok}"})


def test_linux_download_route_refuses_until_released(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _linux_package(monkeypatch, tmp_path)
    _appliance_ca(monkeypatch, tmp_path)
    _mock_box_identity(monkeypatch)
    monkeypatch.delenv(RELEASE_FLAG, raising=False)
    r = _admin_get(monkeypatch, tmp_path, "/admin/endpoints/linux-agent/download")
    assert r.status_code == 503
    assert "not available yet" in r.json()["detail"]


def test_linux_download_route_ships_the_pin_once_released(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _linux_package(monkeypatch, tmp_path)
    appliance_ca = _appliance_ca(monkeypatch, tmp_path)
    _mock_box_identity(monkeypatch)
    monkeypatch.setenv(RELEASE_FLAG, "1")
    r = _admin_get(monkeypatch, tmp_path, "/admin/endpoints/linux-agent/download")
    assert r.status_code == 200, r.text
    files = _zip_files(r.content)
    assert files["ca.crt"] == appliance_ca
    assert files["box-public-key.pem"].startswith(b"-----BEGIN PUBLIC KEY-----")
    assert files["box-public-key.pem"] != (tmp_path / "SWG-Agent-Linux" / "box-public-key.pem").read_bytes()


def test_macos_download_route_refuses(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pkg = tmp_path / "SWG-Agent-Darwin"
    pkg.mkdir()
    (pkg / "swg-agent").write_bytes(b"bin")
    monkeypatch.setenv("SWG_AGENT_DARWIN_DIR", str(pkg))
    r = _admin_get(monkeypatch, tmp_path, "/admin/endpoints/darwin-agent/download")
    assert r.status_code == 503
