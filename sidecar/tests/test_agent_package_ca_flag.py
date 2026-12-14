"""W2-I / F-082, F-085, F-087: ``agent_package_info`` says why the bundle cannot be downloaded.

W1-E made the download refuse a bundle without this appliance's CA (503), but the info route
only said ``available``. The Admin UI needs:

- ``ca_available``: whether ``SWG_CERTS_DIR/ca.crt`` is a usable CA (the bundle must carry it);
- ``reason``: a stable code (``no_bundle`` on Lite, ``bundle_incomplete``, ``ca_missing``) so the
  button can be disabled with a plain-language reason;
- ``enroll_server_url``: ``http://<SWG_DATA_IP>:8010`` so every role that can enrol sees the
  data address and the ``Enroll-SWG-Agent.bat <code> <url>`` line, without calling the
  superadmin-only network routes. Never loopback, never derived from the request.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app.pilot import agent_package
from sidecar.tests.test_agent_package_appliance_ca import LAB_CA, _ca_pem, _package

DATA_IP = "10.213.3.15"


def _certs(tmp_path: Path, pem: bytes | None) -> Path:
    certs = tmp_path / "certs"
    certs.mkdir(exist_ok=True)
    if pem is not None:
        (certs / "ca.crt").write_bytes(pem)
    return certs


@pytest.fixture
def appliance(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    return monkeypatch


def test_ready_bundle_reports_ca_available(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path, _ca_pem())))
    info = agent_package.agent_package_info()
    assert info["available"] is True
    assert info["ca_available"] is True
    assert info["reason"] == ""


def test_missing_ca_dir_disables_with_reason(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    appliance.delenv("SWG_CERTS_DIR", raising=False)
    info = agent_package.agent_package_info()
    assert info["available"] is False
    assert info["ca_available"] is False
    assert info["reason"] == "ca_missing"
    assert "appliance CA" in info["message"]


def test_missing_ca_file_disables_with_reason(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path, None)))
    info = agent_package.agent_package_info()
    assert (info["available"], info["ca_available"], info["reason"]) == (False, False, "ca_missing")


def test_ca_that_is_not_a_certificate_disables_with_reason(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path, LAB_CA)))
    info = agent_package.agent_package_info()
    assert (info["available"], info["ca_available"], info["reason"]) == (False, False, "ca_missing")


def test_lite_without_a_bundle_says_no_bundle_and_still_reports_the_ca(
    appliance: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    appliance.delenv("SWG_AGENT_WINDOWS_DIR", raising=False)
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path, _ca_pem())))
    info = agent_package.agent_package_info()
    assert info["available"] is False
    assert info["reason"] == "no_bundle"
    assert info["ca_available"] is True


def test_lite_without_bundle_or_ca(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    appliance.delenv("SWG_AGENT_WINDOWS_DIR", raising=False)
    appliance.delenv("SWG_CERTS_DIR", raising=False)
    info = agent_package.agent_package_info()
    assert (info["available"], info["ca_available"], info["reason"]) == (False, False, "no_bundle")


def test_incomplete_bundle(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pkg = _package(tmp_path)
    (pkg / "SWG-Agent-Service.exe").unlink()
    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path, _ca_pem())))
    info = agent_package.agent_package_info()
    assert (info["available"], info["ca_available"], info["reason"]) == (False, True, "bundle_incomplete")
    assert "SWG-Agent-Service.exe" in info["message"]


def test_enroll_server_url_is_the_data_address_on_8010(appliance: pytest.MonkeyPatch) -> None:
    appliance.delenv("SWG_AGENT_WINDOWS_DIR", raising=False)
    assert agent_package.agent_package_info()["enroll_server_url"] == f"http://{DATA_IP}:8010"


@pytest.mark.parametrize("bad", ["", "127.0.0.1", "127.1.1.1", "0.0.0.0", "::1", "localhost", "data.example"])
def test_enroll_server_url_never_loopback_or_a_name(appliance: pytest.MonkeyPatch, bad: str) -> None:
    appliance.setattr(config_mod, "SWG_DATA_IP", bad)
    appliance.delenv("SWG_AGENT_WINDOWS_DIR", raising=False)
    assert agent_package.agent_package_info()["enroll_server_url"] == ""


def test_enroll_server_url_brackets_ipv6(appliance: pytest.MonkeyPatch) -> None:
    appliance.setattr(config_mod, "SWG_DATA_IP", "fd00:213::79")
    appliance.delenv("SWG_AGENT_WINDOWS_DIR", raising=False)
    assert agent_package.agent_package_info()["enroll_server_url"] == "http://[fd00:213::79]:8010"


def test_enroll_server_url_empty_outside_appliance_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    monkeypatch.delenv("SWG_AGENT_WINDOWS_DIR", raising=False)
    assert agent_package.agent_package_info()["enroll_server_url"] == ""


def test_info_route_gives_an_auditor_the_flags(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from sidecar.app import main as app_main
    from sidecar.tests.test_admin_routes_coverage import _audit_setup
    from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(_package(tmp_path)))
    appliance.delenv("SWG_CERTS_DIR", raising=False)
    _patch_lifespan_deps(appliance)
    _audit_setup(appliance)
    tok = _mint_bearer(appliance, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/endpoints/windows-agent",
            headers={"Authorization": f"Bearer {tok}", "Host": "console.evil.example"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is False
    assert body["ca_available"] is False
    assert body["reason"] == "ca_missing"
    assert body["enroll_server_url"] == f"http://{DATA_IP}:8010"
