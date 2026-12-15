"""W4-S / F-085: Lite stays honest (no_bundle) when the agent bundle is absent.

Presence is only an on-disk package directory with required files. Shipping
``pilot-connector/`` / ``scripts/pilot/`` in the image allowlist must never make
``agent_package_info`` claim a downloadable bundle.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app.pilot import agent_package
from sidecar.tests.test_agent_package_appliance_ca import _ca_pem


def _certs(tmp_path: Path) -> Path:
    certs = tmp_path / "certs"
    certs.mkdir(exist_ok=True)
    (certs / "ca.crt").write_bytes(_ca_pem())
    return certs


@pytest.fixture
def appliance(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "10.213.3.15")
    return monkeypatch


def test_lite_no_bundle_when_env_unset(appliance: pytest.MonkeyPatch, tmp_path: Path) -> None:
    appliance.delenv("SWG_AGENT_WINDOWS_DIR", raising=False)
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path)))
    info = agent_package.agent_package_info()
    assert info["available"] is False
    assert info["reason"] == "no_bundle"
    assert info["ca_available"] is True


def test_source_tree_pilot_connector_is_not_a_bundle(
    appliance: pytest.MonkeyPatch, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pointing at the Go source tree must not look like a Windows package."""
    root = Path(__file__).resolve().parents[2]
    pilot = root / "pilot-connector"
    assert pilot.is_dir()
    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(pilot))
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path)))
    info = agent_package.agent_package_info()
    assert info["available"] is False
    assert info["reason"] in {"no_bundle", "bundle_incomplete"}
    assert info["available"] is False


def test_empty_baked_dir_is_incomplete_not_available(
    appliance: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    empty = tmp_path / "SWG-Agent-Windows"
    empty.mkdir()
    appliance.setenv("SWG_AGENT_WINDOWS_DIR", str(empty))
    appliance.setenv("SWG_CERTS_DIR", str(_certs(tmp_path)))
    info = agent_package.agent_package_info()
    assert info["available"] is False
    assert info["reason"] == "bundle_incomplete"
    assert info["ca_available"] is True


def test_baked_default_constant_documented() -> None:
    """Appliance default bake path is named; never auto-claimed without files."""
    assert hasattr(agent_package, "BAKED_WINDOWS_AGENT_DIR")
    assert agent_package.BAKED_WINDOWS_AGENT_DIR.endswith("SWG-Agent-Windows")
