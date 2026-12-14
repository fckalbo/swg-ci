"""HTTPS inspection decision and the ``inspect`` flag on CONNECT verdicts (R1)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.edge_policy import wasm_bundle
from sidecar.app.tls_inspect import should_inspect
from sidecar.tests.test_classify_branches import _override_identity, _patch_lifespan


@pytest.mark.parametrize(
    "target,expected",
    [
        ("https://example.com", True),
        ("example.com:443", True),
        ("https://Mail.Example.org:443", True),
        ("https://10.0.0.5:443", False),
        ("10.0.0.5:443", False),
        ("[2001:db8::1]:443", False),
        ("localhost:443", False),
        ("https://www.windowsupdate.com", False),
        ("push.apple.com:443", False),
        ("https://notapple.com", True),
    ],
)
def test_should_inspect(monkeypatch: pytest.MonkeyPatch, target: str, expected: bool) -> None:
    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", True)
    monkeypatch.delenv("SWG_TLS_INSPECT_BYPASS", raising=False)
    assert should_inspect(target) is expected


def test_operator_bypass_and_switch_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", True)
    monkeypatch.setenv("SWG_TLS_INSPECT_BYPASS", "mybank.example, .health.example")
    assert should_inspect("online.mybank.example:443") is False
    assert should_inspect("portal.health.example:443") is False
    assert should_inspect("example.com:443") is True
    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", False)
    assert should_inspect("example.com:443") is False


@pytest.mark.parametrize("enabled", [True, False])
def test_connect_verdict_carries_inspect_flag(monkeypatch: pytest.MonkeyPatch, enabled: bool) -> None:
    """The Wasm filter routes a CONNECT tunnel to the TLS bump only on inspect=true."""
    _patch_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", enabled)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/classify", json={"url": "https://x.com", "method": "CONNECT"})
            g = client.post("/classify", json={"url": "https://x.com/path", "method": "GET"})
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    assert r.status_code == 200
    assert r.json()["inspect"] is enabled
    assert "inspect" not in g.json()


@pytest.mark.parametrize("enabled", [True, False])
def test_wasm_config_carries_tls_inspect(monkeypatch: pytest.MonkeyPatch, enabled: bool) -> None:
    monkeypatch.setattr(config_mod, "TLS_INSPECTION_ENABLED", enabled)
    outer = wasm_bundle.build_wasm_plugin_config_payload(version=1, suffix_bytes=b"", shadow=False, enforce=True)
    assert outer["tls_inspect"] is enabled


@pytest.mark.parametrize("module_on,flag,expected", [(True, True, True), (False, True, False), (True, False, False)])
def test_wasm_config_carries_file_scan_flag(monkeypatch: pytest.MonkeyPatch, module_on: bool, flag: bool, expected: bool) -> None:
    """The download-scan Lua is enabled only on editions with file scanning (Community)."""
    import sidecar.app.modules as modules_mod

    monkeypatch.setattr(modules_mod, "module_enabled", lambda mod_id: module_on if mod_id == "filescan" else True)
    monkeypatch.setattr(config_mod, "FF_FILE_SCAN_ENABLED", flag)
    outer = wasm_bundle.build_wasm_plugin_config_payload(version=1, suffix_bytes=b"", shadow=False, enforce=True)
    assert outer["file_scan_enabled"] is expected
    assert outer["file_scan_max_bytes"] == int(config_mod.MAX_SCAN_SIZE_MB) * 1024 * 1024
