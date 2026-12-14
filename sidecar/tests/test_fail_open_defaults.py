"""CR-004/005/006: fail-closed defaults; explicit true remains opt-in."""

from __future__ import annotations

import importlib

import pytest

from sidecar.app import config as config_mod


def test_fail_open_defaults_are_closed() -> None:
    assert config_mod.FAIL_OPEN is False
    assert config_mod.API_FAIL_OPEN is False
    # DLP edge-AI scanner stays fail-open: closed = DLP BLOCK on scanner outage (prevent), not claimed (Option-3).
    assert config_mod.SWG_AI_FAIL_OPEN is True
    assert config_mod.EMAIL_FAIL_OPEN is False
    assert config_mod.WASM_FAIL_OPEN is False


def test_fail_open_on_degraded_defaults_closed() -> None:
    assert config_mod.fail_open_on_degraded() is False
    assert config_mod.fail_open_on_degraded(channel="web") is False
    assert config_mod.fail_open_on_degraded(channel="api") is False
    assert config_mod.fail_open_on_degraded(channel="email") is False
    assert config_mod.fail_open_on_degraded(wasm=True) is False


def test_explicit_fail_open_true_still_opts_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAIL_OPEN", "true")
    monkeypatch.setenv("API_FAIL_OPEN", "true")
    monkeypatch.setenv("SWG_AI_FAIL_OPEN", "1")
    import sidecar.app.config as cfg

    reloaded = importlib.reload(cfg)
    try:
        assert reloaded.FAIL_OPEN is True
        assert reloaded.API_FAIL_OPEN is True
        assert reloaded.SWG_AI_FAIL_OPEN is True
    finally:
        monkeypatch.delenv("FAIL_OPEN", raising=False)
        monkeypatch.delenv("API_FAIL_OPEN", raising=False)
        monkeypatch.delenv("SWG_AI_FAIL_OPEN", raising=False)
        importlib.reload(cfg)


def test_no_hardcoded_admin_bootstrap_password() -> None:
    src = open(config_mod.__file__, encoding="utf-8").read()
    assert "CHANGE_ME_LAB_PASSWORD" not in src
