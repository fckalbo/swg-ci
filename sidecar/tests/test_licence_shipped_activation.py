"""rc15: Community set SWG_LICENSE_AUTO_ACTIVATE=true, which production refuses, and the
sidecar never started. SWG_LICENSE_ACTIVATE_SHIPPED activates the shipped token only."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app.licensing import bootstrap
from sidecar.app.licensing.schema import LicenseStatus

ROOT = Path(__file__).resolve().parents[2]


def _import_config(env: dict[str, str]) -> subprocess.CompletedProcess:
    child = {k: v for k, v in os.environ.items() if not k.startswith("SWG_LICENSE")}
    child.update(env)
    child["PYTHONPATH"] = str(ROOT)
    return subprocess.run([sys.executable, "-c", "import sidecar.app.config"], env=child, capture_output=True, text=True, cwd=ROOT)


def test_production_accepts_shipped_activation_but_not_auto_activate() -> None:
    base = {"ENVIRONMENT": "production", "METRICS_REQUIRE_AUTH": "true", "DEV_MODE": "false"}
    bad = _import_config({**base, "SWG_LICENSE_AUTO_ACTIVATE": "true"})
    assert bad.returncode != 0 and "SWG_LICENSE_AUTO_ACTIVATE" in bad.stderr
    ok = _import_config({**base, "SWG_LICENSE_ACTIVATE_SHIPPED": "true"})
    assert "SWG_LICENSE_AUTO_ACTIVATE must be false" not in ok.stderr


@pytest.mark.asyncio
async def test_shipped_token_is_activated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_AUTO_ACTIVATE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVATE_SHIPPED", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEY", "vendor.signed.token")
    activate = AsyncMock(return_value=SimpleNamespace(status=LicenseStatus.ACTIVE, payload=None, message=""))
    monkeypatch.setattr(bootstrap.LicenseManager, "activate", activate)
    await bootstrap.ensure_license_from_env()
    activate.assert_awaited_once_with("vendor.signed.token")


@pytest.mark.asyncio
async def test_shipped_switch_never_mints(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_AUTO_ACTIVATE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVATE_SHIPPED", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEY", "")
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    mint = lambda: pytest.fail("must not self-mint")  # noqa: E731
    monkeypatch.setattr(bootstrap, "mint_dev_license_token", mint)
    activate = AsyncMock()
    monkeypatch.setattr(bootstrap.LicenseManager, "activate", activate)
    await bootstrap.ensure_license_from_env()
    activate.assert_not_awaited()


def test_community_pack_uses_the_production_safe_switch() -> None:
    text = (ROOT / "compose/packs/community-pack.yml").read_text(encoding="utf-8")
    assert "SWG_LICENSE_ACTIVATE_SHIPPED=true" in text
    assert "- SWG_LICENSE_AUTO_ACTIVATE=true" not in text
