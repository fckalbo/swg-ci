"""W3-C2 F-096: obs_full lookup failure must fail the check, not soft-pass as not_in_edition."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app import logs_api


@pytest.mark.asyncio
async def test_obs_full_off_is_not_in_edition(monkeypatch: pytest.MonkeyPatch) -> None:
    """Quiet: module set resolves and obs_full is off → not_in_edition only."""

    def _off(_mod: str) -> bool:
        return False

    monkeypatch.setattr("sidecar.app.modules.module_enabled", _off)
    # Import path used inside _obs_full probe
    import sidecar.app.modules as modules_mod

    monkeypatch.setattr(modules_mod, "module_enabled", _off)

    with pytest.raises(HTTPException) as ei:
        logs_api._require_log_store()
    assert ei.value.status_code == 404
    detail = ei.value.detail
    assert isinstance(detail, dict)
    assert detail.get("code") == "not_in_edition"

    services = await logs_api.logs_allowed_services(_principal=AsyncMock())
    assert services.get("obs_full") is False
    assert services.get("honesty")
    assert "not part of this edition" in str(services.get("honesty")).lower()


@pytest.mark.asyncio
async def test_obs_full_lookup_failure_is_unknown_not_not_in_edition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Firing: module_enabled throws → fail the check (503/unknown), never not_in_edition."""

    def _boom(_mod: str) -> bool:
        raise RuntimeError("registry unreadable")

    import sidecar.app.modules as modules_mod

    monkeypatch.setattr(modules_mod, "module_enabled", _boom)

    with pytest.raises(HTTPException) as ei:
        logs_api._require_log_store()
    assert ei.value.status_code == 503
    detail = ei.value.detail
    if isinstance(detail, dict):
        assert detail.get("code") != "not_in_edition"
        assert detail.get("code") in {"unknown", "module_resolution_failed", "unavailable"}
    else:
        assert "not_in_edition" not in str(detail).lower()

    with pytest.raises(HTTPException) as ei2:
        await logs_api.logs_allowed_services(_principal=AsyncMock())
    assert ei2.value.status_code == 503
    d2 = ei2.value.detail
    if isinstance(d2, dict):
        assert d2.get("code") != "not_in_edition"
