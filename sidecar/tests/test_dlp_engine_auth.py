from __future__ import annotations

import pytest
from fastapi import HTTPException

from sidecar.app import config
from sidecar.app import dlp_engine_service
from sidecar.app.dlp.engine_auth import (
    MIN_INTERNAL_TOKEN_LENGTH,
    require_internal_token,
    validate_internal_token,
)


@pytest.mark.parametrize("value", [None, "", "   "])
def test_missing_or_empty_internal_token_is_rejected(value: str | None) -> None:
    with pytest.raises(ValueError, match="DLP_ENGINE_INTERNAL_TOKEN"):
        validate_internal_token(value)


def test_short_internal_token_is_rejected() -> None:
    with pytest.raises(ValueError, match=f"at least {MIN_INTERNAL_TOKEN_LENGTH} characters"):
        validate_internal_token("short")


def test_example_placeholder_is_rejected() -> None:
    with pytest.raises(ValueError, match="generated secret"):
        validate_internal_token("__SET_A_RANDOM_SECRET_32_CHARS_MIN__")


def test_valid_internal_token_is_accepted() -> None:
    token = "A" * MIN_INTERNAL_TOKEN_LENGTH
    assert validate_internal_token(token) == token


@pytest.mark.asyncio
async def test_valid_internal_token_authenticates_engine_request(monkeypatch) -> None:
    token = "A" * MIN_INTERNAL_TOKEN_LENGTH
    monkeypatch.setattr(config, "DLP_ENGINE_INTERNAL_TOKEN", token)
    assert await require_internal_token(token) is None


@pytest.mark.asyncio
async def test_missing_internal_token_returns_unavailable(monkeypatch) -> None:
    monkeypatch.setattr(config, "DLP_ENGINE_INTERNAL_TOKEN", "")
    with pytest.raises(HTTPException) as exc_info:
        await require_internal_token(x_swg_internal_token=None)
    assert exc_info.value.status_code == 503
    assert "DLP_ENGINE_INTERNAL_TOKEN" in exc_info.value.detail


@pytest.mark.asyncio
async def test_engine_startup_fails_before_connecting_without_token(monkeypatch) -> None:
    monkeypatch.setattr(config, "DLP_ENGINE_INTERNAL_TOKEN", "")
    with pytest.raises(ValueError, match="DLP_ENGINE_INTERNAL_TOKEN"):
        async with dlp_engine_service.lifespan(dlp_engine_service.app):
            pytest.fail("engine startup must reject an unset internal token")
