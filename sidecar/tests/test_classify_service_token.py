"""Short-lived classify JWT mint / parse / refresh and classify-auth failure mapping."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock

import jwt
import pytest
from fastapi import HTTPException

from sidecar.app import auth as auth_mod
from sidecar.app import classify_service_token as cst
from sidecar.app import config as config_mod
from sidecar.app import jwt_tokens


def test_placeholder_and_missing_are_not_usable() -> None:
    assert cst.is_placeholder_classify_jwt("") is True
    assert cst.is_placeholder_classify_jwt("REDACTED") is True
    assert cst.is_placeholder_classify_jwt("REPLACE_AT_DEPLOY") is True
    assert cst.classify_token_usable("") is False
    assert cst.classify_token_usable("REDACTED") is False


def test_peek_and_usable_respects_aud_and_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 10, 25, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(config_mod, "JWT_AUDIENCE_CLASSIFY", "swg-classify")
    monkeypatch.setattr(config_mod, "CLASSIFY_SERVICE_TOKEN_REFRESH_SKEW_SECONDS", 60)

    def _tok(*, aud: str = "swg-classify", exp_delta: int = 600) -> str:
        return jwt.encode(
            {"sub": "envoy-wasm", "aud": aud, "exp": int((now + timedelta(seconds=exp_delta)).timestamp())},
            "secret",
            algorithm="HS256",
        )

    assert cst.classify_token_usable(_tok(), now=now) is True
    assert cst.classify_token_usable(_tok(aud="swg-admin-api"), now=now) is False
    assert cst.classify_token_usable(_tok(exp_delta=30), now=now) is False
    assert cst.classify_token_usable(_tok(exp_delta=-10), now=now) is False


def test_issue_classify_service_token_is_short_lived(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(jwt_tokens, "_load_jwt_private_key", lambda: "pem")
    monkeypatch.setattr(jwt_tokens, "infer_signing_algorithm_from_private_pem", lambda _pem: "RS256")
    monkeypatch.setattr(jwt_tokens.config, "CLASSIFY_SERVICE_TOKEN_TTL_SECONDS", 900)
    monkeypatch.setattr(jwt_tokens.config, "JWT_AUDIENCE_CLASSIFY", "swg-classify")

    def _encode(payload: dict[str, Any], _pem: str, algorithm: str) -> str:
        captured.update(payload)
        captured["_alg"] = algorithm
        return "minted"

    monkeypatch.setattr(jwt_tokens.jwt, "encode", _encode)
    tok = jwt_tokens.issue_classify_service_token()
    assert tok == "minted"
    assert captured["sub"] == "envoy-wasm"
    assert captured["aud"] == "swg-classify"
    assert captured["exp"] - captured["iat"] == 900
    assert captured["exp"] - captured["iat"] != 31536000


def test_resolve_remints_placeholder_and_keeps_usable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cst, "issue_classify_service_token", lambda **_kw: "new-short")
    monkeypatch.setattr(cst, "classify_token_usable", lambda token, **_kw: token == "still-good")
    assert cst.resolve_classify_service_token("REDACTED") == "new-short"
    assert cst.resolve_classify_service_token("still-good") == "still-good"


def test_resolve_returns_empty_when_mint_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(**_kw) -> str:
        raise RuntimeError("no key")

    monkeypatch.setattr(cst, "issue_classify_service_token", _boom)
    monkeypatch.setattr(cst, "classify_token_usable", lambda *a, **k: False)
    assert cst.resolve_classify_service_token("") == ""


def test_sanitize_repo_classify_jwt_always_empty() -> None:
    out = cst.sanitize_repo_classify_jwt({"classify_jwt": "eyJhbGciOiJSUzI1NiJ9.aaa.bbb", "enforce": True})
    assert out["classify_jwt"] == ""
    assert out["enforce"] is True


def test_classify_token_reject_detail_expired_and_invalid() -> None:
    expired = jwt.ExpiredSignatureError("expired")
    assert auth_mod.classify_token_reject_detail(expired) == "Expired jwt_token"
    wrapped = ValueError("wrapped")
    wrapped.__cause__ = jwt.ExpiredSignatureError("expired")
    assert auth_mod.classify_token_reject_detail(wrapped) == "Expired jwt_token"
    assert auth_mod.classify_token_reject_detail(ValueError("nope")) == "Invalid jwt_token"


def test_pilot_device_ttl_default_is_30_days() -> None:
    assert config_mod.PILOT_DEVICE_TOKEN_TTL_SECONDS == 86400 * 30
    assert config_mod.CLASSIFY_SERVICE_TOKEN_TTL_SECONDS == 900


@pytest.mark.asyncio
async def test_get_current_identity_missing_placeholder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth_mod.config, "DEV_MODE", False)
    monkeypatch.setattr(auth_mod.config, "ENVIRONMENT", "lab")

    class _Req:
        async def json(self):
            return {"url": "https://example.com/", "jwt_token": "REDACTED"}

        headers: dict[str, str] = {}

    with pytest.raises(HTTPException) as exc:
        await auth_mod.get_current_identity(_Req())  # type: ignore[arg-type]
    assert exc.value.status_code == 401
    assert exc.value.detail == "Missing jwt_token"


@pytest.mark.asyncio
async def test_get_current_identity_expired(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth_mod.config, "DEV_MODE", False)
    monkeypatch.setattr(auth_mod.config, "ENVIRONMENT", "lab")
    monkeypatch.setattr(
        auth_mod,
        "verify_classify_token_async",
        AsyncMock(side_effect=jwt.ExpiredSignatureError("expired")),
    )

    class _Req:
        async def json(self):
            return {"jwt_token": "eyJhbGciOiJSUzI1NiJ9.e30.sig"}

        headers: dict[str, str] = {}

    with pytest.raises(HTTPException) as exc:
        await auth_mod.get_current_identity(_Req())  # type: ignore[arg-type]
    assert exc.value.status_code == 401
    assert exc.value.detail == "Expired jwt_token"
