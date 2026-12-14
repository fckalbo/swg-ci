"""Device JWT generation + 10-minute previous-token grace."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import jwt_tokens
from sidecar.app.main import app
from sidecar.app.pilot import routes as pilot_routes
from sidecar.app.pilot import store


def test_claim_token_gen_missing_is_zero() -> None:
    assert store.claim_token_gen({}) == 0
    assert store.claim_token_gen({"gen": None}) == 0
    assert store.claim_token_gen({"gen": 3}) == 3


def test_token_gen_accepted_current() -> None:
    assert store.token_gen_accepted({"gen": 2}, {"token_gen": 2}) is True
    assert store.token_gen_accepted({}, {"token_gen": 0}) is True
    assert store.token_gen_accepted({"gen": 0}, {"token_gen": 1}) is False


def test_token_gen_accepted_grace_window() -> None:
    now = datetime(2026, 10, 22, 12, 0, tzinfo=timezone.utc)
    doc = {
        "token_gen": 1,
        "prev_token_gen": 0,
        "prev_token_gen_expires": now + timedelta(minutes=5),
    }
    assert store.token_gen_accepted({"gen": 0}, doc, now=now) is True
    assert store.token_gen_accepted({"gen": 0}, doc, now=now + timedelta(minutes=6)) is False
    assert store.token_gen_accepted({"gen": 1}, doc, now=now + timedelta(minutes=6)) is True


def test_issue_pilot_device_token_includes_gen_and_30d(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(jwt_tokens, "_load_jwt_private_key", lambda: "pem")
    monkeypatch.setattr(jwt_tokens, "infer_signing_algorithm_from_private_pem", lambda _pem: "RS256")

    def _encode(payload: dict[str, Any], _pem: str, algorithm: str) -> str:
        captured.update(payload)
        captured["_alg"] = algorithm
        return "tok"

    monkeypatch.setattr(jwt_tokens.jwt, "encode", _encode)
    monkeypatch.setattr(jwt_tokens.config, "PILOT_DEVICE_TOKEN_TTL_SECONDS", 2592000)
    tok = jwt_tokens.issue_pilot_device_token(device_id="d1", tenant_id="global", gen=4)
    assert tok == "tok"
    assert captured["gen"] == 4
    assert captured["exp"] - captured["iat"] == 2592000
    assert captured["typ"] == "pilot_device"


def _auth_client(monkeypatch: pytest.MonkeyPatch, claims: dict[str, Any], doc: dict[str, Any]) -> TestClient:
    monkeypatch.setattr(pilot_routes, "_load_public_key", lambda: "pem")
    monkeypatch.setattr(pilot_routes, "decode_local_service_jwt", lambda *a, **k: claims)
    monkeypatch.setattr(pilot_routes.store, "get_endpoint", AsyncMock(return_value=doc))
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "record_heartbeat", AsyncMock(return_value=True))
    return TestClient(app)


def test_heartbeat_accepts_missing_gen_as_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _auth_client(
        monkeypatch,
        {"device_id": "d1", "tenant_id": "global"},
        {"device_id": "d1", "status": "active", "token_gen": 0},
    )
    r = client.post("/pilot/heartbeat", headers={"Authorization": "Bearer x.y.z"}, json={"device_id": "d1"})
    assert r.status_code == 200


def test_heartbeat_accepts_prev_gen_in_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    future = datetime.now(timezone.utc) + timedelta(minutes=8)
    client = _auth_client(
        monkeypatch,
        {"device_id": "d1", "tenant_id": "global", "gen": 0},
        {
            "device_id": "d1",
            "status": "active",
            "token_gen": 1,
            "prev_token_gen": 0,
            "prev_token_gen_expires": future,
        },
    )
    r = client.post("/pilot/heartbeat", headers={"Authorization": "Bearer x.y.z"}, json={"device_id": "d1"})
    assert r.status_code == 200


def test_heartbeat_rejects_prev_gen_after_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    client = _auth_client(
        monkeypatch,
        {"device_id": "d1", "tenant_id": "global", "gen": 0},
        {
            "device_id": "d1",
            "status": "active",
            "token_gen": 1,
            "prev_token_gen": 0,
            "prev_token_gen_expires": past,
        },
    )
    r = client.post("/pilot/heartbeat", headers={"Authorization": "Bearer x.y.z"}, json={"device_id": "d1"})
    assert r.status_code == 401


def test_heartbeat_forwards_os_user_hostname_and_last_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def _record(**kwargs: Any) -> bool:
        captured.update(kwargs)
        return True

    client = _auth_client(
        monkeypatch,
        {"device_id": "d1", "tenant_id": "global"},
        {"device_id": "d1", "status": "active", "token_gen": 0},
    )
    monkeypatch.setattr(pilot_routes.store, "record_heartbeat", _record)
    r = client.post(
        "/pilot/heartbeat",
        headers={"Authorization": "Bearer x.y.z"},
        json={"hostname": "WIN11-01", "os_user": "Administrateur"},
    )
    assert r.status_code == 200
    assert captured["hostname"] == "WIN11-01"
    assert captured["os_user"] == "Administrateur"
    assert captured["last_ip"]
    telem = captured.get("telemetry") or {}
    assert telem.get("os_user") == "Administrateur"
    assert telem.get("hostname") == "WIN11-01"
