"""Amastan Lite has no AI: sites the policy does not know follow SWG_NO_AI_UNKNOWN_ACTION."""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app import main as _main  # noqa: F401  (import order: avoids the routes/traffic_scoring cycle)
from sidecar.app import classifier_io, classifier_routes, config, rbi_service
from sidecar.app.auth import Identity

IDENT = Identity(tenant_id="global", user_id="u1", claims={}, roles=[])


def _verdict(monkeypatch: pytest.MonkeyPatch, action: str) -> dict:
    monkeypatch.setattr(config, "SWG_NO_AI_UNKNOWN_ACTION", action)
    return asyncio.run(
        classifier_routes._no_ai_unknown_verdict(
            url="https://unknown.example/", user_id="u1", peer_ip="10.0.3.50", identity=IDENT
        )
    )


def _rbi(monkeypatch: pytest.MonkeyPatch, *, available: bool, handoff: dict | None = None, boom: bool = False):
    async def avail() -> bool:
        return available

    async def create(**_kw):
        if boom:
            raise RuntimeError("goblin down")
        return handoff or {}

    monkeypatch.setattr(classifier_io, "is_rbi_available", avail)
    monkeypatch.setattr(rbi_service, "begin_saas_rbi_launch", create)


def test_allow_is_the_default_rule(monkeypatch):
    body = _verdict(monkeypatch, "allow")
    assert body["verdict"] == "allow" and body["reason"] == "no_ai_unknown_allowed"


def test_block_rule(monkeypatch):
    assert _verdict(monkeypatch, "block")["verdict"] == "block"


def test_rbi_when_a_seat_is_free(monkeypatch):
    _rbi(
        monkeypatch,
        available=True,
        handoff={
            "status": "preparing",
            "redirect_url": "https://10.0.3.15:4443/s/abc",
            "connect_url": "https://10.0.3.15:4443/s/abc",
        },
    )
    body = _verdict(monkeypatch, "rbi_then_allow")
    assert body["verdict"] == "rbi" and body["redirect_url"].endswith("/s/abc")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"available": False},
        {"available": True, "handoff": {"status": "full"}},
        {"available": True, "boom": True},
    ],
)
def test_rbi_rule_falls_back_to_allow_never_blocks(monkeypatch, kwargs):
    _rbi(monkeypatch, **kwargs)
    body = _verdict(monkeypatch, "rbi_then_allow")
    assert body["verdict"] == "allow" and body["reason"] == "no_ai_unknown_rbi_unavailable_allowed"
