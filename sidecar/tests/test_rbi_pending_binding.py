"""W3-R1 / F-049: launch binding by device or by source address + identity; TTL 120s."""

from __future__ import annotations

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_pending
from sidecar.tests.test_admin_routes_coverage import PolicyRedis


@pytest.fixture
def pending_redis(monkeypatch: pytest.MonkeyPatch):
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis


@pytest.mark.asyncio
async def test_second_user_same_address_does_not_get_first_launch(
    monkeypatch: pytest.MonkeyPatch, pending_redis
) -> None:
    lid = await rbi_pending.remember_rbi_launch(
        connect_url="https://hop.example/s/1/?t=a",
        client_ip="10.0.0.50",
        dest_host="first.example",
        tenant_id="global",
        requester_user_id="alice",
    )
    assert lid

    # Bob is behind the same NAT address and must not see Alice's launch.
    bob = await rbi_pending.peek_rbi_launch(
        client_ip="10.0.0.50",
        requester_user_id="bob",
    )
    assert bob is None

    alice = await rbi_pending.peek_rbi_launch(
        client_ip="10.0.0.50",
        requester_user_id="alice",
    )
    assert alice is not None
    assert alice.get("url") == "https://hop.example/s/1/?t=a"


@pytest.mark.asyncio
async def test_device_key_preferred_and_ttl_is_ticket_lifetime(
    monkeypatch: pytest.MonkeyPatch, pending_redis
) -> None:
    assert rbi_pending._TTL_SEC == 120

    lid = await rbi_pending.remember_rbi_launch(
        connect_url="https://hop.example/s/2/?t=b",
        client_ip="10.0.0.51",
        device_id="dev-abc",
        dest_host="device.example",
        tenant_id="global",
        requester_user_id="carol",
    )
    assert lid

    by_device = await rbi_pending.peek_rbi_launch(device_id="dev-abc")
    assert by_device is not None
    assert by_device.get("id") == lid

    # One-shot release.
    await rbi_pending.clear_rbi_launch(
        launch_id=lid, client_ip="10.0.0.51", device_id="dev-abc", requester_user_id="carol"
    )
    assert await rbi_pending.peek_rbi_launch(device_id="dev-abc") is None
