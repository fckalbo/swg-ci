"""W4-OBS C18: NIC link down/up via notifications catalog (host-agent probe, not sidecar netns)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

try:
    from app.notifications import catalog as catalog_mod
    from app.notifications.types import Domain, Severity
    from app import link_alerts as link_mod
except ImportError:  # pragma: no cover
    from sidecar.app.notifications import catalog as catalog_mod
    from sidecar.app.notifications.types import Domain, Severity
    from sidecar.app import link_alerts as link_mod


@pytest.mark.parametrize(
    "event_id",
    [
        "network.management_link_down",
        "network.data_link_down",
        "network.management_link_up",
        "network.data_link_up",
    ],
)
def test_link_events_are_in_catalog(event_id: str) -> None:
    entry = catalog_mod.get_entry(event_id)
    assert entry.domain == Domain.SYSTEM
    assert entry.default_severity in (Severity.WARNING, Severity.CRITICAL, Severity.INFO)
    assert "{" not in entry.summary_template or "interface" in entry.summary_template


@pytest.mark.asyncio
async def test_link_down_publishes_and_up_clears(monkeypatch: pytest.MonkeyPatch) -> None:
    published: list[tuple[str, dict]] = []

    class FakeSvc:
        async def publish(self, event_id: str, **fields):
            published.append((event_id, fields))
            return MagicMock()

    monkeypatch.setattr(link_mod, "get_notification_service", lambda: FakeSvc())
    monkeypatch.setattr(
        link_mod,
        "fetch_role_link_status",
        AsyncMock(
            return_value={
                "management": {"interface": "ens3", "operstate": "down", "known": True},
                "data": {"interface": "ens4", "operstate": "up", "known": True},
            }
        ),
    )

    await link_mod.reconcile_nic_link_alerts()
    ids = [e for e, _ in published]
    assert "network.management_link_down" in ids
    down = next(f for e, f in published if e == "network.management_link_down")
    assert down.get("active") is True
    assert down.get("interface") == "ens3"

    published.clear()
    monkeypatch.setattr(
        link_mod,
        "fetch_role_link_status",
        AsyncMock(
            return_value={
                "management": {"interface": "ens3", "operstate": "up", "known": True},
                "data": {"interface": "ens4", "operstate": "up", "known": True},
            }
        ),
    )
    await link_mod.reconcile_nic_link_alerts()
    # Down cleared; up event published
    by = {e: f for e, f in published}
    assert by.get("network.management_link_down", {}).get("active") is False
    assert "network.management_link_up" in by
    assert by["network.management_link_up"].get("active") is True


@pytest.mark.asyncio
async def test_unknown_link_does_not_claim_up_or_down(monkeypatch: pytest.MonkeyPatch) -> None:
    published: list[tuple[str, dict]] = []

    class FakeSvc:
        async def publish(self, event_id: str, **fields):
            published.append((event_id, fields))
            return MagicMock()

    monkeypatch.setattr(link_mod, "get_notification_service", lambda: FakeSvc())
    monkeypatch.setattr(
        link_mod,
        "fetch_role_link_status",
        AsyncMock(
            return_value={
                "management": {"interface": None, "operstate": None, "known": False},
                "data": {"interface": None, "operstate": None, "known": False},
            }
        ),
    )
    await link_mod.reconcile_nic_link_alerts()
    assert published == []
