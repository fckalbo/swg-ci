"""Plane isolation prefix matching and Redis snapshot."""

from __future__ import annotations

import ipaddress
import json

import pytest

from pydantic import ValidationError

from sidecar.app.models.network_host import (
    DataInterfaceDesiredConfig,
    HostInterfaceIpv4Config,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
)
from sidecar.app.plane_isolation import (
    REDIS_KEY,
    destination_is_linked_management_console,
    destination_is_management_plane,
    host_in_prefixes,
    persist_isolation_view,
    prefixes_from_doc,
    view_from_doc,
)
from sidecar.tests.conftest import FakeRedis
from sidecar.app import database as database_mod


def _dual_isolated() -> NetworkDesiredDocument:
    return NetworkDesiredDocument(
        management=InterfaceDesiredConfig(
            interface="enp1s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.0.1.50"),
                prefix_length=24,
                gateway=ipaddress.IPv4Address("10.0.1.1"),
            ),
        ),
        data=DataInterfaceDesiredConfig(
            interface="enp2s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.10.0.2"),
                prefix_length=24,
            ),
        ),
        plane_isolation="isolated",
    )


def test_prefixes_include_host_and_lan() -> None:
    prefixes = prefixes_from_doc(_dual_isolated())
    assert "10.0.1.50/32" in prefixes
    assert "10.0.1.50/24" in prefixes


def test_host_in_prefixes_matches_mgmt_ip() -> None:
    prefixes = prefixes_from_doc(_dual_isolated())
    assert host_in_prefixes("10.0.1.50", prefixes) is True
    assert host_in_prefixes("10.0.1.9", prefixes) is True
    assert host_in_prefixes("10.10.0.2", prefixes) is False
    assert host_in_prefixes("example.com", prefixes) is False


def test_view_cannot_isolate_without_data_nic() -> None:
    doc = NetworkDesiredDocument(
        management=InterfaceDesiredConfig(interface="enp1s0", dhcp4=True),
    )
    view = view_from_doc(doc, source="desired")
    assert view.can_isolate is False
    assert view.mode == "linked"


def test_v1_json_defaults_to_linked() -> None:
    doc = NetworkDesiredDocument.model_validate(
        {
            "schema_version": 1,
            "management": {"interface": "enp1s0", "dhcp4": True},
        }
    )
    assert doc.plane_isolation == "linked"
    assert doc.schema_version == 2


def test_isolated_requires_data_nic() -> None:
    with pytest.raises(ValidationError, match="distinct data interface"):
        NetworkDesiredDocument(
            management=InterfaceDesiredConfig(interface="enp1s0", dhcp4=True),
            plane_isolation="isolated",
        )


def test_view_includes_role_addresses() -> None:
    view = view_from_doc(_dual_isolated(), source="desired")
    assert view.management_interface == "enp1s0"
    assert view.data_interface == "enp2s0"
    assert view.management_address == "10.0.1.50"
    assert view.data_address == "10.10.0.2"


@pytest.mark.asyncio
async def test_destination_blocked_when_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    await persist_isolation_view(view_from_doc(_dual_isolated(), source="applied"))
    raw = await redis.get(REDIS_KEY)
    assert raw
    payload = json.loads(raw)
    assert payload["mode"] == "isolated"
    assert await destination_is_management_plane("http://10.0.1.50:8080/") is True
    assert await destination_is_management_plane("10.0.1.50:8080") is True
    assert await destination_is_management_plane("http://example.com/") is False
    assert await destination_is_linked_management_console("http://10.0.1.50:8080/api/auth/login") is False


@pytest.mark.asyncio
async def test_destination_allowed_when_linked(monkeypatch: pytest.MonkeyPatch) -> None:
    redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    doc = _dual_isolated()
    linked = doc.model_copy(update={"plane_isolation": "linked"})
    await persist_isolation_view(view_from_doc(linked, source="applied"))
    assert await destination_is_management_plane("http://10.0.1.50:8080/") is False
    assert await destination_is_linked_management_console("http://10.0.1.50:8080/api/auth/login") is True
    assert await destination_is_linked_management_console("http://10.10.0.2/") is False
