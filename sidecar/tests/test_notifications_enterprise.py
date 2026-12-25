"""Scoped unit tests for the F18 notification control plane. Not a live HA suite."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sidecar.app.notifications.catalog import EVENT_CATALOG, get_entry
from sidecar.app.notifications.policy import parse_routing_yaml, policy_from_dict
from sidecar.app.notifications.service import NotificationService, UnknownEventError
from sidecar.app.notifications.types import ChannelId, DeliveryResult, Domain, Event

REPO = Path(__file__).resolve().parents[2]
ROUTING = REPO / "config" / "notifications" / "routing.yaml"


def test_catalog_unknown_id_rejected():
    with pytest.raises(KeyError):
        get_entry("not.a.real.event")


def test_publish_active_emits_operator_log(monkeypatch):
    messages: list[str] = []

    def _capture(logger, code, *, detail="", level=None, **extra):
        messages.append(code)

    monkeypatch.setattr(
        "sidecar.app.error_codes.logging.log_operator_error",
        _capture,
    )
    svc = NotificationService(policy=policy_from_dict(parse_routing_yaml(ROUTING.read_text())), channels={})

    async def _run() -> None:
        await svc.publish("identity.ldap_unreachable", active=True, detail="bind failed")

    asyncio.run(_run())
    assert messages == ["AMS-1001"]


def test_catalog_unknown_id_rejected_on_publish():
    svc = NotificationService(policy=policy_from_dict(parse_routing_yaml(ROUTING.read_text())), channels={})

    async def _run() -> None:
        await svc.publish("not.a.real.event")

    with pytest.raises(UnknownEventError):
        asyncio.run(_run())


def test_policy_parse_skill_yaml():
    text = ROUTING.read_text(encoding="utf-8")
    data = parse_routing_yaml(text)
    policy = policy_from_dict(data, source_path=str(ROUTING))
    assert policy.version == 1
    assert policy.defaults == (ChannelId.PROMETHEUS,)
    assert policy.channels_for(Domain.CERTIFICATES, "cert.leaf_expiring") == (
        ChannelId.PROMETHEUS,
        ChannelId.ADMIN_BANNER,
    )
    assert policy.channels_for(Domain.DATAPLANE, "dataplane.envoy_not_ready") == (ChannelId.PROMETHEUS,)
    assert policy.channels_for(Domain.ENDPOINTS, "endpoint.unreachable") == (
        ChannelId.PROMETHEUS,
        ChannelId.ADMIN_BANNER,
    )
    assert policy.mute == ()


def test_policy_parse_mute_list():
    data = parse_routing_yaml(
        """
version: 1
defaults:
  channels: [prometheus]
domains:
  certificates:
    channels: [prometheus, admin_banner]
mute:
  - cert.leaf_expiring
"""
    )
    assert data["mute"] == ["cert.leaf_expiring"]
    policy = policy_from_dict(data)
    chosen = policy.channels_for(Domain.CERTIFICATES, "cert.leaf_expiring")
    assert ChannelId.ADMIN_BANNER not in chosen
    assert ChannelId.PROMETHEUS in chosen
    assert policy.channels_for(Domain.CERTIFICATES, "cert.leaf_critical") == (
        ChannelId.PROMETHEUS,
        ChannelId.ADMIN_BANNER,
    )


class _FakeBanner:
    def __init__(self) -> None:
        self.events: list[Event] = []

    async def deliver(self, event: Event) -> DeliveryResult:
        self.events.append(event)
        return DeliveryResult(channel=ChannelId.ADMIN_BANNER, ok=True)


class _FakeProm:
    async def deliver(self, event: Event) -> DeliveryResult:
        return DeliveryResult(channel=ChannelId.PROMETHEUS, ok=True)


def test_mute_skips_banner():
    policy = policy_from_dict(
        {
            "version": 1,
            "defaults": {"channels": ["prometheus"]},
            "domains": {"certificates": {"channels": ["prometheus", "admin_banner"]}},
            "mute": ["cert.leaf_expiring"],
        }
    )
    banner = _FakeBanner()
    svc = NotificationService(
        policy=policy,
        channels={ChannelId.PROMETHEUS: _FakeProm(), ChannelId.ADMIN_BANNER: banner},
    )
    result = asyncio.run(svc.publish("cert.leaf_expiring", days_to_expiry=6))
    assert result.muted_banner is True
    assert banner.events == []
    assert [row.channel for row in result.deliveries] == [ChannelId.PROMETHEUS]


def test_publish_unknown_rejected_without_delivery():
    banner = _FakeBanner()
    svc = NotificationService(
        policy=policy_from_dict(parse_routing_yaml(ROUTING.read_text())),
        channels={ChannelId.ADMIN_BANNER: banner},
    )

    async def _run() -> None:
        await svc.publish("inbox.ack.please")

    with pytest.raises(UnknownEventError):
        asyncio.run(_run())
    assert banner.events == []


def test_feature_modules_do_not_import_channels():
    root = REPO / "sidecar" / "app"
    offenders: list[str] = []
    for path in root.rglob("*.py"):
        if "notifications" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if "notifications.channels" in text or "notifications/channels" in text:
            offenders.append(str(path.relative_to(REPO)))
    assert offenders == []


def test_catalog_stays_small(monkeypatch):
    # SSO off = programme/r1.1.0 @ ea79bd13 catalog (no Kerberos event).
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    assert set(EVENT_CATALOG) == {
        "cert.leaf_expiring",
        "cert.leaf_critical",
        "cert.leaf_unreadable",  # W2-PF7 round 3: missing/unreadable inspection leaf
        "dataplane.envoy_not_ready",
        "identity.ldap_unreachable",
        "identity.directory_drift",
        "identity.sync_failed",
        "identity.sync_held",
        "identity.groups_kept_previous",  # W11 slice 3 round 3: a kept group list is visible
        "identity.groups_stale",  # W11 slice 3 round 3b: a group list past its stale limit is visible
        "identity.directory_over_envelope",  # W11 slice 3 round 4: a directory above the envelope is visible
        "identity.group_index_not_loaded",  # W11 slice 3 round 5: no group index loaded is visible
        "rbi.unavailable",
        "endpoint.unreachable",
        "system.selftest_failed",
        # W4-OBS C18: NIC link for management / data role interfaces
        "network.management_link_down",
        "network.data_link_down",
        "network.management_link_up",
        "network.data_link_up",
    }
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    assert "identity.kerberos_unhealthy" in set(EVENT_CATALOG)
