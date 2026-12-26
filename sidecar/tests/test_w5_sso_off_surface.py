"""W5-SSO round 2 P2: SSO off equals programme/r1.1.0 @ ea79bd13 surface."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.app.notifications.catalog import EVENT_CATALOG, build_event_catalog

# Cited from programme/r1.1.0 @ ea79bd13:
# sidecar/tests/test_system_health.py _EXPECTED_* and
# sidecar/tests/test_notifications_enterprise.py::test_catalog_stays_small
_PROGRAMME_HEALTH_IDS = {
    "haproxy",
    "proxy",
    "envoy_a",
    "envoy_b",
    "sidecar_a",
    "sidecar_b",
    "sidecar_c",
    "sidecar_d",
    "triton",
    "prometheus",
    "loki",
    "keycloak",
    "cert_rotator",
    "goblin_hop",
    "host_agent",
    "redis",
    "mongodb",
    "milvus",
    "grafana",
    "alertmanager",
    "clamav",
    "blocky",
    "opa",
    "pomerium",
    "dlp_worker",
    "dlp_engine",
    "rspamd",
    "urlvet",
    # W6-R (ruling L3141): added after ea79bd13, independent of SSO (the admin trail's signing key).
    "audit_signing",
    # W6F LABA-05: the sidecar's upstream probe ("Internet / upstream"), independent of SSO.
    "internet",
    # W9-1e §13.11 (approved R3 follow-up 3): the SIEM export path, independent of SSO.
    "siem_export_path",
    # W9-5b part 4 round 2 (ruling R6): the alert notices path, on non-Lite boxes, independent of SSO.
    "alerts_notify_path",
    # W7 rule 7: endpoint activity deletions still pending, lost trail rows, retention not applied; independent of SSO.
    "endpoint_activity",
}
_PROGRAMME_CATALOG = {
    "cert.leaf_expiring",
    "cert.leaf_critical",
    "cert.leaf_unreadable",
    "dataplane.envoy_not_ready",
    "identity.ldap_unreachable",
    "identity.directory_drift",
    "identity.sync_failed",
    "identity.sync_held",
    "identity.groups_kept_previous",
    "identity.groups_stale",
    "identity.directory_over_envelope",
    "identity.group_index_not_loaded",
    "rbi.unavailable",
    "endpoint.unreachable",
    "system.selftest_failed",
    "network.management_link_down",
    "network.data_link_down",
    "network.management_link_up",
    "network.data_link_up",
}


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


@pytest.mark.asyncio
async def test_sso_off_system_health_matches_programme_r110(monkeypatch: pytest.MonkeyPatch) -> None:
    class Resp:
        status_code = 200
        text = "ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, *_a, **_k):
            return Resp()

    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds"))
    )
    for flag in (
        "FF_FILE_SCAN_ENABLED",
        "FF_DNS_BLOCKING_ENABLED",
        "FF_OPA_ENABLED",
        "FF_ZTNA_ENABLED",
        "FF_MAIL_PACK",
        "FF_URLVET_PACK",
        "DLP_ENGINE_CLASSIFY",
    ):
        monkeypatch.setattr(config_mod, flag, False)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "DLP_WORKER_EXTERNAL", False)

    body = await metrics_mod.dashboard_system_health(_user())
    ids = {c["id"] for c in body["components"]}
    assert ids == _PROGRAMME_HEALTH_IDS
    assert "kerberos" not in ids


def test_sso_off_catalog_matches_programme_r110(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    assert set(EVENT_CATALOG) == _PROGRAMME_CATALOG
    assert set(build_event_catalog(sso_enabled=False)) == _PROGRAMME_CATALOG
    assert "identity.kerberos_unhealthy" in build_event_catalog(sso_enabled=True)
