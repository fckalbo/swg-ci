"""GET /api/dashboard/system-health — mocked HTTP and data stores.

``system-health`` is dataplane ``edge_ready`` (Envoy admin /ready). HAProxy is
probed on its own health frontend. Sidecar ``GET /health`` is Redis + Mongo
(+ Triton) only. Optional sensors (clamav/blocky/…) never gate ``edge_ready``
or ``/ready``.
"""

from __future__ import annotations

import logging
from unittest.mock import AsyncMock, MagicMock

import pytest

# Prefer the `app.*` package name (container WORKDIR layout). Importing both
# `app.*` and `sidecar.app.*` registers Prometheus Counters twice.
try:
    from app import config as config_mod
    from app import database as database_mod
    from app import main as main_mod
    from app import metrics_api as metrics_mod
    from app.auth import Identity
except ImportError:  # pragma: no cover — laptop `PYTHONPATH=repo` layout
    from sidecar.app import config as config_mod
    from sidecar.app import database as database_mod
    from sidecar.app import main as main_mod
    from sidecar.app import metrics_api as metrics_mod
    from sidecar.app.auth import Identity

_EXPECTED_CORE = {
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
}
_EXPECTED_OPS = {"grafana", "alertmanager"}
_EXPECTED_SENSORS = {
    "clamav",
    "blocky",
    "opa",
    "pomerium",
    "dlp_worker",
    "dlp_engine",
    "rspamd",
    "urlvet",
}
# W6-R (ruling L3141): the admin trail's signing key, read from config (red without a usable key).
_EXPECTED_TRAIL = {"audit_signing"}
# W6F LABA-05: "Internet / upstream" from the sidecar's own upstream probe (test_w6f_system_health_internet.py).
_EXPECTED_UPSTREAM = {"internet"}
# W9-1e §13.11 (approved R3 follow-up 3): the SIEM export path, from the exporter heartbeat.
_EXPECTED_SIEM = {"siem_export_path"}
# W9-5b part 4 round 2 (ruling R6): the alert notices path, on non-Lite boxes (conftest: sidecar-a
# with the PagerDuty volume; no row on the Lite pack, test_w9_5b_notify_path.py).
_EXPECTED_ALERTS = {"alerts_notify_path"}
# W7 rule 7: endpoint activity deletions still pending, lost trail rows, retention not applied (group sensor).
_EXPECTED_ACTIVITY = {"endpoint_activity"}
# Base ids from programme/r1.1.0 @ ea79bd13. Kerberos is added only when SSO is on
# (conftest defaults SWG_SSO_ENABLED=True; SSO-off exact surface is test_w5_sso_off_surface.py).
# LABA-11: so is the company directory reachability row (the directory lives in Keycloak).
_EXPECTED_IDS_SSO_OFF = _EXPECTED_CORE | _EXPECTED_OPS | _EXPECTED_SENSORS | _EXPECTED_TRAIL | _EXPECTED_UPSTREAM | _EXPECTED_SIEM | _EXPECTED_ALERTS | _EXPECTED_ACTIVITY
_EXPECTED_IDS = _EXPECTED_IDS_SSO_OFF | {"kerberos", "directory"}


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


def _patch_datastore(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))


def _patch_extras(monkeypatch: pytest.MonkeyPatch, *, healthy: bool = True) -> None:
    status = "healthy" if healthy else "unhealthy"
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=(status, 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=(status, 1.0, "uds"))
    )


def _patch_optional_ffs_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "FF_FILE_SCAN_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_OPA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(config_mod, "FF_MAIL_PACK", False)
    monkeypatch.setattr(config_mod, "FF_URLVET_PACK", False)
    monkeypatch.setattr(config_mod, "DLP_ENGINE_CLASSIFY", False)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "DLP_WORKER_EXTERNAL", False)


@pytest.mark.asyncio
async def test_dashboard_system_health_all_healthy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard system health all healthy (optional sensors not_configured when FF off)."""

    class Resp:
        status_code = 200
        text = "ready"

    class PromResp:
        status_code = 200

        @staticmethod
        def json():
            return {"status": "success", "data": {"resultType": "vector", "result": []}}

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            if "/api/v1/query" in str(url):
                # W6F AI-WEIGHTS R3: Prometheus answers (no failed AI checks); a non-JSON answer is
                # "not measured" and the Triton row is unknown.
                return PromResp()
            return Resp()

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    assert "checked_at" in body
    assert body["edge_ready"] is True
    comps = body["components"]
    ids = {c["id"] for c in comps}
    assert ids == _EXPECTED_IDS
    by_id = {c["id"]: c for c in comps}
    for cid in _EXPECTED_CORE | _EXPECTED_OPS:
        assert by_id[cid]["status"] == "healthy", cid
        assert "latency_ms" in by_id[cid]
    # FF/pack off + DLP worker not external → honest not_configured (never red for Community defaults).
    # Kerberos (SSO on, no keytab yet) stays not_configured — never green on Keycloak alone.
    for cid in (
        "clamav",
        "blocky",
        "opa",
        "pomerium",
        "rspamd",
        "urlvet",
        "dlp_engine",
        "dlp_worker",
        "kerberos",
    ):
        assert by_id[cid]["status"] == "not_configured", cid
    assert by_id["grafana"].get("group") == "ops"
    assert by_id["clamav"].get("group") == "sensor"
    assert "Policies blocklist" in (by_id["blocky"].get("detail") or "")
    ha = next(c for c in comps if c["id"] == "haproxy")
    assert ha.get("detail") == "haproxy_health"
    proxy = next(c for c in comps if c["id"] == "proxy")
    assert proxy["status"] == "healthy"


@pytest.mark.asyncio
async def test_dashboard_system_health_triton_probed_in_dev_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """DEV_MODE must not rewrite Triton to healthy — the probe answer stands."""

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                text = "ready"

            r = Resp()
            r.status_code = 503 if "v2/health/ready" in str(url) else 200
            return r

    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    triton = next(c for c in body["components"] if c["id"] == "triton")
    # Either probed unhealthy, or not_in_edition when AI is off — never skipped_dev_mode.
    assert triton.get("detail") != "skipped_dev_mode"
    assert triton["status"] in {"unhealthy", "not_in_edition", "unknown"}


@pytest.mark.asyncio
async def test_dashboard_system_health_http_unhealthy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard system health http unhealthy; optional FF-off stay not_configured."""

    class Resp:
        status_code = 600
        text = "not-ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, *_a, **_k):
            return Resp()

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch, healthy=False)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    assert body["edge_ready"] is False
    by_id = {c["id"]: c for c in body["components"]}
    for cid in ("redis", "mongodb", "milvus"):
        assert by_id[cid]["status"] == "healthy"
    for cid in ("haproxy", "envoy_a", "grafana", "alertmanager"):
        assert by_id[cid]["status"] == "unhealthy", cid
    for cid in ("clamav", "blocky", "opa", "pomerium", "rspamd", "urlvet", "dlp_worker"):
        assert by_id[cid]["status"] == "not_configured", cid
    assert {"cert_rotator", "goblin_hop", "host_agent", "grafana", "alertmanager"} <= set(by_id)


@pytest.mark.asyncio
async def test_optional_sensors_do_not_gate_edge_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    """Optional sensor cards unhealthy must not flip edge_ready when Envoy is ready."""

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                text = "ready"

            r = Resp()
            u = str(url)
            if "envoy-a" in u or "envoy-b" in u:
                r.status_code = 200
            elif "dlp" in u or "grafana" in u or "alertmanager" in u or "9093" in u:
                r.status_code = 503
            else:
                r.status_code = 200
            return r

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    assert body["edge_ready"] is True
    by_id = {c["id"]: c for c in body["components"]}
    assert by_id["haproxy"]["status"] == "healthy"
    assert by_id["dlp_worker"]["status"] == "not_configured"
    assert by_id["grafana"]["status"] == "unhealthy"


@pytest.mark.asyncio
async def test_dashboard_system_health_haproxy_own_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """HAProxy tile follows its own :8404 health, not Envoy /ready."""

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                text = "ready"

            r = Resp()
            u = str(url)
            if "8404" in u:
                r.status_code = 200
            elif "envoy-a" in u and "/ready" in u:
                r.status_code = 200
            elif "envoy-b" in u and "/ready" in u:
                r.status_code = 503
            elif "v2/health/ready" in u:
                r.status_code = 200
            else:
                r.status_code = 200
            return r

    monkeypatch.setenv("DASHBOARD_HAPROXY_HEALTH", "http://haproxy:8404/")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    assert by_id["envoy_a"]["status"] == "healthy"
    assert by_id["envoy_b"]["status"] == "unhealthy"
    assert by_id["haproxy"]["status"] == "healthy"
    assert by_id["haproxy"].get("detail") == "haproxy_health"
    assert by_id["proxy"]["status"] == "healthy"
    assert body["edge_ready"] is True
    assert by_id["cert_rotator"]["status"] == "healthy"
    assert by_id["goblin_hop"]["status"] == "healthy"
    assert by_id["host_agent"]["status"] == "healthy"


@pytest.mark.asyncio
async def test_dashboard_system_health_extras_crash_does_not_500(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FF-006 extras must appear as unhealthy rows, never take down the endpoint."""

    class Resp:
        status_code = 200
        text = "ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            if "9099" in str(url) or "cert-rotator" in str(url):
                raise RuntimeError("rotator boom")
            return Resp()

    async def _hop_boom() -> tuple[str, float, str]:
        raise RuntimeError("hop boom")

    async def _host_boom() -> tuple[str, float, str]:
        raise RuntimeError("host boom")

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_optional_ffs_off(monkeypatch)
    monkeypatch.setattr(metrics_mod, "_system_health_probe_goblin_hop", _hop_boom)
    monkeypatch.setattr(metrics_mod, "_system_health_probe_host_agent", _host_boom)

    body = await metrics_mod.dashboard_system_health(_user())
    assert body["edge_ready"] is True
    by_id = {c["id"]: c for c in body["components"]}
    assert by_id["cert_rotator"]["status"] == "unhealthy"
    assert by_id["goblin_hop"]["status"] == "unhealthy"
    assert by_id["host_agent"]["status"] == "unhealthy"
    assert {"cert_rotator", "goblin_hop", "host_agent", "grafana", "blocky"} <= set(by_id)


def test_cert_rotator_health_url_compose_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DASHBOARD_CERT_ROTATOR_HEALTH", raising=False)
    monkeypatch.setenv("SWG_CERT_ROTATOR_URL", "http://cert-rotator:9099")
    assert metrics_mod._cert_rotator_health_url() == "http://cert-rotator:9099/healthz"


def test_goblin_hop_unset_logs_info(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(config_mod, "GOBLIN_HOP_URL", "")
    with caplog.at_level(logging.INFO):
        main_mod._log_goblin_hop_configuration()
    assert "GOBLIN_HOP_URL unset" in caplog.text


@pytest.mark.asyncio
async def test_goblin_hop_probe_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(metrics_mod.rbi_engine, "available", AsyncMock(return_value=False))
    st, _ms, detail = await metrics_mod._system_health_probe_goblin_hop()
    assert st == "unhealthy"
    assert detail == "hop_unavailable"


@pytest.mark.asyncio
async def test_host_agent_probe_oserror_is_unhealthy(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _boom(*, timeout: float = 3.0):
        raise OSError("no uds")

    monkeypatch.setattr(metrics_mod, "probe_host_agent_health", _boom)
    st, _ms, detail = await metrics_mod._system_health_probe_host_agent()
    assert st == "unhealthy"
    assert detail == "probe_error"


@pytest.mark.asyncio
async def test_system_health_standard_layout_skips_ha_replicas(monkeypatch: pytest.MonkeyPatch) -> None:
    """standard/lite: only sidecar-a; envoy_b omitted (F-017); Loki not_in_edition without obs_full."""

    class Resp:
        status_code = 200
        text = "ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            # Fail loudly if HA replicas are probed
            assert "envoy-b" not in str(url), url
            assert "sidecar-b" not in str(url), url
            return Resp()

    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8000")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)

    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    # W3-C2 F-017: do not emit a not_configured envoy_b row on single layouts.
    assert "envoy_b" not in by_id
    assert by_id["loki"]["status"] == "not_in_edition"
    assert "sidecar_a" in by_id
    assert "sidecar_b" not in by_id
    assert "sidecar_c" not in by_id
    assert "sidecar_d" not in by_id
    assert by_id["envoy_a"]["status"] == "healthy"
    assert body["edge_ready"] is True
