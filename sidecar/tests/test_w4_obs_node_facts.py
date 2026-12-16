"""W4-OBS D05 / C03: Health node facts, ready-since, images loaded n of m."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

try:
    from app import config as config_mod
    from app import database as database_mod
    from app import metrics_api as metrics_mod
    from app.auth import Identity
except ImportError:  # pragma: no cover
    from sidecar.app import config as config_mod
    from sidecar.app import database as database_mod
    from sidecar.app import metrics_api as metrics_mod
    from sidecar.app.auth import Identity


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


def _patch_datastore(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))


def _patch_extras(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds"))
    )


def _patch_ffs_off(monkeypatch: pytest.MonkeyPatch) -> None:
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
async def test_system_health_exposes_node_facts_ready_since_images(monkeypatch: pytest.MonkeyPatch) -> None:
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

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch)
    _patch_ffs_off(monkeypatch)

    monkeypatch.setattr(
        metrics_mod,
        "collect_node_facts",
        AsyncMock(
            return_value={
                "product_version": "r1.1.0-test",
                "disk_encryption": {"state": "on", "detail": "tpm"},
                "clock_sync": {"synchronised": True, "source": "NTP"},
                "last_backup_at": "2026-12-01T12:00:00+00:00",
            }
        ),
    )
    monkeypatch.setattr(
        metrics_mod,
        "collect_stack_readiness",
        AsyncMock(
            return_value={
                "ready_since": "2026-12-14T08:00:00+00:00",
                "images_loaded": 3,
                "images_total": 4,
            }
        ),
    )
    monkeypatch.setattr(
        metrics_mod,
        "collect_policy_applied",
        AsyncMock(
            return_value={
                "gateways": [
                    {"id": "envoy_a", "state": "applied", "published_version": 1, "applied_version": 1},
                ],
                "applied_count": 1,
                "total": 1,
            }
        ),
    )

    body = await metrics_mod.dashboard_system_health(_user())
    facts = body["node_facts"]
    assert facts["product_version"] == "r1.1.0-test"
    assert facts["disk_encryption"]["state"] == "on"
    assert facts["clock_sync"]["synchronised"] is True
    assert facts["last_backup_at"] == "2026-12-01T12:00:00+00:00"
    assert body["ready_since"] == "2026-12-14T08:00:00+00:00"
    assert body["images_loaded"] == 3
    assert body["images_total"] == 4
    # Never a percentage without both numbers
    assert "images_percent" not in body
    assert body["policy_applied"]["applied_count"] == 1


@pytest.mark.asyncio
async def test_unreadable_facts_are_not_known(monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        from app import metrics_api as m
    except ImportError:
        from sidecar.app import metrics_api as m

    monkeypatch.setattr(
        m,
        "_read_host_node_facts",
        AsyncMock(return_value=None),
    )
    monkeypatch.setattr(m, "_product_version_fact", lambda: None)
    monkeypatch.setattr(m, "_last_backup_at_fact", AsyncMock(return_value=None))

    facts = await m.collect_node_facts()
    assert facts["product_version"] == "not_known"
    assert facts["disk_encryption"]["state"] == "not_known"
    assert facts["clock_sync"]["synchronised"] is None
    assert facts["clock_sync"].get("state") == "not_known"
    assert facts["last_backup_at"] == "not_known"


def test_images_loaded_never_percent_without_both():
    try:
        from app import metrics_api as m
    except ImportError:
        from sidecar.app import metrics_api as m

    row = m.format_images_loaded(loaded=2, total=5)
    assert row["images_loaded"] == 2
    assert row["images_total"] == 5
    assert "percent" not in row and "images_percent" not in row
    assert row == {"images_loaded": 2, "images_total": 5, "state": "known"}
    unknown = m.format_images_loaded(loaded=None, total=None)
    assert unknown["images_loaded"] is None
    assert unknown["images_total"] is None
    assert unknown.get("state") == "not_known"
    assert unknown == {"images_loaded": None, "images_total": None, "state": "not_known"}


@pytest.mark.asyncio
async def test_ready_since_without_redis_is_null_never_synthesised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1: no Redis → ready_since null on every poll; never synthesise now()."""
    monkeypatch.setattr(database_mod, "redis_client", None)
    first = await metrics_mod._ensure_ready_since(edge_ready=True)
    second = await metrics_mod._ensure_ready_since(edge_ready=True)
    assert first is None
    assert second is None


@pytest.mark.asyncio
async def test_ready_since_redis_error_is_null(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1: Redis error while reading/persisting → ready_since null (not now())."""

    class BoomRedis:
        async def get(self, *_a, **_k):
            raise RuntimeError("redis unavailable")

        async def set(self, *_a, **_k):
            raise RuntimeError("redis unavailable")

    monkeypatch.setattr(database_mod, "redis_client", BoomRedis())
    assert await metrics_mod._ensure_ready_since(edge_ready=True) is None
