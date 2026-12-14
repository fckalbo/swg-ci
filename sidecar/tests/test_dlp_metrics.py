"""Enterprise optimization — DLP Prometheus metric registration."""

from __future__ import annotations

import pytest
from prometheus_client import generate_latest

from sidecar.app.dlp import metrics as dlp_metrics


def test_dlp_metrics_registered_in_prometheus_registry() -> None:
    payload = generate_latest().decode("utf-8")
    assert "swg_dlp_scan_duration_seconds" in payload
    assert "swg_dlp_active_queue_backpressure" in payload
    assert "swg_dlp_bytes_processed_total" in payload


def test_observe_scan_increments_counters() -> None:
    before = generate_latest().decode("utf-8")
    dlp_metrics.observe_scan(
        tenant_id="t-acme",
        channel="web",
        duration_seconds=0.042,
        bytes_processed=8192,
        verdict="BLOCK",
        signature_id="PCI_PAN_LUHN",
    )
    after = generate_latest().decode("utf-8")
    assert after != before
    assert 'tenant_id="t-acme"' in after
    assert "swg_dlp_bytes_processed_total" in after


@pytest.mark.asyncio
async def test_refresh_queue_backpressure_gauge_without_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database as database_mod

    monkeypatch.setattr(database_mod, "redis_client", None)
    await dlp_metrics.refresh_queue_backpressure_gauge()
    payload = generate_latest().decode("utf-8")
    assert "swg_dlp_active_queue_backpressure 0.0" in payload or "swg_dlp_active_queue_backpressure 0" in payload
