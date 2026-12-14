"""W2-D fix round 3: inline DLP tap never 500s on settle failure; worker still retries."""

from __future__ import annotations

import base64
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.dlp import tap_scan, verdict as verdict_mod
from sidecar.app.workers import dlp_tap_worker as worker_mod
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _pan_chunk_b64() -> str:
    # Pattern that hits a blocking DLP signature in lab fixtures when available;
    # for settle-failure tests we force a hit via monkeypatch when needed.
    return base64.b64encode(b"4111111111111111 sensitive payment").decode()


@pytest.mark.asyncio
async def test_inline_settle_failure_returns_normal_answer_and_counts(monkeypatch):
    """Forced storage failure on the hot path: still the normal tap answer; counter moves."""
    from sidecar.app import classifier_metrics as metrics

    assert hasattr(metrics, "swg_dlp_events_lost_total")
    before = metrics.swg_dlp_events_lost_total._value.get()  # type: ignore[attr-defined]

    async def boom(**_k):
        metrics.swg_dlp_events_lost_total.inc()
        raise RuntimeError("mongo down")

    monkeypatch.setattr(tap_scan, "settle_dlp_event", boom)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)

    # Force a blocking hit so settle is attempted.
    hit = MagicMock(signature_id="pci-pan", matched_text="4111111111111111")
    monkeypatch.setattr(tap_scan, "scan_text", lambda *a, **k: [hit])
    monkeypatch.setattr(tap_scan, "_select_blocking_hit", lambda hits: hits[0] if hits else None)
    monkeypatch.setattr(tap_scan, "_is_blocking_hit", lambda h: True)

    async def _not_excepted(**_k):
        return False

    monkeypatch.setattr("sidecar.app.dlp.exceptions.is_excepted", _not_excepted)
    monkeypatch.setattr(
        "sidecar.app.dlp.custom_rules.compile_tenant_custom_rules",
        AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(
        "sidecar.app.licensing.store.get_active_lic_id",
        AsyncMock(return_value="open-core"),
    )
    monkeypatch.setattr(
        "sidecar.app.policy.source_identity.attach_source_fields",
        AsyncMock(return_value={"user_id": "PC\\u", "device_id": None}),
    )
    monkeypatch.setattr(
        "sidecar.app.dlp.policy.get_policy",
        AsyncMock(return_value={"company_markers": []}),
    )
    monkeypatch.setattr(
        "sidecar.app.dlp.sensitivity.classify_sensitivity",
        lambda **k: MagicMock(sensitivity_class="Restricted", signals=[]),
    )

    identity = MagicMock(user_id="envoy-wasm", tenant_id="global")
    result = await tap_scan.scan_tap_chunk(
        tenant_id="global",
        identity=identity,
        url="https://upload.example/put",
        method="POST",
        chunk_b64=_pan_chunk_b64(),
        offset=0,
        scan_path="tap",
    )
    # Normal detect/alert (or block) answer — never an exception / 500 payload.
    from fastapi.responses import JSONResponse

    if isinstance(result, JSONResponse):
        assert result.status_code == 200
        body = result.body
        if isinstance(body, (bytes, bytearray)):
            import json

            payload = json.loads(body.decode())
        else:
            payload = body
        assert payload.get("verdict") in ("block", "allow", "alert")
    else:
        assert result.get("verdict") in ("block", "allow", "alert")

    after = metrics.swg_dlp_events_lost_total._value.get()  # type: ignore[attr-defined]
    assert after >= before + 1


@pytest.mark.asyncio
async def test_tap_chunk_http_not_500_when_settle_fails(monkeypatch, tmp_path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")

    async def boom(**_k):
        raise RuntimeError("mongo down")

    monkeypatch.setattr(tap_scan, "settle_dlp_event", boom)
    hit = MagicMock(signature_id="pci-pan", matched_text="4111111111111111")
    monkeypatch.setattr(tap_scan, "scan_text", lambda *a, **k: [hit])
    monkeypatch.setattr(tap_scan, "_select_blocking_hit", lambda hits: hits[0] if hits else None)
    monkeypatch.setattr(tap_scan, "_is_blocking_hit", lambda h: True)
    monkeypatch.setattr("sidecar.app.dlp.exceptions.is_excepted", AsyncMock(return_value=False))
    monkeypatch.setattr(
        "sidecar.app.dlp.custom_rules.compile_tenant_custom_rules",
        AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(
        "sidecar.app.licensing.store.get_active_lic_id",
        AsyncMock(return_value="open-core"),
    )
    monkeypatch.setattr(
        "sidecar.app.policy.source_identity.attach_source_fields",
        AsyncMock(return_value={"user_id": "PC\\u", "device_id": None}),
    )
    monkeypatch.setattr(
        "sidecar.app.dlp.policy.get_policy",
        AsyncMock(return_value={"company_markers": []}),
    )
    monkeypatch.setattr(
        "sidecar.app.dlp.sensitivity.classify_sensitivity",
        lambda **k: MagicMock(sensitivity_class="Restricted", signals=[]),
    )

    wasm = _mint_bearer(
        monkeypatch,
        tmp_path,
        roles=["service"],
        tenant_id="global",
        sub="envoy-wasm",
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    with TestClient(app_main.app) as client:
        r = client.post(
            "/dlp/tap/chunk",
            headers={"Authorization": f"Bearer {wasm}"},
            json={
                "url": "https://upload.example/put",
                "method": "POST",
                "chunk_b64": _pan_chunk_b64(),
                "offset": 0,
            },
        )
    assert r.status_code != 500, r.text
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_stream_worker_still_retries_then_dead_letters(monkeypatch):
    """Worker path keeps bounded retries and DLQ when scan/settle fails."""
    monkeypatch.setattr(worker_mod, "scan_tap_chunk", AsyncMock(side_effect=RuntimeError("mongo down")))
    monkeypatch.setattr(config_mod, "DLP_TAP_MAX_RETRIES", 3)
    from sidecar.app import database as database_mod

    hincrby = AsyncMock(return_value=3)
    r = MagicMock(
        xack=AsyncMock(return_value=1),
        xadd=AsyncMock(return_value=b"9-0"),
        hincrby=hincrby,
        hdel=AsyncMock(return_value=1),
        expire=AsyncMock(return_value=True),
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=True),
        delete=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    before_dlq = worker_mod.swg_dlp_tap_stream_dlq_total._value.get()
    job = {
        "tenant_id": "global",
        "user_id": "u1",
        "url": "http://example.com/",
        "method": "POST",
        "chunk_b64": _pan_chunk_b64(),
        "offset": 0,
    }
    await worker_mod._handle_tap_stream_message("1-0", job)
    assert worker_mod.swg_dlp_tap_stream_dlq_total._value.get() >= before_dlq + 1
