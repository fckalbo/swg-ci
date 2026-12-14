"""Edge AI DLP pipeline — tmpfs spool, UDS client, fail-open/closed degradation."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from sidecar.app.dlp.ai_classifier_client import AiClassifierFault, AiScanResponse
from sidecar.app.dlp.ai_spool import ai_spool_path, remove_ai_spool_file, spool_stream_to_ai_tmpfs
from sidecar.app.dlp.edge_ai import (
    _degraded_result,
    _map_ai_response,
    scan_spooled_file_via_edge_ai,
    scan_stream_for_dlp,
)
from sidecar.app.licensing.schema import Feature, LicenseContext, LicensePayload, LicenseStatus


def _licensed_dlp_context() -> LicenseContext:
    import time

    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-dlp-ai",
        deployment_id="dep-test",
        customer_name="DLP AI Test",
        tenant_id="t-acme",
        issued_at=now - 3600,
        expires_at=now + 86400 * 30,
        max_users=100,
        enabled_features=[Feature.DLP_SCANNING.value],
        jti="dlp-ai-jti",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


@pytest.fixture
def licensed_dlp(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)

    async def _ctx(*_a, **_k):
        return _licensed_dlp_context()

    monkeypatch.setattr("sidecar.app.dlp.scanner.resolve_license_context", _ctx)


async def _async_bytes(chunks: list[bytes]) -> AsyncIterator[bytes]:
    for chunk in chunks:
        yield chunk


def test_map_ai_response_blocked() -> None:
    resp = AiScanResponse(status="blocked", score=0.98, reason="dlp_violation")
    result = _map_ai_response(tenant_id="t-acme", bytes_scanned=128, response=resp)
    assert result["verdict"] == "BLOCK"
    assert result["signature_id"] == "DLP_VIOLATION"
    assert result["scan_path"] == "edge_ai"
    assert result["ai_score"] == 0.98


def test_map_ai_response_allowed() -> None:
    resp = AiScanResponse(status="allowed", score=0.05)
    result = _map_ai_response(tenant_id="t-acme", bytes_scanned=64, response=resp)
    assert result["verdict"] == "ALLOW"
    assert result["scan_path"] == "edge_ai"


def test_degraded_fail_open(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_AI_FAIL_OPEN", True)
    fault = AiClassifierFault(code="timeout", message="infer timeout")
    result = _degraded_result(tenant_id="t-acme", bytes_scanned=10, fault=fault)
    assert result["verdict"] == "ALLOW"
    assert result["scan_path"] == "edge_ai_fail_open"
    assert result["degraded"] is True


def test_degraded_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_AI_FAIL_OPEN", False)
    fault = AiClassifierFault(code="socket_error", message="connection refused")
    result = _degraded_result(tenant_id="t-acme", bytes_scanned=10, fault=fault)
    assert result["verdict"] == "BLOCK"
    assert result["scan_path"] == "edge_ai_fail_closed"
    assert result["signature_id"] == "EDGE_AI_UNAVAILABLE"


@pytest.mark.asyncio
async def test_spool_stream_to_ai_tmpfs(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_AI_SPOOL_DIR", str(tmp_path))
    correlation_id = "cid-spool-test"
    data = b"hello edge ai spool " * 100
    file_path, total = await spool_stream_to_ai_tmpfs(
        _async_bytes([data[:50], data[50:]]),
        tenant_id="t-acme",
        correlation_id=correlation_id,
    )
    assert total == len(data)
    assert file_path == str(ai_spool_path(tenant_id="t-acme", correlation_id=correlation_id))
    assert (tmp_path / f"t-acme_{correlation_id}.bin").read_bytes() == data
    await remove_ai_spool_file(file_path)
    assert not (tmp_path / f"t-acme_{correlation_id}.bin").exists()


@pytest.mark.asyncio
async def test_scan_spooled_file_via_edge_ai(monkeypatch: pytest.MonkeyPatch, licensed_dlp: None) -> None:
    from sidecar.app import config as config_mod
    from sidecar.app.dlp.ai_classifier_client import AiScanRequest

    monkeypatch.setattr(config_mod, "SWG_AI_CLASSIFIER_ENABLED", True)

    async def _fake_scan(req: AiScanRequest):
        assert req.file_path == "/run/ai-swg/spool/sample.bin"
        assert req.tenant_id == "t-acme"
        return AiScanResponse(status="blocked", reason="dlp_violation", score=0.99)

    monkeypatch.setattr("sidecar.app.dlp.edge_ai.request_ai_scan", _fake_scan)

    result = await scan_spooled_file_via_edge_ai(
        "/run/ai-swg/spool/sample.bin",
        tenant_id="t-acme",
        correlation_id="cid-1",
        content_length=512,
    )
    assert result["verdict"] == "BLOCK"
    assert result["signature_id"] == "DLP_VIOLATION"


@pytest.mark.asyncio
async def test_scan_stream_for_dlp_routes_to_regex_when_ai_off(
    monkeypatch: pytest.MonkeyPatch,
    licensed_dlp: None,
) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_AI_CLASSIFIER_ENABLED", False)
    result = await scan_stream_for_dlp(_async_bytes([b"benign payload"]), "t-acme")
    assert result["verdict"] == "ALLOW"
    assert result.get("scan_path") != "edge_ai"


@pytest.mark.asyncio
async def test_scan_stream_for_dlp_routes_to_edge_ai(
    monkeypatch: pytest.MonkeyPatch,
    licensed_dlp: None,
) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_AI_CLASSIFIER_ENABLED", True)

    async def _fake_edge(*_a, **_k):
        return {"verdict": "ALLOW", "scan_path": "edge_ai", "bytes_scanned": 4}

    monkeypatch.setattr("sidecar.app.dlp.edge_ai.scan_stream_via_edge_ai", _fake_edge)
    result = await scan_stream_for_dlp(_async_bytes([b"data"]), "t-acme", correlation_id="cid-x")
    assert result["scan_path"] == "edge_ai"
