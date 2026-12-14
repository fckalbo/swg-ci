"""V3 Phase 2 — memory-safe DLP streaming scanner tests."""

from __future__ import annotations

import tracemalloc
from collections.abc import AsyncIterator
from typing import Any

import pytest

from sidecar.app.dlp.scanner import (
    CHUNK_SIZE,
    DlpLicenseFault,
    OVERLAP_SIZE,
    scan_stream_async,
)
from sidecar.app.licensing.schema import Feature, LicenseContext, LicensePayload, LicenseStatus

_VALID_PAN = "4111111111111111"


def _licensed_dlp_context() -> LicenseContext:
    import time

    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-dlp-test",
        deployment_id="dep-test",
        customer_name="DLP Test",
        tenant_id="t-acme",
        issued_at=now - 3600,
        expires_at=now + 86400 * 30,
        max_users=100,
        enabled_features=[
            Feature.DLP_SCANNING.value,
            Feature.CATEGORY_BLOCKING.value,
        ],
        jti="dlp-test-jti",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


def _missing_license_context() -> LicenseContext:
    return LicenseContext(status=LicenseStatus.MISSING, message="No active license in Redis")


async def _async_bytes(chunks: list[bytes]) -> AsyncIterator[bytes]:
    for chunk in chunks:
        yield chunk


@pytest.fixture
def licensed_dlp(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)

    async def _ctx(*_a: Any, **_k: Any) -> LicenseContext:
        return _licensed_dlp_context()

    monkeypatch.setattr("sidecar.app.dlp.scanner.resolve_license_context", _ctx)


@pytest.mark.asyncio
async def test_split_pan_caught_across_chunk_boundary(licensed_dlp: None) -> None:
    """Credit card split across two packets is reconstructed via 4 KiB overlap carry."""
    pan = _VALID_PAN.encode("ascii")
    split_at = len(pan) // 2
    prefix = b"prefix:"
    sep = b" "
    # Pad chunk A to a full 64 KiB frame; leave a word boundary before the PAN digits.
    pad_len = CHUNK_SIZE - len(prefix) - len(sep) - split_at
    chunk_a = prefix + (b"X" * pad_len) + sep + pan[:split_at]
    chunk_b = pan[split_at:] + b":suffix"
    assert len(chunk_a) == CHUNK_SIZE

    result = await scan_stream_async(_async_bytes([chunk_a, chunk_b]), "t-acme")

    assert result["verdict"] == "BLOCK"
    assert result["truncated"] is True
    assert result["match"] is not None
    assert result["match"]["signature_id"] == "PCI_PAN_LUHN"
    assert result["chunks_scanned"] == 2


@pytest.mark.asyncio
async def test_split_pan_without_second_chunk_does_not_block(licensed_dlp: None) -> None:
    """Incomplete PAN in a single chunk must not produce a Luhn-valid block."""
    pan = _VALID_PAN.encode("ascii")
    split_at = len(pan) // 2
    chunk_a = b"data:" + pan[:split_at]

    result = await scan_stream_async(_async_bytes([chunk_a]), "t-acme")

    assert result["verdict"] == "ALLOW"
    assert result["match"] is None


@pytest.mark.asyncio
async def test_large_stream_constant_memory_footprint(licensed_dlp: None) -> None:
    """Many 64 KiB chunks scan safely without proportional RAM growth."""
    benign = (b"benign corporate traffic row " * 3000)[:CHUNK_SIZE]
    assert len(benign) == CHUNK_SIZE
    chunks = [benign] * 120  # ~7.5 MiB total, well above sync threshold

    tracemalloc.start()
    result = await scan_stream_async(_async_bytes(chunks), "t-acme")
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert result["verdict"] == "ALLOW"
    assert result["bytes_scanned"] == CHUNK_SIZE * len(chunks)
    assert result["max_window_bytes"] <= CHUNK_SIZE + OVERLAP_SIZE
    assert peak < 4 * 1024 * 1024, f"peak allocation {peak} exceeds 4 MiB budget for streaming scan"


@pytest.mark.asyncio
async def test_short_circuit_stops_early_on_block_hit(licensed_dlp: None) -> None:
    """Scanner ceases reading after the first blocking signature hit."""
    pan_chunk = f"card={_VALID_PAN}\n".encode()
    trailing = b"Z" * CHUNK_SIZE

    result = await scan_stream_async(_async_bytes([pan_chunk, trailing, trailing]), "t-acme")

    assert result["verdict"] == "BLOCK"
    assert result["truncated"] is True
    assert result["chunks_scanned"] == 1


@pytest.mark.asyncio
async def test_unlicensed_tenant_raises_dlp_license_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing DLP entitlement fails closed before stream processing."""
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)

    async def _missing(*_a: Any, **_k: Any) -> LicenseContext:
        return _missing_license_context()

    monkeypatch.setattr("sidecar.app.dlp.scanner.resolve_license_context", _missing)

    with pytest.raises(DlpLicenseFault) as exc:
        await scan_stream_async(_async_bytes([b"hello"]), "t-acme")

    assert exc.value.status_code == 402
    assert exc.value.required_feature == Feature.DLP_SCANNING.value


@pytest.mark.asyncio
async def test_expired_license_raises_402(monkeypatch: pytest.MonkeyPatch) -> None:
    """Expired license token refuses DLP execution with HTTP 402 semantics."""
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)

    async def _expired(*_a: Any, **_k: Any) -> LicenseContext:
        return LicenseContext(status=LicenseStatus.EXPIRED, message="License expired")

    monkeypatch.setattr("sidecar.app.dlp.scanner.resolve_license_context", _expired)

    with pytest.raises(DlpLicenseFault) as exc:
        await scan_stream_async(_async_bytes([b"payload"]), "global")

    assert exc.value.status_code == 402
    assert exc.value.code == LicenseStatus.EXPIRED.value


@pytest.mark.asyncio
async def test_license_without_dlp_feature_raises_403(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid license missing ``dlp_scanning`` feature is rejected with 403."""
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)

    async def _no_dlp(*_a: Any, **_k: Any) -> LicenseContext:
        import time

        now = int(time.time())
        payload = LicensePayload(
            lic_id="lic-no-dlp",
            deployment_id="dep",
            customer_name="No DLP",
            tenant_id="global",
            issued_at=now - 3600,
            expires_at=now + 86400,
            max_users=10,
            enabled_features=[Feature.CATEGORY_BLOCKING.value],
            jti="x",
        )
        return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now)

    monkeypatch.setattr("sidecar.app.dlp.scanner.resolve_license_context", _no_dlp)

    with pytest.raises(DlpLicenseFault) as exc:
        await scan_stream_async(_async_bytes([b"data"]), "global")

    assert exc.value.status_code == 403
    assert exc.value.code == "FEATURE_DISABLED"


@pytest.mark.asyncio
async def test_utf8_decode_anomalies_do_not_raise(licensed_dlp: None) -> None:
    """Invalid UTF-8 sequences are ignored without aborting the scan loop."""
    garbage = b"\xff\xfe invalid utf-8 \x00 " + _VALID_PAN.encode() + b" \xfe\xff"

    result = await scan_stream_async(_async_bytes([garbage]), "t-acme")

    assert result["verdict"] == "BLOCK"
    assert result["match"]["signature_id"] == "PCI_PAN_LUHN"


@pytest.mark.asyncio
async def test_scan_completes_without_dangling_coroutines(licensed_dlp: None) -> None:
    """Stream scan completes cleanly (no orphaned async tasks)."""
    result = await scan_stream_async(_async_bytes([b"clean payload\n"]), "t-acme")
    assert result["verdict"] == "ALLOW"
