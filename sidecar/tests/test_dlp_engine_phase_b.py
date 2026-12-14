"""Wave 2 Phase B: engine client hold + classify proxy rejection."""

from __future__ import annotations

from sidecar.app.dlp import engine_client


def test_engine_disabled_by_default(monkeypatch) -> None:
    monkeypatch.setattr(engine_client.config, "DLP_ENGINE_URL", "")
    assert engine_client.engine_enabled() is False
    assert engine_client.classify_proxy_allowed() is False


def test_classify_proxy_hold_even_when_url_set(monkeypatch) -> None:
    monkeypatch.setattr(engine_client.config, "DLP_ENGINE_URL", "http://dlp-engine:8000")
    monkeypatch.setattr(engine_client.config, "DLP_ENGINE_CLASSIFY", False)
    assert engine_client.engine_enabled() is True
    assert engine_client.classify_proxy_allowed() is False  # W2-02


def test_classify_proxy_requires_explicit_flag(monkeypatch) -> None:
    monkeypatch.setattr(engine_client.config, "DLP_ENGINE_URL", "http://dlp-engine:8000")
    monkeypatch.setattr(engine_client.config, "DLP_ENGINE_CLASSIFY", True)
    assert engine_client.classify_proxy_allowed() is True


def test_scan_chunk_route_unit() -> None:
    import asyncio
    import base64

    from sidecar.app.dlp.engine_routes import ScanChunkBody, scan_chunk

    body = ScanChunkBody(
        tenant_id="global",
        chunk_b64=base64.b64encode(b"hello world no pan").decode(),
    )
    out = asyncio.run(scan_chunk(body))
    assert out["verdict"] == "allow"
    assert out["scan_path"] == "engine_chunk"
