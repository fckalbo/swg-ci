"""SIEM circuit breaker, spill buffer, and drain-loop regression tests."""

from __future__ import annotations

import asyncio
import gzip
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.integrations import export_buffer
from sidecar.app.workers import siem_forwarder as siem


@pytest.fixture(autouse=True)
def _allow_test_receivers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hunt P2 round 3: these tests post to fake hosts or a loopback receiver. The product
    refuses loopback and unresolvable destinations; only these tests allow them, here."""
    from sidecar.app.workers import siem_forwarder as _siem

    async def _unpinned(url: str):
        # Round 4: post to the URL as given (no resolve, no pin) - test receivers only.
        return None, _siem._Pinned(url=url, headers={}, extensions={})

    # raising=True: if the guard is renamed again this stub fails instead of silently doing nothing.
    monkeypatch.setattr(_siem, "_pin_destination", _unpinned)


@pytest.mark.asyncio
async def test_post_siem_spills_and_trips_circuit_on_exhausted_503(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Webhook 503 exhausts retries → spill file + circuit open."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://mock-siem.test/hook")
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_CAP_SEC", 0.02)
    spill = tmp_path / "swg-export-spill.jsonl"
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_MAX_BYTES", 50 * 1024 * 1024)

    cfg_state: dict = {"circuit_state": "closed", "enabled": True, "destination_type": "webhook", "webhook_url": "http://mock-siem.test/hook"}

    async def _get_cfg() -> dict:
        return dict(cfg_state)

    async def _save_cfg(patch: dict) -> None:
        cfg_state.update(patch)

    monkeypatch.setattr(siem, "get_log_export_config", _get_cfg)
    monkeypatch.setattr(siem, "save_log_export_config", _save_cfg)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock()))
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", MagicMock(insert_one=AsyncMock()))
    monkeypatch.setattr(siem.asyncio, "sleep", AsyncMock())

    class Resp503:
        status_code = 503

    client = MagicMock()
    client.post = AsyncMock(return_value=Resp503())
    body = {"event_type": "block", "url": "https://evil.example/", "audit_seq": 1}

    ok = await siem._post_siem_event(client, body)
    assert ok is False
    assert spill.is_file()
    lines = spill.read_text().strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["url"] == "https://evil.example/"
    assert cfg_state["circuit_state"] == "open"


@pytest.mark.asyncio
async def test_circuit_open_skips_webhook_post(monkeypatch: pytest.MonkeyPatch) -> None:
    """Open circuit short-circuits delivery without blocking callers."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://mock-siem.test/hook")

    async def _get_cfg() -> dict:
        return {"circuit_state": "open", "enabled": True, "destination_type": "webhook", "webhook_url": "http://mock-siem.test/hook"}

    monkeypatch.setattr(siem, "get_log_export_config", _get_cfg)
    client = MagicMock()
    client.post = AsyncMock()
    ok = await siem._post_siem_event(client, {"event_type": "block"})
    assert ok is False
    client.post.assert_not_called()


@pytest.mark.asyncio
async def test_spill_drain_delivers_when_webhook_recovers(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Spilled events drain when circuit closes and webhook returns 200."""
    spill = tmp_path / "swg-export-spill.jsonl"
    event = {"event_type": "block", "url": "https://recovered.example/"}
    spill.write_text(json.dumps(event) + "\n", encoding="utf-8")
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_DRAIN_BATCH", 10)
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_DRAIN_INTERVAL_SEC", 0.01)

    cfg_state = {"circuit_state": "closed", "enabled": True, "destination_type": "webhook", "webhook_url": "http://mock-siem.test/hook"}

    async def _get_cfg() -> dict:
        return dict(cfg_state)

    async def _save_cfg(patch: dict) -> None:
        cfg_state.update(patch)

    monkeypatch.setattr(siem, "get_log_export_config", _get_cfg)
    monkeypatch.setattr(siem, "save_log_export_config", _save_cfg)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://mock-siem.test/hook")
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock()))

    posted: list[dict] = []

    class Resp200:
        status_code = 200

    client = MagicMock()

    async def _post(_url, json=None, timeout=None):
        posted.append(json or {})
        return Resp200()

    client.post = _post

    batch = await export_buffer.drain_spill_batch(max_lines=10)
    assert len(batch) == 1
    ok = await siem._post_siem_event(client, batch[0])
    assert ok is True
    assert posted[0]["url"] == "https://recovered.example/"
    assert cfg_state["circuit_state"] == "closed"


@pytest.mark.asyncio
async def test_spill_drops_increment_when_cap_exceeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """When spill cannot accept data, dropped_total increments."""
    from sidecar.app import database as database_mod

    spill = tmp_path / "spill.jsonl"
    spill.write_bytes(b"x" * 3000)
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_MAX_BYTES", 2048)

    r = MagicMock()
    r.incrby = AsyncMock()
    r.get = AsyncMock(return_value=None)
    r.set = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)

    # Force append failure path (corrupt/unwritable parent)
    monkeypatch.setattr(export_buffer, "_append_line_sync", lambda *_a, **_k: (False, 3000))

    ok = await export_buffer.spill_export_event({"event_type": "block", "url": "https://drop.test/"})
    assert ok is False
    r.incrby.assert_awaited_with(export_buffer._REDIS_DROPPED_KEY, 1)


@pytest.mark.asyncio
async def test_spill_truncates_oldest_half_when_over_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Over-cap spill rotates by keeping newest half + new line."""
    monkeypatch.setattr(database_mod, "redis_client", None)
    spill = tmp_path / "spill.jsonl"
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_MAX_BYTES", 512)

    big = {"event_type": "block", "url": "https://big.test/" + ("x" * 400)}
    assert await export_buffer.spill_export_event(big) is True
    assert await export_buffer.spill_export_event({"event_type": "block", "url": "https://second.test/"}) is True
    assert spill.stat().st_size <= 512 + 256


@pytest.mark.asyncio
async def test_post_siem_batch_gzip_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    """Multi-event batches POST gzip-compressed JSON envelope."""
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "http://mock-siem.test/hook")
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)

    async def _get_cfg() -> dict:
        return {
            "circuit_state": "closed",
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": "http://mock-siem.test/hook",
            "batch_size": 100,
        }

    monkeypatch.setattr(siem, "get_log_export_config", _get_cfg)
    monkeypatch.setattr(siem, "save_log_export_config", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock()))

    captured: dict = {}

    class Resp200:
        status_code = 200

    client = MagicMock()

    async def _post(_url, content=None, headers=None, json=None, timeout=None):
        captured["content"] = content
        captured["headers"] = headers or {}
        return Resp200()

    client.post = _post
    events = [
        {"event_type": "block", "url": "https://a.example/"},
        {"event_type": "block", "url": "https://b.example/"},
    ]
    ok = await siem._post_siem_batch(client, events)
    assert ok is True
    assert captured["headers"].get("Content-Encoding") == "gzip"
    raw = gzip.decompress(captured["content"])
    payload = json.loads(raw.decode())
    assert payload["batch"] is True
    assert payload["count"] == 2
    assert len(payload["events"]) == 2


@pytest.mark.asyncio
async def test_batch_delivery_worker_flushes_on_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """In-memory batch worker flushes when batch_size reached."""
    monkeypatch.setattr(database_mod, "shutdown_event", None)
    monkeypatch.setattr(database_mod, "background_leader", True)

    async def _get_cfg() -> dict:
        return {"batch_size": 2, "batch_interval_sec": 60, "circuit_state": "closed", "enabled": True, "destination_type": "webhook", "webhook_url": "http://x"}

    monkeypatch.setattr(siem, "get_log_export_config", _get_cfg)
    flush_calls: list[int] = []

    async def _flush(_client, items):
        flush_calls.append(len(items))

    monkeypatch.setattr(siem, "_flush_siem_batch", _flush)
    client = MagicMock()
    q: asyncio.Queue = asyncio.Queue()
    task = asyncio.create_task(siem._siem_batch_delivery_worker(q, client))
    tok = {"_data": "t"}
    await q.put(siem._SiemWorkItem(label="l", resume_token=tok, event={"event_type": "block", "url": "https://1/"}))
    await q.put(siem._SiemWorkItem(label="l", resume_token=tok, event={"event_type": "block", "url": "https://2/"}))
    await asyncio.sleep(0.05)
    await q.put(None)
    await asyncio.wait_for(task, timeout=2.0)
    assert flush_calls == [2]
