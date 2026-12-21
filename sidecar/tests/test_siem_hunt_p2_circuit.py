"""Hunt P2 (OPS-01 / BE-04): the SIEM webhook circuit must recover on its own.

Before this fix the circuit opened after ~15 s of SIEM outage and never closed:
every send returned early, only a successful send closed it, and events that
arrived while it was open were dropped. These tests pin the half-open retry,
the held (not dropped) queue, and the in-order bounded replay.
"""

from __future__ import annotations

import gzip
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.integrations import export_buffer
from sidecar.app.workers import siem_forwarder as siem

URL = "http://mock-siem.test/hook"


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


class _Resp:
    def __init__(self, status: int) -> None:
        self.status_code = status


class _Siem:
    """Fake webhook receiver: records every event it accepts, in arrival order."""

    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.calls = 0
        self.events: list[dict[str, Any]] = []

    async def post(self, _url, content=None, headers=None, json=None, timeout=None):  # noqa: A002
        self.calls += 1
        if self.status >= 300:
            return _Resp(self.status)
        if json is not None:
            self.events.append(json)
        else:
            payload = __import__("json").loads(gzip.decompress(content).decode())
            self.events.extend(payload["events"])
        return _Resp(self.status)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    spill = tmp_path / "spill.jsonl"
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_MAX_BYTES", 50 * 1024 * 1024)
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_DRAIN_BATCH", 2)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_CAP_SEC", 0.02)
    monkeypatch.setattr(siem.asyncio, "sleep", AsyncMock())
    cfg: dict[str, Any] = {
        "enabled": True,
        "destination_type": "webhook",
        "webhook_url": URL,
        "format": "json",
        "circuit_state": "closed",
        "last_error": "",
        "batch_size": 100,
    }

    async def _get() -> dict[str, Any]:
        return dict(cfg)

    async def _save(patch: dict[str, Any]) -> dict[str, Any]:
        cfg.update(patch)
        return dict(cfg)

    monkeypatch.setattr(siem, "get_log_export_config", _get)
    monkeypatch.setattr(siem, "save_log_export_config", _save)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(set=AsyncMock(), incr=AsyncMock(), get=AsyncMock(return_value=None), incrby=AsyncMock()))
    dlq = MagicMock(insert_one=AsyncMock())
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", dlq)
    return {"cfg": cfg, "spill": spill, "dlq": dlq}


def _ev(n: int) -> dict[str, Any]:
    return {"event_type": "block", "url": f"https://e{n}.example/", "source": {"mongo_id": f"m{n}"}}


def _item(n: int) -> siem._SiemWorkItem:
    return siem._SiemWorkItem(label="requests(block)", resume_token={"_data": f"t{n}"}, event=_ev(n))


def _spilled(spill: Path) -> list[str]:
    if not spill.is_file():
        return []
    return [json.loads(line)["url"] for line in spill.read_text().splitlines() if line.strip()]


@pytest.mark.asyncio
async def test_trip_records_since_and_bounded_jittered_retry(env) -> None:
    before = time.time()
    await siem._trip_circuit("http_status=503")
    cfg = env["cfg"]
    assert cfg["circuit_state"] == "open"
    assert cfg.get("circuit_opened_at"), "the page needs 'paused since'"
    retry_at = float(cfg["circuit_retry_at"])
    base = float(config_mod.SIEM_CIRCUIT_RETRY_BASE_SEC)
    assert before + base * 0.5 <= retry_at <= time.time() + base * 1.5
    first_opened = cfg["circuit_opened_at"]

    # A failed half-open probe re-opens with a longer (but capped) wait; "since" is kept.
    for _ in range(30):
        await siem._trip_circuit("http_status=503")
    retry_at = float(env["cfg"]["circuit_retry_at"])
    cap = float(config_mod.SIEM_CIRCUIT_RETRY_CAP_SEC)
    assert retry_at <= time.time() + cap * 1.5
    assert retry_at >= time.time() + cap * 0.5
    assert env["cfg"]["circuit_opened_at"] == first_opened


@pytest.mark.asyncio
async def test_events_while_open_are_held_not_dropped(env, monkeypatch) -> None:
    env["cfg"].update({"circuit_state": "open", "circuit_retry_at": time.time() + 600})
    saved: list[str] = []

    async def _save_tok(label, tok):
        saved.append(tok["_data"])

    monkeypatch.setattr(siem, "_save_resume_token", _save_tok)
    client = _Siem()
    await siem._flush_siem_batch(client, [_item(1), _item(2)])
    assert client.calls == 0
    assert _spilled(env["spill"]) == ["https://e1.example/", "https://e2.example/"]
    # Held durably on the box: the change stream may move on.
    assert saved == ["t1", "t2"]
    assert await export_buffer.spill_waiting_count() == 2


@pytest.mark.asyncio
async def test_half_open_probe_closes_circuit_and_replays_in_order(env) -> None:
    for n in (1, 2, 3, 4, 5):
        await export_buffer.spill_export_event(_ev(n))
    env["cfg"].update(
        {
            "circuit_state": "open",
            "circuit_opened_at": "2026-12-21T10:00:00+00:00",
            "circuit_retry_at": time.time() - 1,
            "last_error": "http_status=503",
        }
    )
    client = _Siem()
    await siem._replay_held_events(client)
    assert env["cfg"]["circuit_state"] == "closed"
    assert [e["url"] for e in client.events] == [f"https://e{n}.example/" for n in (1, 2, 3, 4, 5)]
    assert _spilled(env["spill"]) == []
    assert await export_buffer.spill_waiting_count() == 0


@pytest.mark.asyncio
async def test_open_circuit_before_retry_time_sends_nothing(env) -> None:
    await export_buffer.spill_export_event(_ev(1))
    env["cfg"].update({"circuit_state": "open", "circuit_retry_at": time.time() + 600})
    client = _Siem()
    await siem._replay_held_events(client)
    assert client.calls == 0
    assert env["cfg"]["circuit_state"] == "open"
    assert _spilled(env["spill"]) == ["https://e1.example/"]


@pytest.mark.asyncio
async def test_failed_probe_keeps_events_in_order_and_backs_off(env) -> None:
    for n in (1, 2, 3):
        await export_buffer.spill_export_event(_ev(n))
    env["cfg"].update(
        {"circuit_state": "open", "circuit_opened_at": "2026-12-21T10:00:00+00:00", "circuit_retry_at": time.time() - 1}
    )
    client = _Siem(status=503)
    await siem._replay_held_events(client)
    assert client.calls == 1, "half-open sends exactly one probe"
    assert env["cfg"]["circuit_state"] == "open"
    assert float(env["cfg"]["circuit_retry_at"]) > time.time()
    assert _spilled(env["spill"]) == [f"https://e{n}.example/" for n in (1, 2, 3)]
    # A replayed batch is not a new failure record.
    env["dlq"].insert_one.assert_not_called()


@pytest.mark.asyncio
async def test_new_events_queue_behind_backlog_after_close(env) -> None:
    """Order: live events must not overtake events still waiting from the outage."""
    await export_buffer.spill_export_event(_ev(1))
    client = _Siem()
    await siem._flush_siem_batch(client, [_item(2)])
    assert client.calls == 0
    await siem._replay_held_events(client)
    assert [e["url"] for e in client.events] == ["https://e1.example/", "https://e2.example/"]


@pytest.mark.asyncio
async def test_replay_pass_is_bounded(env, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SIEM_REPLAY_MAX_BATCHES_PER_PASS", 2)
    for n in range(1, 8):
        await export_buffer.spill_export_event(_ev(n))
    client = _Siem()
    await siem._replay_held_events(client)
    # 2 batches of SIEM_EXPORT_SPILL_DRAIN_BATCH=2.
    assert [e["url"] for e in client.events] == [f"https://e{n}.example/" for n in (1, 2, 3, 4)]
    assert len(_spilled(env["spill"])) == 3
    await siem._replay_held_events(client)
    await siem._replay_held_events(client)
    assert [e["url"] for e in client.events] == [f"https://e{n}.example/" for n in range(1, 8)]


@pytest.mark.asyncio
async def test_outage_then_recovery_end_to_end(env) -> None:
    """SIEM down → circuit opens → later events held → SIEM back → probe closes → all delivered in order."""
    client = _Siem(status=503)
    await siem._flush_siem_batch(client, [_item(1), _item(2)])
    assert env["cfg"]["circuit_state"] == "open"
    await siem._flush_siem_batch(client, [_item(3)])
    calls_while_open = client.calls
    await siem._replay_held_events(client)  # retry time not reached
    assert client.calls == calls_while_open
    client.status = 200
    env["cfg"]["circuit_retry_at"] = time.time() - 1
    await siem._replay_held_events(client)
    assert env["cfg"]["circuit_state"] == "closed"
    assert [e["url"] for e in client.events] == [f"https://e{n}.example/" for n in (1, 2, 3)]
