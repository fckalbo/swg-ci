"""Unit tests for DLP tap Redis stream worker (A-001, A-003, A-004, A-015)."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.responses import JSONResponse
from starlette import status

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import dlp_tap_worker as worker_mod


def _pan_chunk_b64() -> str:
    import base64

    return base64.b64encode(b"4111111111111111").decode()


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (
            JSONResponse(
                status_code=200,
                content={"verdict": "block", "signature_id": "pan"},
            ),
            "block",
        ),
        (
            JSONResponse(status_code=400, content={"detail": "Invalid chunk_b64"}),
            "validation_error",
        ),
        (
            JSONResponse(
                status_code=413,
                content={"detail": "Chunk exceeds tap limit of 4096 bytes"},
            ),
            "validation_error",
        ),
        ({"verdict": "allow", "scan_path": "tap"}, "allow"),
        ({"verdict": "block", "scan_path": "tap"}, "block"),
    ],
)
def test_tap_verdict_from_result(result, expected: str) -> None:
    assert worker_mod.tap_verdict_from_result(result) == expected


@pytest.mark.asyncio
async def test_process_tap_message_block_increments_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """200 JSONResponse block counts as block and ACKs (A-001)."""
    monkeypatch.setattr(
        worker_mod,
        "scan_tap_chunk",
        AsyncMock(
            return_value=JSONResponse(
                status_code=200,
                content={"verdict": "block", "signature_id": "pan"},
            )
        ),
    )
    r = MagicMock(
        xack=AsyncMock(return_value=1),
        hdel=AsyncMock(return_value=1),
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=True),
        delete=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    before_blocked = worker_mod.swg_dlp_tap_stream_blocked_total._value.get()
    before_processed = worker_mod.swg_dlp_tap_stream_processed_total._value.get()

    await worker_mod.process_tap_stream_message(
        "1-0",
        {
            "tenant_id": "global",
            "user_id": "u1",
            "url": "http://example.com/",
            "method": "POST",
            "chunk_b64": _pan_chunk_b64(),
            "offset": 0,
        },
    )

    r.xack.assert_awaited_once()
    assert worker_mod.swg_dlp_tap_stream_blocked_total._value.get() == before_blocked + 1
    assert worker_mod.swg_dlp_tap_stream_processed_total._value.get() == before_processed + 1


@pytest.mark.asyncio
async def test_process_tap_message_validation_error_not_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """400 JSONResponse must not increment blocked counter (A-001)."""
    monkeypatch.setattr(
        worker_mod,
        "scan_tap_chunk",
        AsyncMock(
            return_value=JSONResponse(
                status_code=400,
                content={"detail": "Invalid chunk_b64"},
            )
        ),
    )
    r = MagicMock(
        xack=AsyncMock(return_value=1),
        hdel=AsyncMock(return_value=1),
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=True),
        delete=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    before_blocked = worker_mod.swg_dlp_tap_stream_blocked_total._value.get()

    await worker_mod.process_tap_stream_message("2-0", {"tenant_id": "global", "chunk_b64": "!!!"})

    r.xack.assert_awaited_once()
    assert worker_mod.swg_dlp_tap_stream_blocked_total._value.get() == before_blocked


@pytest.mark.asyncio
async def test_process_tap_message_skips_already_done(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reclaimed PEL entry with done key ACKs without rescanning (Phase 4.1)."""
    scan = AsyncMock()
    monkeypatch.setattr(worker_mod, "scan_tap_chunk", scan)

    async def fake_get(key: str):
        if str(key).startswith(config_mod.DLP_TAP_DONE_PREFIX):
            return b"1"
        return None

    r = MagicMock(
        xack=AsyncMock(return_value=1),
        hdel=AsyncMock(return_value=1),
        get=AsyncMock(side_effect=fake_get),
        set=AsyncMock(return_value=False),
        delete=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    before_skip = worker_mod.swg_dlp_tap_stream_duplicate_skip_total._value.get()
    before_processed = worker_mod.swg_dlp_tap_stream_processed_total._value.get()

    await worker_mod.process_tap_stream_message(
        "99-0",
        {"tenant_id": "global", "chunk_b64": _pan_chunk_b64(), "offset": 0},
    )

    scan.assert_not_awaited()
    r.xack.assert_awaited_once()
    assert worker_mod.swg_dlp_tap_stream_duplicate_skip_total._value.get() == before_skip + 1
    assert worker_mod.swg_dlp_tap_stream_processed_total._value.get() == before_processed


@pytest.mark.asyncio
async def test_handle_failure_re_enqueues_without_ack_on_first_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Transient scan errors re-enqueue and ACK original (A-004)."""
    monkeypatch.setattr(worker_mod, "scan_tap_chunk", AsyncMock(side_effect=RuntimeError("mongo down")))
    hincrby = AsyncMock(return_value=1)
    r = MagicMock(
        xack=AsyncMock(return_value=1),
        xadd=AsyncMock(return_value=b"3-0"),
        hincrby=hincrby,
        hdel=AsyncMock(return_value=1),
        expire=AsyncMock(return_value=True),
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=True),
        delete=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    job = {
        "tenant_id": "global",
        "user_id": "u1",
        "url": "http://example.com/",
        "method": "POST",
        "chunk_b64": _pan_chunk_b64(),
        "offset": 0,
    }

    await worker_mod._handle_tap_stream_message("1-0", job)

    r.xadd.assert_awaited()
    xadd_stream = r.xadd.await_args.args[0]
    assert xadd_stream == config_mod.DLP_TAP_STREAM_NAME
    r.xack.assert_awaited_once()
    hincrby.assert_awaited_once()


@pytest.mark.asyncio
async def test_handle_failure_moves_to_dlq_after_max_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    """After DLP_TAP_MAX_RETRIES the job goes to DLQ (A-004)."""
    monkeypatch.setattr(worker_mod, "scan_tap_chunk", AsyncMock(side_effect=RuntimeError("redis")))
    monkeypatch.setattr(config_mod, "DLP_TAP_MAX_RETRIES", 3)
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

    await worker_mod._handle_tap_stream_message("1-0", {"tenant_id": "global", "chunk_b64": "YQ=="})

    dlq_call = next(
        (c for c in r.xadd.await_args_list if c.args[0] == config_mod.DLP_TAP_DLQ_STREAM_NAME),
        None,
    )
    assert dlq_call is not None
    assert worker_mod.swg_dlp_tap_stream_dlq_total._value.get() == before_dlq + 1


@pytest.mark.asyncio
async def test_start_background_reclaims_stale_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Startup runs XAUTOCLAIM reclaim (A-003)."""
    init = AsyncMock()
    reclaim = AsyncMock(return_value=[])
    monkeypatch.setattr(worker_mod, "init_dlp_tap_stream_group", init)
    monkeypatch.setattr(worker_mod, "reclaim_stale_tap_chunks", reclaim)

    await worker_mod.start_dlp_tap_worker_background()

    init.assert_awaited_once()
    reclaim.assert_awaited_once()


@pytest.mark.asyncio
async def test_reclaim_stale_tap_chunks_parses_xautoclaim(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.dlp import tap_stream as tap_stream_mod

    payload = {
        b"tenant_id": b"global",
        b"chunk_b64": b"YQ==",
        b"offset": b"0",
        b"url": b"http://x/",
        b"method": b"POST",
        b"eof": b"0",
    }
    r = MagicMock(
        xautoclaim=AsyncMock(return_value=("0-0", [(b"5-0", payload)], [])),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)

    jobs = await tap_stream_mod.reclaim_stale_tap_chunks(min_idle_ms=5000, count=4)

    assert len(jobs) == 1
    assert jobs[0][0] == "5-0"
    assert jobs[0][1]["tenant_id"] == "global"
    r.xautoclaim.assert_awaited_once()


@pytest.mark.asyncio
async def test_worker_processes_pending_before_blocking_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Worker drains pending (0) before blocking on new entries."""
    reads: list[str] = []

    async def fake_read(*, stream_id: str) -> list[tuple[str, dict]]:
        reads.append(stream_id)
        if stream_id == "0":
            return [("1-0", {"tenant_id": "global", "chunk_b64": "YQ==", "offset": 0})]
        return []

    handled: list[str] = []

    async def fake_handle(msg_key: str, _job: dict) -> None:
        handled.append(msg_key)
        database_mod.shutdown_event = MagicMock(is_set=MagicMock(return_value=True))

    monkeypatch.setattr(database_mod, "redis_client", MagicMock())
    monkeypatch.setattr(database_mod, "shutdown_event", MagicMock(is_set=MagicMock(return_value=False)))
    monkeypatch.setattr(worker_mod, "_read_tap_stream_batch", fake_read)
    monkeypatch.setattr(worker_mod, "_handle_tap_stream_message", fake_handle)
    monkeypatch.setattr(worker_mod, "reclaim_stale_tap_chunks", AsyncMock(return_value=[]))

    await worker_mod.dlp_tap_stream_worker()

    assert reads[0] == "0"
    assert handled == ["1-0"]


def test_default_consumer_name_is_fixed_leader() -> None:
    """Consumer name must not include PID (A-003)."""
    assert config_mod.DLP_TAP_CONSUMER_NAME == "dlp-tap-leader"
