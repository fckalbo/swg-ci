"""W3-S1 F-038: poison DLP tap jobs must DLQ after max retries counted by job id, not stream id."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.workers import dlp_tap_worker as worker_mod


@pytest.mark.asyncio
async def test_poison_tap_job_reaches_dlq_across_new_stream_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-enqueue assigns a new stream id; retries must still accumulate on a stable job id."""
    monkeypatch.setattr(config_mod, "DLP_TAP_MAX_RETRIES", 3)
    monkeypatch.setattr(worker_mod, "scan_tap_chunk", AsyncMock(side_effect=RuntimeError("poison")))

    retry_counts: dict[str, int] = {}
    xadd_jobs: list[dict] = []
    dlq_jobs: list[dict] = []
    stream_seq = 0

    async def hincrby(_hash: str, key: str, amount: int = 1) -> int:
        retry_counts[key] = retry_counts.get(key, 0) + int(amount)
        return retry_counts[key]

    async def xadd(stream: str, fields: dict, **_kwargs):
        nonlocal stream_seq
        stream_seq += 1
        parsed = {
            k.decode() if isinstance(k, bytes) else str(k): (
                v.decode() if isinstance(v, bytes) else v
            )
            for k, v in fields.items()
        }
        if "offset" in parsed:
            try:
                parsed["offset"] = int(parsed["offset"])
            except (TypeError, ValueError):
                parsed["offset"] = 0
        parsed["eof"] = str(parsed.get("eof", "0")).lower() in ("1", "true", "yes")
        if stream == config_mod.DLP_TAP_DLQ_STREAM_NAME:
            dlq_jobs.append(parsed)
        else:
            xadd_jobs.append(parsed)
        return f"{stream_seq}-0".encode()

    r = MagicMock(
        xack=AsyncMock(return_value=1),
        xadd=AsyncMock(side_effect=xadd),
        hincrby=AsyncMock(side_effect=hincrby),
        hdel=AsyncMock(return_value=1),
        expire=AsyncMock(return_value=True),
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=True),
        delete=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)

    job: dict = {
        "tenant_id": "global",
        "user_id": "u1",
        "url": "http://example.com/",
        "method": "POST",
        "chunk_b64": "YQ==",
        "offset": 0,
    }
    msg_id = "100-0"
    before_dlq = worker_mod.swg_dlp_tap_stream_dlq_total._value.get()

    for attempt in range(config_mod.DLP_TAP_MAX_RETRIES + 2):
        # New stream id each attempt (what xadd produces); poison loop if retries key on it.
        msg_id = f"{100 + attempt}-{attempt}"
        await worker_mod._handle_tap_stream_message(msg_id, dict(job))
        if dlq_jobs:
            break
        assert xadd_jobs, "expected re-enqueue before DLQ"
        job = xadd_jobs[-1]

    assert dlq_jobs, (
        f"poison job never reached DLQ after re-enqueues; retry keys={retry_counts!r} "
        f"(counting by stream id resets on each xadd)"
    )
    assert worker_mod.swg_dlp_tap_stream_dlq_total._value.get() == before_dlq + 1
    # Stable job id must appear on the DLQ payload.
    assert str(dlq_jobs[0].get("job_id") or ""), "DLQ job must carry job_id"
