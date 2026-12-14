"""W3-S1 round-2 regressions: DLP retry hash cleanup, job_id at enqueue, licence path confine."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.dlp import queue as dlp_queue
from sidecar.app.dlp import tap_stream as tap_stream_mod
from sidecar.app.licensing import store as license_store
from sidecar.app.workers import dlp_tap_worker as tap_worker
from sidecar.app.workers import dlp_worker as jobs_worker


@pytest.mark.asyncio
async def test_tap_success_and_duplicate_hdel_use_job_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """After success / duplicate-skip, retry hash cleanup must key by payload job_id."""
    hdel_keys: list[str] = []

    async def hdel(_hash: str, key: str) -> int:
        hdel_keys.append(str(key))
        return 1

    # Success path: not done, claim acquired
    r = MagicMock(
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=True),
        delete=AsyncMock(return_value=1),
        xack=AsyncMock(return_value=1),
        hdel=AsyncMock(side_effect=hdel),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(tap_worker, "scan_tap_chunk", AsyncMock(return_value={"verdict": "allow"}))
    monkeypatch.setattr(tap_worker, "tap_verdict_from_result", lambda _r: "allow")

    job = {
        "tenant_id": "global",
        "user_id": "u1",
        "url": "http://10.213.0.1/",
        "method": "POST",
        "chunk_b64": "YQ==",
        "offset": 0,
        "job_id": "job-stable-1",
    }
    await tap_worker.process_tap_stream_message("999-0", job)
    assert "job-stable-1" in hdel_keys
    assert "999-0" not in hdel_keys

    # Duplicate-skip path: already done → claim returns False, is_done True
    hdel_keys.clear()
    r.get = AsyncMock(return_value=b"1")
    r.set = AsyncMock(return_value=None)
    await tap_worker.process_tap_stream_message("888-0", {**job, "job_id": "job-stable-2"})
    assert "job-stable-2" in hdel_keys
    assert "888-0" not in hdel_keys


@pytest.mark.asyncio
async def test_tap_enqueue_mints_job_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief F-038: job_id is set at first enqueue, not only on first failure."""
    captured: dict = {}

    async def fake_xadd(_stream, fields, **_kwargs):
        captured.update(fields)
        return "1-0"

    r = MagicMock(xadd=AsyncMock(side_effect=fake_xadd))
    monkeypatch.setattr(database_mod, "redis_client", r)

    msg_id = await tap_stream_mod.enqueue_tap_chunk(
        tenant_id="global",
        user_id="u1",
        url="http://10.213.0.1/",
        method="POST",
        chunk_b64="YQ==",
        offset=0,
        eof=False,
    )
    assert str(msg_id) == "1-0"
    assert str(captured.get("job_id") or "").strip(), "enqueue_tap_chunk must mint job_id"


@pytest.mark.asyncio
async def test_dlp_job_enqueue_mints_job_id(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    async def fake_xadd(_stream, fields, **_kwargs):
        captured.update(fields)
        return "2-0"

    r = MagicMock(xadd=AsyncMock(side_effect=fake_xadd))
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(dlp_queue, "get_active_lic_id", AsyncMock(return_value="lic-1"))

    msg_id = await dlp_queue.enqueue_dlp_job(
        tenant_id="global",
        correlation_id="c1",
        spool_key="k",
        content_length=3,
        user_id="u1",
    )
    assert str(msg_id) == "2-0"
    assert str(captured.get("job_id") or "").strip(), "enqueue_dlp_job must mint job_id"


@pytest.mark.asyncio
async def test_dlp_worker_success_hdel_uses_job_id(monkeypatch: pytest.MonkeyPatch) -> None:
    hdel_keys: list[str] = []

    async def hdel(_hash: str, *keys) -> int:
        for k in keys:
            hdel_keys.append(str(k))
        return 1

    processed = {"n": 0}

    async def fake_process(job):
        processed["n"] += 1

    r = MagicMock(
        xreadgroup=AsyncMock(
            side_effect=[
                [
                    (
                        b"swg:dlp:jobs",
                        [
                            (
                                b"10-0",
                                {
                                    b"job_id": b"job-dlp-9",
                                    b"tenant_id": b"global",
                                    b"correlation_id": b"c",
                                    b"content_length": b"1",
                                    b"user_id": b"u",
                                    b"channel": b"web",
                                    b"spool_backend": b"redis",
                                    b"spool_key": b"k",
                                    b"lic_id": b"lic",
                                    b"enqueued_at": b"t",
                                },
                            )
                        ],
                    )
                ],
                [],
            ]
        ),
        xack=AsyncMock(return_value=1),
        hdel=AsyncMock(side_effect=hdel),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(jobs_worker, "_process_dlp_job", fake_process)
    monkeypatch.setattr(config_mod, "DLP_WORKER_CONCURRENCY", 1)

    # Run one loop iteration then lose leadership
    async def stop_leader(*_a, **_k):
        database_mod.background_leader = False

    monkeypatch.setattr(database_mod, "sleep_with_leader_check", stop_leader)

    # After first batch, clear leadership so the loop exits
    original_xread = r.xreadgroup

    async def xread_once(*a, **k):
        out = await original_xread(*a, **k)
        database_mod.background_leader = False
        return out

    r.xreadgroup = AsyncMock(side_effect=xread_once)

    await jobs_worker.dlp_worker()
    assert processed["n"] == 1
    assert "job-dlp-9" in hdel_keys
    assert "10-0" not in hdel_keys


def test_licence_active_path_confined_under_data_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Mis-set SWG_LICENSE_ACTIVE_PATH outside the data root must be refused."""
    data_root = tmp_path / "data"
    data_root.mkdir()
    outside = tmp_path / "outside" / "active.token"
    monkeypatch.setattr(config_mod, "SWG_DATA_ROOT", str(data_root), raising=False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVE_PATH", str(outside), raising=False)
    monkeypatch.setattr(license_store, "_LICENSE_DATA_ROOT", data_root, raising=False)

    with pytest.raises((ValueError, RuntimeError, OSError)):
        license_store._active_path()
