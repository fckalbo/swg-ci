"""offline_heavy worker: stream init, message processing, retries, DLQ."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import classifier_ml as classifier_ml_mod
from sidecar.app.workers import offline as offline_mod


@pytest.fixture(autouse=True)
def _heavy_ai_in_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests cover the heavy re-scan; D14 turns it off by default (see test below)."""
    monkeypatch.setattr(config_mod, "HEAVY_AI_IN_DECISION", True)


def _mongo_ins_mock():
    ins = AsyncMock()

    class DB:
        def __getitem__(self, _k):
            return MagicMock(insert_one=ins)

    mc = MagicMock()
    mc.database = DB()
    return mc, ins


@pytest.mark.asyncio
async def test_init_offline_heavy_stream_busygroup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify init offline heavy stream busygroup."""
    async def boom(**_kw):
        raise Exception("BUSYGROUP Consumer Group name already exists")

    r = MagicMock(xgroup_create=AsyncMock(side_effect=boom))
    monkeypatch.setattr(database_mod, "redis_client", r)
    await offline_mod.init_offline_heavy_stream_group()


@pytest.mark.asyncio
async def test_init_offline_heavy_stream_other_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify init offline heavy stream other error."""
    r = MagicMock(xgroup_create=AsyncMock(side_effect=RuntimeError("redis down")))
    monkeypatch.setattr(database_mod, "redis_client", r)
    await offline_mod.init_offline_heavy_stream_group()


@pytest.mark.asyncio
async def test_offline_worker_processes_one_message_then_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify offline worker processes one message then exits."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "1-0",
                            {"url": "http://lite.com", "user_id": "u1", "edge_score": "0.1"},
                        )
                    ],
                )
            ]
        return []

    async def xack(*_a, **_k):
        database_mod.background_leader = False
        return 1

    mc, ins = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(side_effect=xack),
        hdel=AsyncMock(),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(return_value=""))

    await offline_mod.offline_heavy_worker()
    ins.assert_called_once()


@pytest.mark.asyncio
async def test_offline_worker_blocks_on_high_scores(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify offline worker blocks on high scores."""
    import numpy as np

    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "2-0",
                            {"url": "http://heavy.com", "user_id": "u", "edge_score": "0.8"},
                        )
                    ],
                )
            ]
        database_mod.background_leader = False
        return []

    mc, ins = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(),
        hdel=AsyncMock(),
        setex=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(return_value="<p>hi</p>"))
    monkeypatch.setattr(offline_mod, "call_triton", AsyncMock(return_value=0.85))
    monkeypatch.setattr(offline_mod, "generate_embedding", AsyncMock(return_value=np.array([0.1], dtype=np.float32)))
    monkeypatch.setattr(offline_mod, "milvus_search_async", AsyncMock(return_value=0.9))
    learn = AsyncMock()
    monkeypatch.setattr(classifier_ml_mod, "milvus_insert_async", learn)

    await offline_mod.offline_heavy_worker()
    r.setex.assert_called()
    learn.assert_not_awaited()  # D13: an AI block never teaches Milvus automatically


@pytest.mark.asyncio
async def test_offline_worker_drains_without_heavy_when_out_of_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    """D14 default: untrained heavy_ai never writes an offline block; messages are still acked."""
    monkeypatch.setattr(config_mod, "HEAVY_AI_IN_DECISION", False)
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [(config_mod.OFFLINE_HEAVY_STREAM_NAME, [("3-0", {"url": "http://heavy.com", "edge_score": "0.8"})])]
        database_mod.background_leader = False
        return []

    mc, ins = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(xreadgroup=AsyncMock(side_effect=xreadgroup), xack=AsyncMock(), hdel=AsyncMock(), setex=AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", r)
    fetch = AsyncMock(return_value="<p>hi</p>")
    heavy = AsyncMock(return_value=0.99)
    monkeypatch.setattr(offline_mod, "fetch_page_text", fetch)
    monkeypatch.setattr(offline_mod, "call_triton", heavy)

    await offline_mod.offline_heavy_worker()
    fetch.assert_not_awaited()
    heavy.assert_not_awaited()
    r.setex.assert_not_called()
    r.xack.assert_awaited()


@pytest.mark.asyncio
async def test_offline_worker_message_retry_under_three(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify offline worker message retry under three."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "9-0",
                            {"url": "http://fail.com", "user_id": "u", "edge_score": "0.5"},
                        )
                    ],
                )
            ]
        database_mod.background_leader = False
        return []

    mc, _ = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(),
        hdel=AsyncMock(),
        hincrby=AsyncMock(return_value=1),
        expire=AsyncMock(),
        xadd=AsyncMock(),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(side_effect=RuntimeError("fetch boom")))

    await offline_mod.offline_heavy_worker()
    assert r.xadd.await_count >= 1


@pytest.mark.asyncio
async def test_offline_worker_message_dlq(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify offline worker message dlq."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "9-0",
                            {"url": "http://fail.com", "user_id": "u", "edge_score": "0.5"},
                        )
                    ],
                )
            ]
        database_mod.background_leader = False
        return []

    mc, _ = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(),
        hdel=AsyncMock(),
        hincrby=AsyncMock(return_value=3),
        expire=AsyncMock(),
        xadd=AsyncMock(),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(side_effect=RuntimeError("fetch boom")))

    await offline_mod.offline_heavy_worker()
    dlq_calls = [c for c in r.xadd.await_args_list if config_mod.OFFLINE_HEAVY_DLQ_STREAM_NAME in str(c)]
    assert dlq_calls


@pytest.mark.asyncio
async def test_offline_worker_loop_xread_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify offline worker loop xread error."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    n = {"c": 0}

    async def xreadgroup(**_kw):
        n["c"] += 1
        if n["c"] == 1:
            raise ConnectionError("xread")
        database_mod.background_leader = False
        return []

    r = MagicMock(xreadgroup=AsyncMock(side_effect=xreadgroup))
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", AsyncMock(return_value=True))
    await offline_mod.offline_heavy_worker()


@pytest.mark.asyncio
async def test_offline_worker_empty_queue_then_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Spin on empty xreadgroup until leadership is dropped (slow path idle)."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    n = {"c": 0}

    async def xreadgroup(**_kw):
        n["c"] += 1
        if n["c"] >= 3:
            database_mod.background_leader = False
        return []

    r = MagicMock(xreadgroup=AsyncMock(side_effect=xreadgroup))
    monkeypatch.setattr(database_mod, "redis_client", r)
    await offline_mod.offline_heavy_worker()
    assert n["c"] >= 3


@pytest.mark.parametrize(
    "edge,triton,milvus,expect_setex",
    [
        (0.999, 0.999, 0.1, True),
        (0.85, 0.85, 0.9, True),
        (0.5, 0.5, 0.5, False),
        (0.994, 0.994, 0.81, True),
    ],
    ids=["high_edge_pair", "milvus_boost_blocks", "below_threshold", "milvus_just_over_gate"],
)
@pytest.mark.asyncio
async def test_offline_worker_score_fusion_retro_block(
    monkeypatch: pytest.MonkeyPatch,
    edge: float,
    triton: float,
    milvus: float,
    expect_setex: bool,
) -> None:
    """Heavy path: mean(edge, triton) + optional +0.3 when milvus_sim > 0.8; block if final >= EDGE_BLOCK_AT."""
    import numpy as np

    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}
    url = f"http://fusion-{edge}-{triton}-{milvus}.example/path"

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "f-0",
                            {"url": url, "user_id": "u", "edge_score": str(edge)},
                        )
                    ],
                )
            ]
        database_mod.background_leader = False
        return []

    mc, _ = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(),
        hdel=AsyncMock(),
        setex=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(return_value="body"))
    monkeypatch.setattr(offline_mod, "call_triton", AsyncMock(return_value=triton))
    monkeypatch.setattr(offline_mod, "generate_embedding", AsyncMock(return_value=np.array([0.0], dtype=np.float32)))
    monkeypatch.setattr(offline_mod, "milvus_search_async", AsyncMock(return_value=milvus))
    learn = AsyncMock()
    monkeypatch.setattr(classifier_ml_mod, "milvus_insert_async", learn)

    await offline_mod.offline_heavy_worker()
    if expect_setex:
        r.setex.assert_called()
    else:
        r.setex.assert_not_called()
    learn.assert_not_awaited()  # D13


@pytest.mark.asyncio
async def test_offline_worker_triton_error_triggers_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify offline worker triton error triggers retry."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "t-0",
                            {"url": "http://triton-fail.example", "user_id": "u", "edge_score": "0.5"},
                        )
                    ],
                )
            ]
        database_mod.background_leader = False
        return []

    mc, _ = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(),
        hdel=AsyncMock(),
        hincrby=AsyncMock(return_value=1),
        expire=AsyncMock(),
        xadd=AsyncMock(),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(return_value="x"))
    monkeypatch.setattr(offline_mod, "call_triton", AsyncMock(side_effect=TimeoutError("triton")))

    await offline_mod.offline_heavy_worker()
    r.hincrby.assert_called()


@pytest.mark.asyncio
async def test_offline_worker_milvus_search_error_triggers_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify offline worker milvus search error triggers retry."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "m-0",
                            {"url": "http://milvus-fail.example", "user_id": "u", "edge_score": "0.5"},
                        )
                    ],
                )
            ]
        database_mod.background_leader = False
        return []

    import numpy as np

    mc, _ = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(),
        hdel=AsyncMock(),
        hincrby=AsyncMock(return_value=1),
        expire=AsyncMock(),
        xadd=AsyncMock(),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(return_value="x"))
    monkeypatch.setattr(offline_mod, "call_triton", AsyncMock(return_value=0.5))
    monkeypatch.setattr(offline_mod, "generate_embedding", AsyncMock(return_value=np.array([0.1], dtype=np.float32)))
    monkeypatch.setattr(offline_mod, "milvus_search_async", AsyncMock(side_effect=RuntimeError("milvus")))

    await offline_mod.offline_heavy_worker()
    r.xadd.assert_called()


@pytest.mark.asyncio
async def test_offline_worker_mongo_insert_failure_then_retry_inner_handler_fails(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Primary handler fails at Mongo; retry path fails in hincrby (nested except)."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "z-0",
                            {"url": "http://mongo-fail.example", "user_id": "u", "edge_score": "0.2"},
                        )
                    ],
                )
            ]
        database_mod.background_leader = False
        return []

    ins = AsyncMock(side_effect=RuntimeError("mongo insert"))

    class DB:
        def __getitem__(self, _k):
            return MagicMock(insert_one=ins)

    mc = MagicMock()
    mc.database = DB()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(),
        hdel=AsyncMock(),
        hincrby=AsyncMock(side_effect=RuntimeError("redis")),
        expire=AsyncMock(),
        xadd=AsyncMock(),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(return_value=""))

    with caplog.at_level("ERROR"):
        await offline_mod.offline_heavy_worker()
    assert "Offline heavy retry handling failed" in caplog.text


@pytest.mark.asyncio
async def test_offline_worker_leader_lost_after_message_before_next_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """After one successful light message, next loop iteration sees leader lost and exits."""
    monkeypatch.setattr(database_mod, "background_leader", True)
    reads = {"n": 0}

    async def xreadgroup(**_kw):
        reads["n"] += 1
        if reads["n"] == 1:
            return [
                (
                    config_mod.OFFLINE_HEAVY_STREAM_NAME,
                    [
                        (
                            "l-0",
                            {"url": "http://after-leader.example", "user_id": "u", "edge_score": "0.1"},
                        )
                    ],
                )
            ]
        return []

    mc, ins = _mongo_ins_mock()
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    async def xack(*_a, **_k):
        database_mod.background_leader = False
        return 1

    r = MagicMock(
        xreadgroup=AsyncMock(side_effect=xreadgroup),
        xack=AsyncMock(side_effect=xack),
        hdel=AsyncMock(),
    )
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(offline_mod, "fetch_page_text", AsyncMock(return_value=""))

    await offline_mod.offline_heavy_worker()
    ins.assert_called_once()
