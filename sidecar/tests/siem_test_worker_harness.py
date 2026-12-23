"""Run the siem-exporter's Test worker in a test (W9-1 §12.3, ruling W9-1 TEST-BUTTON-RETARGET).

The admin Test route never sends: it queues ``{id, at}`` and returns what the exporter's worker
wrote. Tests that pinned what a Test *sends* (loopback refused, both webhook shapes, circuit
closed on success, no proxy) run the worker here, where the sending happens now.

The worker runs as the exporter (``SWG_SIEM_EXPORTER=1``). ``SWG_MGMT_IP`` is unset, so the
management egress gate is not part of these tests (it has its own, test_w9_1e_export_process.py);
every other check on the send path runs as in production.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any

import pytest

TEST_REQ_KEY = "swg:siem:test:req"
TEST_RES_PREFIX = "swg:siem:test:res:"
TEST_RATE_KEY = "swg:siem:test:rate"


def as_exporter(monkeypatch: pytest.MonkeyPatch, redis: Any) -> None:
    monkeypatch.setenv("SWG_SIEM_EXPORTER", "1")
    monkeypatch.delenv("SWG_MGMT_IP", raising=False)
    if not hasattr(redis, "rpop"):

        async def rpop(key: str):
            lst = redis.lists.get(key) or []
            return lst.pop() if lst else None

        redis.rpop = rpop


def run_test_worker(monkeypatch: pytest.MonkeyPatch, redis: Any) -> dict[str, Any]:
    """Queue one Test request as the route does, run the worker once, return its result."""
    from sidecar.app.workers import siem_forwarder as siem

    as_exporter(monkeypatch, redis)
    redis.kv.pop(TEST_RATE_KEY, None)
    rid = uuid.uuid4().hex
    redis.lists.setdefault(TEST_REQ_KEY, []).insert(0, json.dumps({"id": rid, "at": time.time()}))
    assert asyncio.run(siem.siem_test_worker_once()) is True, "the worker took no request"
    raw = redis.kv.get(f"{TEST_RES_PREFIX}{rid}")
    assert raw, "the worker wrote no result"
    return json.loads(raw)


def answer_with_worker(monkeypatch: pytest.MonkeyPatch, redis: Any) -> list[dict[str, Any]]:
    """Make the route's LPUSH run the real worker at once, as the exporter would (ruling W9-1 R3
    item 5): the route then returns whatever the worker wrote. Returns the list the worker's
    results are appended to, so a test can compare the route's answer with them."""
    from sidecar.app.workers import siem_forwarder as siem

    as_exporter(monkeypatch, redis)
    redis.kv.pop(TEST_RATE_KEY, None)
    written: list[dict[str, Any]] = []
    real_lpush = redis.lpush

    async def _lpush_then_work(key: str, *values: str) -> int:
        n = await real_lpush(key, *values)
        if key == TEST_REQ_KEY:
            rid = json.loads(values[0])["id"]
            assert await siem.siem_test_worker_once() is True
            raw = redis.kv.get(f"{TEST_RES_PREFIX}{rid}")
            assert raw, "the worker wrote no result"
            written.append(json.loads(raw))
        return n

    monkeypatch.setattr(redis, "lpush", _lpush_then_work, raising=False)
    return written


def without_honesty(body: dict[str, Any]) -> dict[str, Any]:
    """The route adds only ``honesty`` to the worker's result."""
    return {k: v for k, v in body.items() if k != "honesty"}
