"""W2-C fix round 1 (review P3-4): ``/classify/fast`` and ``/classify`` do not share answers.

``/classify/fast`` skips the AI when the policy does not know a site (``fast_path_policy_unknown``,
used for large uploads). That allow must never answer a full ``/classify`` for the same host. The key
also takes the route (``fast=True``) so the two never coalesce once the route passes it.
"""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app import classify_inflight
from sidecar.tests.coalesce_fakes import clock_redis, stored_payload  # noqa: F401

KEY = "global:upload.example:POST:web"
FAST_ALLOW = {"verdict": "allow", "score": 0.1, "reason": "fast_path_policy_unknown", "channel": "web"}
AI_BLOCK = {"verdict": "block", "score": 0.97, "reason": "ml_block", "channel": "web"}


@pytest.mark.asyncio
async def test_fast_path_allow_is_not_shared_with_a_full_classify(clock_redis) -> None:  # noqa: F811
    calls = {"fast": 0, "full": 0}

    async def fast():
        calls["fast"] += 1
        await asyncio.sleep(0.05)
        return dict(FAST_ALLOW)

    async def full():
        calls["full"] += 1
        return dict(AI_BLOCK)

    leader = asyncio.create_task(classify_inflight.coalesce_classify(KEY, fast, materialize=lambda c: c["body"]))
    await asyncio.sleep(0.01)
    waiter = await classify_inflight.coalesce_classify(KEY, full, materialize=lambda c: c["body"])
    await leader

    assert waiter["verdict"] == "block" and calls == {"fast": 1, "full": 1}
    assert stored_payload(clock_redis, KEY) is None  # and never published for later /classify calls


def test_fast_and_full_classify_get_separate_keys_when_the_route_says_so() -> None:
    kw = dict(tenant_id="global", url="https://upload.example/u", method="POST", channel="web")
    full = classify_inflight.classify_dedup_key(**kw)
    assert full == "global:upload.example:POST:web"  # unchanged for every existing caller
    assert classify_inflight.classify_dedup_key(**kw, fast=False) == full
    assert classify_inflight.classify_dedup_key(**kw, fast=True) != full
    assert classify_inflight.classify_dedup_key(**kw, ja3_hash="ab" * 10, fast=True) != classify_inflight.classify_dedup_key(
        **kw, ja3_hash="ab" * 10
    )
