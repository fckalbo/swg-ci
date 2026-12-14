"""W2-C fix round 1 (review P2-1): a coalesced result is tied to the policy it was decided under.

Every published result carries the tenant's ``swg:policy_generation`` as read before the leader
classified. Block-list, allow-list and override changes bump that counter
(``policy/cache_invalidation.invalidate_domain_cache_pattern``); a result from another generation is
a miss, so the edge is never handed a pre-change verdict to pin for its L2 TTL.
"""

from __future__ import annotations

import pytest

from sidecar.app import auth, classify_inflight
from sidecar.app.policy.cache_invalidation import invalidate_domain_cache_pattern
from sidecar.tests.coalesce_fakes import clock_redis, generation_key, result_key, stored_payload  # noqa: F401

TENANT = "t-acme"
KEY = f"{TENANT}:newbad.example:GET:web"
ALLOW = {"verdict": "allow", "score": 0.1, "reason": "ml_allow", "channel": "web"}
BLOCK = {"verdict": "block", "score": 1.0, "reason": "blocklisted", "channel": "web"}


def _answers(calls: list[str], *answers: dict):
    """A classification that returns ``answers`` in turn (the policy as it stands at each call)."""

    async def fn():
        answer = answers[min(len(calls), len(answers) - 1)]
        calls.append(answer["verdict"])
        return dict(answer)

    return fn


@pytest.fixture(params=["tenant_id argument", "request tenant context"])
def tenant_kw(request: pytest.FixtureRequest) -> dict:
    """Today's route passes no tenant: the coalescer then reads the request's tenant context (auth)."""
    return {"tenant_id": TENANT} if request.param == "tenant_id argument" else {}


async def _classify(fn, tenant_kw: dict) -> dict:
    if not tenant_kw:
        auth.set_identity_context(TENANT, "alice")  # as get_current_identity does, in this request's task
    return await classify_inflight.coalesce_classify(KEY, fn, materialize=lambda c: c["body"], **tenant_kw)


@pytest.mark.asyncio
async def test_policy_change_after_the_leaders_classification_is_a_miss(clock_redis, tenant_kw) -> None:  # noqa: F811
    """The review's case: allowed and published, then block-listed: the next read must not say allow."""
    calls: list[str] = []
    fn = _answers(calls, ALLOW, BLOCK)
    assert (await _classify(fn, tenant_kw))["verdict"] == "allow"
    assert stored_payload(clock_redis, KEY) is not None

    clock_redis.advance(1)
    await invalidate_domain_cache_pattern(TENANT, "newbad.example")  # what POST /admin/blocklist/add does

    assert (await _classify(fn, tenant_kw))["verdict"] == "block"
    assert calls == ["allow", "block"]


@pytest.mark.asyncio
async def test_policy_change_during_the_leaders_classification_is_not_served_later(clock_redis, tenant_kw) -> None:  # noqa: F811
    """The stamp is the generation read before classifying, so a change mid-flight still misses."""
    calls: list[str] = []

    async def leader():
        calls.append("leader")
        await invalidate_domain_cache_pattern(TENANT, "newbad.example")
        return dict(ALLOW)

    await _classify(leader, tenant_kw)
    assert (await _classify(_answers(calls, BLOCK), tenant_kw))["verdict"] == "block"
    assert calls == ["leader", "block"]


@pytest.mark.asyncio
async def test_unchanged_policy_is_still_a_hit_and_another_tenant_does_not_invalidate(clock_redis, tenant_kw) -> None:  # noqa: F811
    calls: list[str] = []
    fn = _answers(calls, ALLOW, BLOCK)
    await _classify(fn, tenant_kw)
    await invalidate_domain_cache_pattern("t-other", "newbad.example")
    assert (await _classify(fn, tenant_kw))["verdict"] == "allow"
    assert calls == ["allow"]
    assert stored_payload(clock_redis, KEY)["gen"] == 0


@pytest.mark.asyncio
async def test_unreadable_generation_is_never_trusted(clock_redis, tenant_kw) -> None:  # noqa: F811
    """A check that cannot verify must fail: no generation, nothing published and nothing served."""
    await clock_redis.set(generation_key(TENANT), "not-a-number")
    calls: list[str] = []
    fn = _answers(calls, ALLOW, BLOCK)
    await _classify(fn, tenant_kw)
    assert stored_payload(clock_redis, KEY) is None
    assert result_key(KEY) not in clock_redis.writes
