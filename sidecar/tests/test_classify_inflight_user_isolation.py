"""F-010: the classify coalescer shares a verdict, never one user's payload.

Two users on the same host coalesce on one key (the verdict is per host, on purpose). The leader's
block page (appeal token bound to its user and URL), RBI session and warnings stay with the leader.
A waiter gets its own block page, or runs its own classification.
"""

from __future__ import annotations

import asyncio
import json
import re

import jwt
import pytest

from sidecar.app import appeal_tokens, classifier_io, classify_inflight, config
from sidecar.app.auth import Identity
from sidecar.tests.coalesce_fakes import body_of, clock_redis, inflight_key, result_key, stored_payload  # noqa: F401

TENANT = "t-acme"
ALICE = Identity(tenant_id=TENANT, user_id="alice", claims={})
BOB = Identity(tenant_id=TENANT, user_id="bob", claims={})
ALICE_URL = "https://blocked.example/alice-private?session=alice-secret"
BOB_URL = "https://blocked.example/bob-page"
KEY = f"{TENANT}:blocked.example:GET:web"


@pytest.fixture(autouse=True)
def _block_page_env(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    monkeypatch.setattr(config, "APPEAL_BASE_URL", "https://gw.example.test")
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", False)
    classify_inflight._inflight.clear()
    yield jwt_key_paths
    classify_inflight._inflight.clear()


def _blocking(identity: Identity, url: str, calls: dict[str, int]):
    """A classification that blocks ``url`` with the block page of ``identity`` (as the policy service does)."""

    async def fn():
        calls[identity.user_id] = calls.get(identity.user_id, 0) + 1
        await asyncio.sleep(0.05)
        return classifier_io._block_payload(
            {"verdict": "block", "score": 1.0, "reason": "blocklisted", "channel": "web"},
            url=url,
            identity=identity,
            jwt_raw=None,
        )

    return fn


def _appeal_claims(block_html: str) -> dict:
    token = re.search(r'name="appeal_token" value="([^"]+)"', block_html).group(1)
    return jwt.decode(token, options={"verify_signature": False})


def _assert_page_belongs_to(block_html: str, *, user: str, url: str, other_url: str, pub_pem: str) -> None:
    other_path = other_url.split("/", 3)[3]
    assert other_path not in block_html
    claims = _appeal_claims(block_html)
    bound = appeal_tokens.canonical_appeal_url(url)
    assert (claims["sub"], claims["url"]) == (user, bound)
    token = re.search(r'name="appeal_token" value="([^"]+)"', block_html).group(1)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', block_html).group(1)
    got = appeal_tokens.verify_appeal_token(token, csrf_token=csrf, url=bound, public_key_pem=pub_pem)
    assert got[:2] == (TENANT, user)


def test_coalesce_key_keeps_host_granularity_on_purpose() -> None:
    """The verdict is per host: users and paths share one key; only the payload is per user."""
    keys = {
        classify_inflight.classify_dedup_key(tenant_id=TENANT, url=u, method="GET", channel="web")
        for u in (ALICE_URL, BOB_URL, "https://BLOCKED.example./other?x=1")
    }
    assert keys == {KEY}


@pytest.mark.parametrize(
    "shape",
    [{}, {"materialize": lambda c: c["body"]}],
    ids=["no materialize", "today's classify route (materialize, no requester)"],
)
@pytest.mark.asyncio
async def test_waiter_never_receives_the_leaders_block_page(_block_page_env, shape) -> None:
    """A caller that passes no requester: Bob still gets Bob's page (he runs his own classification)."""
    _, pub = _block_page_env
    calls: dict[str, int] = {}
    leader = asyncio.create_task(classify_inflight.coalesce_classify(KEY, _blocking(ALICE, ALICE_URL, calls), **shape))
    await asyncio.sleep(0.01)
    bob = await classify_inflight.coalesce_classify(KEY, _blocking(BOB, BOB_URL, calls), **shape)
    alice = await leader

    assert calls == {"alice": 1, "bob": 1}
    _assert_page_belongs_to(bob["block_html"], user="bob", url=BOB_URL, other_url=ALICE_URL, pub_pem=pub.read_text())
    _assert_page_belongs_to(alice["block_html"], user="alice", url=ALICE_URL, other_url=BOB_URL, pub_pem=pub.read_text())


@pytest.mark.asyncio
async def test_waiter_with_requester_rebuilds_its_own_block_page_without_reclassifying(_block_page_env) -> None:
    _, pub = _block_page_env
    calls: dict[str, int] = {}
    leader = asyncio.create_task(classify_inflight.coalesce_classify(KEY, _blocking(ALICE, ALICE_URL, calls)))
    await asyncio.sleep(0.01)
    bob = await classify_inflight.coalesce_classify(
        KEY,
        _blocking(BOB, BOB_URL, calls),
        materialize=lambda c: c["body"],
        requester=classify_inflight.ClassifyRequester(url=BOB_URL, identity=BOB, jwt_raw=None),
    )
    await leader

    assert calls == {"alice": 1}  # stampede protection kept for a generic block
    assert (bob["verdict"], bob["reason"]) == ("block", "blocklisted")
    _assert_page_belongs_to(bob["block_html"], user="bob", url=BOB_URL, other_url=ALICE_URL, pub_pem=pub.read_text())


@pytest.mark.asyncio
async def test_redis_payload_for_other_sidecars_carries_no_block_page(clock_redis, _block_page_env) -> None:  # noqa: F811
    """HA: the published result keeps the verdict and reason, never Alice's page, URL or token."""
    _, pub = _block_page_env
    calls: dict[str, int] = {}
    await classify_inflight.coalesce_classify(KEY, _blocking(ALICE, ALICE_URL, calls), materialize=lambda c: c["body"])

    raw = clock_redis._live(result_key(KEY))
    assert raw is not None
    assert "alice" not in raw and "block_html" not in raw and "appeal_token" not in raw
    assert stored_payload(clock_redis, KEY)["body"]["reason"] == "blocklisted"

    # Another sidecar, Bob, within the TTL: a cache hit that he turns into his own page.
    bob = await classify_inflight.coalesce_classify(
        KEY,
        _blocking(BOB, BOB_URL, calls),
        materialize=lambda c: c["body"],
        requester=classify_inflight.ClassifyRequester(url=BOB_URL, identity=BOB, jwt_raw=None),
    )
    assert calls == {"alice": 1}
    _assert_page_belongs_to(bob["block_html"], user="bob", url=BOB_URL, other_url=ALICE_URL, pub_pem=pub.read_text())


@pytest.mark.asyncio
async def test_redis_cache_hit_without_requester_runs_its_own_classification(clock_redis, _block_page_env) -> None:  # noqa: F811
    """Today's classify route on another sidecar: the shared block has no page for Bob, so Bob classifies."""
    _, pub = _block_page_env
    calls: dict[str, int] = {}
    await classify_inflight.coalesce_classify(KEY, _blocking(ALICE, ALICE_URL, calls), materialize=lambda c: c["body"])
    bob = await classify_inflight.coalesce_classify(KEY, _blocking(BOB, BOB_URL, calls), materialize=lambda c: c["body"])

    assert calls == {"alice": 1, "bob": 1}
    _assert_page_belongs_to(bob["block_html"], user="bob", url=BOB_URL, other_url=ALICE_URL, pub_pem=pub.read_text())
    assert "bob" not in clock_redis._live(result_key(KEY))  # Bob's republished result is stripped too


@pytest.mark.parametrize(
    "v1",
    [
        {
            "v": 1,
            "error": False,
            "hit_type": "blocklist",
            "status": 200,
            "body": {"verdict": "block", "score": 1.0, "reason": "blocklisted", "block_html": "<p>alice-secret</p>"},
        },
        {"v": 1, "error": True, "status": 429, "detail": "alice-secret rate limited"},
    ],
    ids=["v1 block page", "v1 error"],
)
@pytest.mark.asyncio
async def test_v1_payload_from_an_older_sidecar_is_ignored(clock_redis, _block_page_env, v1) -> None:  # noqa: F811
    """Review P3-3: during an upgrade an old sidecar's result (Alice's page, Alice's 429) never reaches Bob."""
    _, pub = _block_page_env
    await clock_redis.set(result_key(KEY), json.dumps({**v1, "gen": 0}), ex=60)
    calls: dict[str, int] = {}
    bob = await classify_inflight.coalesce_classify(
        KEY,
        _blocking(BOB, BOB_URL, calls),
        materialize=lambda c: c["body"],
        requester=classify_inflight.ClassifyRequester(url=BOB_URL, identity=BOB, jwt_raw=None),
    )
    assert calls == {"bob": 1}
    assert "alice-secret" not in json.dumps(bob)
    _assert_page_belongs_to(bob["block_html"], user="bob", url=BOB_URL, other_url=ALICE_URL, pub_pem=pub.read_text())


@pytest.mark.asyncio
async def test_route_response_objects_through_the_redis_poll_path(clock_redis, _block_page_env) -> None:  # noqa: F811
    """Review P3-3: the route's real shapes (``JSONResponse`` with ``X-Policy-Hit-Type``, a real block page)
    published by another sidecar while Bob polls: Bob gets his own page and the header, and classifies nothing."""
    from sidecar.app.classifier_routes import _classify_json

    _, pub = _block_page_env
    alice_resp = _classify_json(
        classifier_io._block_payload(
            {"verdict": "block", "score": 1.0, "reason": "blocklisted", "channel": "web"},
            url=ALICE_URL,
            identity=ALICE,
            jwt_raw=None,
        ),
        "blocklist",
    )
    published = {**classify_inflight.shared_classify_payload(alice_resp), "gen": 0}
    await clock_redis.set(inflight_key(KEY), "1", nx=True, ex=5)  # another sidecar leads
    calls: dict[str, int] = {}
    bob = asyncio.create_task(
        classify_inflight.coalesce_classify(
            KEY,
            _blocking(BOB, BOB_URL, calls),
            materialize=lambda c: _classify_json(c["body"], c["hit_type"]),
            requester=classify_inflight.ClassifyRequester(url=BOB_URL, identity=BOB, jwt_raw=None),
        )
    )
    await asyncio.sleep(0.05)
    await clock_redis.set(result_key(KEY), json.dumps(published), ex=5)
    await clock_redis.delete(inflight_key(KEY))
    resp = await bob

    assert calls == {}
    assert resp.headers["X-Policy-Hit-Type"] == "blocklist"
    assert body_of(resp)["reason"] == "blocklisted"
    _assert_page_belongs_to(body_of(resp)["block_html"], user="bob", url=BOB_URL, other_url=ALICE_URL, pub_pem=pub.read_text())


def _rbi(user: str) -> dict:
    return {"verdict": "rbi", "score": 0.55, "redirect_url": f"https://rbi.example/s/{user}-1", "rbi_reuse": False}


def _rbi_busy(user: str) -> dict:
    return {
        "verdict": "block",
        "score": 0.55,
        "reason": "rbi_capacity_full",
        "block_html": f"<p>busy for {user}</p>",
        "rbi_active": 2,
        "rbi_max_sessions": 2,
    }


def _warn(user: str) -> dict:
    return {"verdict": "warn", "score": 0.9, "reason": "ai_suspicion", "cacheable": False, "who": user}


def _accepted(user: str) -> dict:
    return {"verdict": "allow", "score": 0.0, "reason": "warning_accepted", "cacheable": False, "who": user}


def _marked(user: str) -> dict:
    return {"verdict": "allow", "score": 0.1, "shareable": False, "who": user}


@pytest.mark.parametrize(
    "answer",
    [_rbi, _rbi_busy, _warn, _accepted, _marked],
    ids=["rbi launch", "rbi busy page", "warn", "warning accepted", "shareable false"],
)
@pytest.mark.asyncio
async def test_per_user_results_are_not_shared(clock_redis, answer) -> None:  # noqa: F811
    calls = {"alice": 0, "bob": 0}

    def make(user: str):
        async def fn():
            calls[user] += 1
            await asyncio.sleep(0.05)
            return answer(user)

        return fn

    leader = asyncio.create_task(classify_inflight.coalesce_classify(KEY, make("alice"), materialize=lambda c: c["body"]))
    await asyncio.sleep(0.01)
    bob = await classify_inflight.coalesce_classify(KEY, make("bob"), materialize=lambda c: c["body"])
    alice = await leader

    assert calls == {"alice": 1, "bob": 1}
    assert "alice" not in json.dumps(bob)
    assert "alice" in json.dumps(alice)
    assert stored_payload(clock_redis, KEY) is None
