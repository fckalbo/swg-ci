"""W2-PF8 (R26, finding 14; D4, finding 18): one Activity row per request, and the row shows the request.

On the proof box (attempt 3) Activity had 17 rows for R26's 21 requests:
- two requests the filter decided itself (a cached allow), carried in one flush of edge-decision records
  with two different record ids, became one row with ``dup_count`` 2: the writer's 1 s window keys on
  (address, user, host, verdict) and counts at ingest time, so a batch always falls inside it;
- the first, sidecar-classified view showed ``dup_count`` 2: the classify route writes the row inside the
  classification and again after coalescing (for waiters), and relied on that same window to merge them;
- the edge rows read ``https://host:80`` for a plain-HTTP request.

Rules (W2-D, F-097): one row per request, never a lost genuine request, never a duplicate. A write that
carries a request id (the filter's ``record_id``, or the one the classify route gives each request) is
exact; the 1 s window stays for writes without one, and a writer that sets its own window keeps it.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks, Request
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier as classifier_mod
from sidecar.app import classifier_io, classifier_routes, classify_inflight, database, traffic_scoring
from sidecar.app import main as app_main
from sidecar.app.auth import Identity, set_identity_context
from sidecar.tests.coalesce_fakes import ClockRedis
from sidecar.tests.test_activity_completeness import _MemMongo
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_logs_api import _patch_lifespan_deps

WASM = Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])


@pytest.fixture
def rows(monkeypatch):
    """The Activity rows written, in order (the real writer; Redis frozen in time: one 1 s window)."""
    mongo = _MemMongo()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", ClockRedis())
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    monkeypatch.setattr(classifier_routes, "bind_classify_source", AsyncMock(return_value=("(no user)", MagicMock())))
    set_identity_context("global", "envoy-wasm")
    return mongo.docs


async def _run(tasks: BackgroundTasks) -> None:
    for task in list(tasks.tasks):
        await task()


def _edge(record_id: str, **extra) -> dict:
    rec = {
        "ts_ms": 1_700_000_000_000, "client_ip": "10.213.87.101", "method": "GET", "host": "plain.example",
        "port": 80, "path_hash": "ab" * 32, "verdict": "allow", "decided_by": "l2_cache", "status": 200,
        "response_flags": "-", "bytes_out": 10, "request_id": "", "record_id": record_id,
    }
    rec.update(extra)
    return rec


async def _ingest(records: list[dict]) -> dict:
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"jwt_token": "x", "records": records})
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, WASM)
    await _run(tasks)
    return out


@pytest.mark.asyncio
async def test_two_requests_in_one_flush_are_two_rows(rows) -> None:
    """R26 on the box: r1 and r2 of one host, answered from the filter's cache, flushed together."""
    out = await _ingest([_edge("aa" * 16, status=503), _edge("bb" * 16, status=503)])
    assert out["accepted"] == 2
    assert len(rows) == 2, [(r["url"], r["dup_count"]) for r in rows]
    assert [r["dup_count"] for r in rows] == [1, 1]
    assert {r["record_id"] for r in rows} == {"aa" * 16, "bb" * 16}


@pytest.mark.asyncio
async def test_the_same_record_twice_is_one_row(rows) -> None:
    """Never a duplicate: a record resent (a retried flush) is dropped by its record id."""
    await _ingest([_edge("cc" * 16)])
    await _ingest([_edge("cc" * 16)])
    assert len(rows) == 1 and rows[0]["dup_count"] == 1


@pytest.mark.asyncio
async def test_two_tunnels_to_one_host_are_two_rows(rows, monkeypatch) -> None:
    monkeypatch.setattr(traffic_scoring, "connect_policy_bypass_reason", AsyncMock(return_value=None))
    monkeypatch.setattr(traffic_scoring, "lookup_cached_final_score", AsyncMock(return_value=0.1))
    for rid in ("dd" * 16, "ee" * 16):
        await traffic_scoring.log_connect_tunnel_audit(
            url="https://tunnel.example:443", verdict="block", ja3_hash=None, user_id="(no user)",
            client_ip="10.213.87.101", channel="web", tenant_id="global", record_id=rid,
        )
    # Two tunnels (two record ids, claimed by the route before it writes): two rows.
    assert [(r["record_id"], r["dup_count"]) for r in rows] == [("dd" * 16, 1), ("ee" * 16, 1)]


@pytest.mark.asyncio
async def test_a_write_without_a_request_id_keeps_the_one_second_window(rows) -> None:
    """W2-D's guard for writers that carry no id (an older filter, the email channel) is unchanged."""
    for _ in range(3):
        await classifier_io.log_request("https://repeat.example/", 0.0, None, 0.0, "allow",
                                        client_ip="10.9.9.9", decided_by="allow_list", ai_used=False)
    assert len(rows) == 1 and rows[0]["dup_count"] == 3


@pytest.mark.asyncio
async def test_a_writer_with_its_own_window_keeps_it(rows) -> None:
    """CONNECT refusals are collapsed for 60 s on purpose (W2-D): a request id does not undo that."""
    for rid in ("f1" * 16, "f2" * 16):
        await classifier_io.log_and_update_wildcard(
            url="https://refused.example:22", edge=None, final=None, verdict="block", client_ip="10.9.9.8",
            reason="port not allowed", decided_by="port_refused", ai_used=False, dedup_ttl_seconds=60, record_id=rid,
        )
    assert len(rows) == 1 and rows[0]["dup_count"] == 2


# ---- D4: the row shows the request (scheme and host; the filter never carries the path in clear)


@pytest.mark.parametrize(
    "extra,url",
    [
        ({"scheme": "http", "port": 80}, "http://plain.example"),
        ({"scheme": "http", "port": 8080}, "http://plain.example:8080"),
        ({"scheme": "https", "port": 443}, "https://plain.example"),
        ({"scheme": "https", "port": 8443}, "https://plain.example:8443"),
        ({"method": "CONNECT", "port": 443}, "https://plain.example"),
        # An older filter sends no scheme: plain GET on 80 is http, 443 is https.
        ({"port": 80}, "http://plain.example"),
        ({"port": 443}, "https://plain.example"),
        ({"scheme": "gopher", "port": 80}, "http://plain.example"),
    ],
)
@pytest.mark.asyncio
async def test_an_edge_row_shows_the_scheme_and_host_the_user_asked_for(rows, extra, url) -> None:
    await _ingest([_edge("ab" * 16, **extra)])
    assert [r["url"] for r in rows] == [url]
    assert rows[0]["path_hash"] == "ab" * 32, "the path stays a hash (W2-B2: never in clear)"


# ---- the classify route: one row per request, never two for one


@pytest.fixture
def classify_env(monkeypatch, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    mongo = _MemMongo()
    monkeypatch.setattr(database, "redis_client", PolicyRedis())
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    monkeypatch.setattr(classifier_mod, "is_blocklisted", AsyncMock(return_value=True))
    classify_inflight._inflight.clear()

    async def _identity(request: Request):
        return Identity(tenant_id="t-acme", user_id="u1", claims={}, roles=[])

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _identity
    yield mongo.docs
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    classify_inflight._inflight.clear()


def test_one_classified_request_is_one_row_with_dup_count_one(classify_env) -> None:
    """The box: the first, sidecar-classified view showed dup_count 2 (written twice, merged)."""
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": "http://blocked.example/r0", "method": "GET", "jwt_token": "x"})
    assert r.status_code == 200 and r.json()["verdict"] == "block"
    mine = [d for d in classify_env if "blocked.example" in d["url"]]
    assert [(d["verdict"], d["dup_count"]) for d in mine] == [("block", 1)], mine


def test_two_classified_requests_within_a_second_are_two_rows(classify_env) -> None:
    with TestClient(app_main.app) as client:
        for n in range(2):
            r = client.post("/classify", json={"url": f"http://blocked.example/r{n}", "method": "GET", "jwt_token": "x"})
            assert r.status_code == 200
    mine = [d for d in classify_env if "blocked.example" in d["url"]]
    assert [d["dup_count"] for d in mine] == [1, 1], [(d["url"], d["dup_count"]) for d in mine]
    assert len({d["record_id"] for d in mine}) == 2
