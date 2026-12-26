"""The sidecar starts, and stays up, while Redis is unreachable (proof33 Lite run 5 item 2d, diag18).

Before (f68241ea) the lifespan awaited ``database.init_redis()``, whose PING raised: the uvicorn
worker's start-up failed, gunicorn halted with exit 3 and Docker restarted sidecar-a about every 10 s
until Redis was back. Health, the alert and notification paths and the fail-closed classify answers
went with it.

Here Redis is ``conftest.FakeRedis`` behind a switch: while it is down, every command raises what
redis-py raises for a stopped redis-master. ``init_redis`` and the start-up steps that need Redis are
the real ones (the steps are counted); the rest of the lifespan is stubbed as in the repo's other
lifespan tests (``test_logs_api._patch_lifespan_deps``).
"""

from __future__ import annotations

import collections
import time
from unittest.mock import AsyncMock, MagicMock

import pytest
import redis
from fastapi.testclient import TestClient

from sidecar.app import async_runtime, blocklist_local, classifier, whitelist_local
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity, get_tenant_key
from sidecar.app.endpoint_activity import store as activity_store
from sidecar.app.licensing import bootstrap as licence_bootstrap
from sidecar.tests.activity_test_fakes import Coll as ActivityColl
from sidecar.tests.conftest import FakeRedis, mint_classify_token

REFUSED = "Error 111 connecting to redis-master:6379. Connection refused."

# Captured at import, before conftest's autouse fixtures replace some of them with mocks.
_REAL_STEPS = {
    "licence": (licence_bootstrap, "ensure_license_from_env", licence_bootstrap.ensure_license_from_env),
    "whitelist": (whitelist_local, "bootstrap_from_config", whitelist_local.bootstrap_from_config),
    "blocklist": (blocklist_local, "bootstrap_from_config", blocklist_local.bootstrap_from_config),
    "wildcards": (database_mod, "sync_active_wildcard_bases", database_mod.sync_active_wildcard_bases),
}

WILDCARDS_KEY = get_tenant_key("swg:active_wildcards", tenant_id="global")
WILDCARD_BASES_KEY = get_tenant_key("swg:active_wildcard_bases", tenant_id="global")
WHITELIST_KEY = get_tenant_key("swg:whitelist", tenant_id="global")


def _refused() -> redis.exceptions.ConnectionError:
    return redis.exceptions.ConnectionError(REFUSED)


class _RefusedPipeline:
    """Queues commands like redis-py; ``execute`` fails like a pipeline to a stopped Redis."""

    def __getattr__(self, _name):
        return lambda *_a, **_k: self

    async def execute(self, *_a, **_k):
        raise _refused()


class OutageRedis:
    """``FakeRedis`` that refuses every command while ``down`` (a stopped redis-master)."""

    def __init__(self) -> None:
        self.down = True
        self.store = FakeRedis()
        self.pings = 0

    async def ping(self):
        self.pings += 1
        if self.down:
            raise _refused()
        return True

    async def aclose(self) -> None:
        return None

    def pipeline(self, *a, **k):
        return _RefusedPipeline() if self.down else self.store.pipeline(*a, **k)

    def __getattr__(self, name):
        target = getattr(self.store, name)
        if not self.down:
            return target

        async def refused(*_a, **_k):
            raise _refused()

        return refused


def _tracked_task_names() -> collections.Counter:
    """Live background tasks by name (the set lives on the app's loop thread: copy with a retry)."""
    for _ in range(20):
        try:
            return collections.Counter(t.get_name() for t in list(async_runtime._tracked_tasks) if not t.done())
        except RuntimeError:  # set changed size during iteration
            time.sleep(0.01)
    raise AssertionError("could not read the tracked tasks")


def _wait_until(predicate, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


@pytest.fixture(autouse=True)
def _closed_redis_breaker():
    """The Redis breaker is process-wide: the outage here must not leave it open for later tests."""
    from sidecar.circuit_breaker import circuit_breaker as breaker

    def _close() -> None:
        breaker._set_state(breaker.CLOSED)
        breaker.failure_count = 0
        breaker.last_failure_time = 0.0
        breaker.open_until = 0.0

    _close()
    yield
    _close()


@pytest.fixture
def no_redis(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Lifespan as in production as far as Redis goes: the real ``init_redis`` on a Redis that refuses."""
    rds = OutageRedis()
    rds.store.sets[WILDCARDS_KEY] = {"*.wild.example"}
    rds.store.sets[WHITELIST_KEY] = {"seeded.example"}
    monkeypatch.setattr(database_mod, "create_async_redis_client", lambda: rds)
    monkeypatch.setattr(database_mod, "redis_client", None)

    # Everything else as the repo's lifespan tests stub it (no Mongo, models, tracing, leader lock).
    monkeypatch.setattr(database_mod, "init_mongo", AsyncMock())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(
        database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock(return_value={"ok": 1})))
    )
    # Mongo is up in this world: the endpoint activity store (W7 AS-2) is a working in-memory store, so
    # the start-up's install-flag-0 wipe is done at once and leaves no retry pending.
    activity = ActivityColl("endpoint_activity", unique=("tenant_id", "device_id", "event_id"))
    monkeypatch.setattr(activity_store, "_coll", lambda: activity)
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(database_mod, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(config_mod, "ADMIN_ALLOW_BASIC_AUTH", False)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config_mod, "WHITELIST_BOOTSTRAP_TENANTS", ["global"])
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config_mod, "BLOCKLIST_BOOTSTRAP_TENANTS", ["global"])
    for mod in (whitelist_local, blocklist_local):
        mod._bulk.clear()
        mod._overlay.clear()
        mod._loaded_generation.clear()
        mod._tenant_init_locks.clear()
    # The replica loops are started by the lifespan exactly once (counted, not run here).
    loops = {"whitelist": MagicMock(), "blocklist": MagicMock()}
    monkeypatch.setattr(whitelist_local, "start_background_tasks", loops["whitelist"])
    monkeypatch.setattr(blocklist_local, "start_background_tasks", loops["blocklist"])
    monkeypatch.setattr(whitelist_local, "shutdown_background_tasks", AsyncMock())
    monkeypatch.setattr(blocklist_local, "shutdown_background_tasks", AsyncMock())

    # The start-up steps that need Redis: the real functions, counted.
    calls: collections.Counter = collections.Counter()

    def counted(key: str, fn):
        async def _step(*a, **k):
            calls[key] += 1
            return await fn(*a, **k)

        return _step

    for key, (mod, attr, real) in _REAL_STEPS.items():
        monkeypatch.setattr(mod, attr, counted(key, real))
    yield {"redis": rds, "calls": calls, "loops": loops, "activity": activity}
    for mod in (whitelist_local, blocklist_local):
        mod._bulk.clear()
        mod._overlay.clear()
        mod._loaded_generation.clear()
        mod._tenant_init_locks.clear()


def test_lifespan_starts_while_redis_refuses(no_redis: dict) -> None:
    """Start-up with a Redis whose PING raises ConnectionError: the worker boots (base: it raised)."""
    with TestClient(app_main.app) as client:
        assert no_redis["redis"].pings >= 1, "start-up must PING Redis"
        assert database_mod.redis_client is no_redis["redis"], "the client is kept for when Redis answers"
        # Nothing that needs Redis ran against a Redis that refuses...
        assert sum(no_redis["calls"].values()) == 0, no_redis["calls"]
        # ...while the paths that do not need it started: metrics, alert sync, leader election.
        assert client.get("/metrics").status_code == 200
        names = _tracked_task_names()
        for name in ("inbox_am_sync", "leader_election"):
            assert names[name] == 1, names
        # The replica loops start once, at start-up, whatever Redis does.
        assert no_redis["loops"]["whitelist"].call_count == 1
        assert no_redis["loops"]["blocklist"].call_count == 1


def _classify(client: TestClient, token: str, urls) -> list[tuple[int, dict]]:
    out = []
    for url in urls:
        r = client.post("/classify", json={"url": url, "method": "GET"}, headers={"Authorization": f"Bearer {token}"})
        try:
            body = r.json()
        except ValueError:
            body = {"_text": r.text[:200]}
        out.append((r.status_code, body))
    return out


URLS = [f"http://site{i}-during-outage.example/" for i in range(4)] + ["http://seeded.example/"] * 2
# What the sidecar answered during a Redis outage on f68241ea (Redis lost after a normal start): one
# degraded block, then, once the Redis breaker is open, an error without a verdict. The Wasm filter shows
# its 403 block page for the first and answers its own fail-closed 503 "Classification service
# unavailable" for the rest (docs/ops/FAIL-POLICY.md, regression R30). Starting without Redis must not
# change any of it.
OUTAGE_ANSWERS = [(200, "block", "redis_degraded_blocklist")] + [(500, None, "Internal server error")] * 5


def _assert_fail_closed(answers: list[tuple[int, dict]]) -> None:
    for status, body in answers:
        assert body.get("verdict") != "allow", (status, body)
        if status == 200:
            assert body["verdict"] == "block" and body.get("fail_closed") is True, body
            assert body.get("cacheable") is False and body.get("degraded") is True, body
        else:
            assert status >= 500 and "verdict" not in body, (status, body)


def _summary(answers: list[tuple[int, dict]]) -> list[tuple[int, str | None, str | None]]:
    return [(s, b.get("verdict"), b.get("reason") or b.get("detail")) for s, b in answers]


def test_classify_fails_closed_while_redis_is_down(no_redis: dict, jwt_key_paths) -> None:
    """Started without Redis: never an allow, and the same refusals as an outage after a normal start."""
    token = mint_classify_token(tenant_id="global", sub="envoy-wasm", roles=[])
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        answers = _classify(client, token, URLS)
    _assert_fail_closed(answers)
    assert _summary(answers) == OUTAGE_ANSWERS


def test_classify_outage_after_start_answers_as_before(no_redis: dict, jwt_key_paths) -> None:
    """Guard (passes on f68241ea too): Redis lost after a normal start is answered exactly as before."""
    no_redis["redis"].down = False
    token = mint_classify_token(tenant_id="global", sub="envoy-wasm", roles=[])
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        no_redis["redis"].down = True
        answers = _classify(client, token, URLS)
    _assert_fail_closed(answers)
    assert _summary(answers) == OUTAGE_ANSWERS


def test_health_answers_and_reports_redis_down(no_redis: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """/health and the system-health API answer during the outage and name Redis as down."""
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    app_main.app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="alice", claims={}, roles=["auditor"]
    )
    with TestClient(app_main.app) as client:
        r = client.get("/health")
        assert r.status_code == 503
        assert r.json() == {"detail": "dependency_unavailable", "redis": "down", "mongo": "ok"}
        assert "redis-master" not in r.text, "no exception text in /health"

        sh = client.get("/api/dashboard/system-health")
        assert sh.status_code == 200, sh.text
        rows = {c["id"]: c for c in sh.json()["components"]}
        assert rows["redis"]["status"] == "unhealthy"

        # Once Redis answers, the same process reports it up (no restart).
        no_redis["redis"].down = False
        r = client.get("/health")
        assert r.status_code == 200, r.text
        sh = client.get("/api/dashboard/system-health")
        assert {c["id"]: c for c in sh.json()["components"]}["redis"]["status"] == "healthy"


def test_admin_route_that_needs_redis_answers_503_not_500(no_redis: dict) -> None:
    """A console route that reads Redis answers a clear 503 during the outage, then works again."""
    app_main.app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="alice", claims={}, roles=["admin"]
    )
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/sni-bypass")
        assert r.status_code == 503, r.text
        assert r.json() == {"detail": "redis_unavailable"}
        assert r.headers.get("retry-after") == "5"

        no_redis["redis"].down = False
        r = client.get("/admin/network/sni-bypass")
        assert r.status_code == 200, r.text


def test_deferred_start_up_runs_once_when_redis_answers(no_redis: dict) -> None:
    """Recovery without a restart: the client reconnects and each deferred step runs exactly once."""
    rds = no_redis["redis"]
    calls = no_redis["calls"]
    with TestClient(app_main.app) as client:
        time.sleep(0.3)  # the deferred start-up PINGs while Redis still refuses: nothing runs
        assert sum(calls.values()) == 0, calls
        assert rds.pings >= 2, "start-up PING, then the deferred task's"
        before = _tracked_task_names()
        assert before["redis_startup_deferred"] == 1, before

        rds.down = False
        assert _wait_until(lambda: len(calls) == len(_REAL_STEPS)), calls
        time.sleep(1.5)  # longer than the first backoffs: a second run would show here
        assert dict(calls) == {key: 1 for key in _REAL_STEPS}, calls

        # The steps did their work on the Redis that came back.
        assert rds.store.sets.get(WILDCARD_BASES_KEY) == {"wild.example"}
        assert whitelist_local._bulk.get("global") == frozenset({"seeded.example"})
        assert "global" in whitelist_local._loaded_generation
        assert "global" in blocklist_local._loaded_generation
        assert not blocklist_local.requires_live_redis("global")

        # Nothing was started twice: same live loops as before Redis came back, the deferred task gone.
        after = _tracked_task_names()
        assert "redis_startup_deferred" not in after, after
        assert all(n == 1 for n in after.values()), after
        assert set(after) <= set(before), (before, after)
        assert no_redis["loops"]["whitelist"].call_count == 1
        assert no_redis["loops"]["blocklist"].call_count == 1
        assert client.get("/health").status_code == 200
