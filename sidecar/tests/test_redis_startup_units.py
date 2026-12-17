"""Units behind "the sidecar starts without Redis" (proof33 item 2d, diag18).

``init_redis(tolerate_outage=True)``, ``redis_startup.RedisStartup`` (Redis start-up steps run inline or
deferred until Redis answers) and ``redis_pubsub.run_subscription`` (replica Pub/Sub survives an outage).
The new modules are imported inside each test so every test reports its own failure on a tree without them.
"""

from __future__ import annotations

import asyncio
import logging

import pytest
import redis

from sidecar.app import blocklist_local, whitelist_local
from sidecar.app import database as database_mod

REFUSED = "Error 111 connecting to redis-master:6379. Connection refused."


class _RefusingClient:
    def __init__(self) -> None:
        self.pings = 0

    async def ping(self):
        self.pings += 1
        raise redis.exceptions.ConnectionError(REFUSED)

    async def aclose(self) -> None:
        return None


# ---------- init_redis ----------
@pytest.mark.asyncio
async def test_init_redis_tolerates_a_refused_ping_and_warns_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    client = _RefusingClient()
    monkeypatch.setattr(database_mod, "create_async_redis_client", lambda: client)
    caplog.set_level(logging.WARNING, logger=database_mod.__name__)

    assert await database_mod.init_redis(tolerate_outage=True) is False
    assert database_mod.redis_client is client, "client kept: it reconnects when Redis answers"
    warnings = [r for r in caplog.records if r.name == database_mod.__name__ and r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "did not answer at start" in warnings[0].getMessage()


@pytest.mark.asyncio
async def test_init_redis_default_still_fails_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    """Content workers and tooling keep the old contract (guard: also true on f68241ea)."""
    monkeypatch.setattr(database_mod, "create_async_redis_client", lambda: _RefusingClient())
    with pytest.raises(redis.exceptions.ConnectionError):
        await database_mod.init_redis()


@pytest.mark.asyncio
async def test_init_redis_never_swallows_a_bad_client_config(monkeypatch: pytest.MonkeyPatch) -> None:
    def bad():
        raise ValueError("REDIS_SENTINEL_HOSTS is set but no valid host:port entries were parsed")

    monkeypatch.setattr(database_mod, "create_async_redis_client", bad)
    with pytest.raises(ValueError):
        await database_mod.init_redis(tolerate_outage=True)


# ---------- RedisStartup ----------
def _fast_backoff(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app import redis_startup

    monkeypatch.setattr(redis_startup, "RETRY_FIRST_SECONDS", 0.01)
    monkeypatch.setattr(redis_startup, "RETRY_MAX_SECONDS", 0.02)
    monkeypatch.setattr(database_mod, "shutdown_event", asyncio.Event())
    return redis_startup


def _ping_answers_from(monkeypatch: pytest.MonkeyPatch, nth: int) -> dict:
    pings = {"n": 0}

    async def ping_problem(**_k):
        pings["n"] += 1
        return None if pings["n"] >= nth else f"ConnectionError: {REFUSED}"

    monkeypatch.setattr(database_mod, "redis_ping_problem", ping_problem)
    return pings


@pytest.mark.asyncio
async def test_steps_wait_for_redis_and_run_once_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    redis_startup = _fast_backoff(monkeypatch)
    pings = _ping_answers_from(monkeypatch, 4)
    ran: list[str] = []

    def step(name: str):
        async def _s():
            ran.append(name)

        return _s

    rs = redis_startup.RedisStartup(redis_answered=False)
    for name in ("licence", "dns", "whitelist"):
        await rs.run(name, step(name))
    assert ran == [], "nothing runs against a Redis that did not answer"
    task = rs.start_deferred()
    assert rs.start_deferred() is task, "one deferred task, never two"
    await asyncio.wait_for(task, 5)
    assert ran == ["licence", "dns", "whitelist"]
    assert pings["n"] == 4


@pytest.mark.asyncio
async def test_outage_mid_start_defers_that_step_and_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    redis_startup = _fast_backoff(monkeypatch)
    _ping_answers_from(monkeypatch, 2)
    ran: list[str] = []
    failures = {"dns": 1}

    def step(name: str):
        async def _s():
            if failures.get(name, 0) > 0:
                failures[name] -= 1
                raise redis.exceptions.ConnectionError(REFUSED)
            ran.append(name)

        return _s

    rs = redis_startup.RedisStartup(redis_answered=True)
    for name in ("licence", "dns", "wildcards"):
        await rs.run(name, step(name))
    assert ran == ["licence"] and rs.redis_up is False
    assert [n for n, _ in rs.deferred] == ["dns", "wildcards"]
    await asyncio.wait_for(rs.start_deferred(), 5)
    assert ran == ["licence", "dns", "wildcards"]


@pytest.mark.asyncio
async def test_deferred_step_hit_by_a_new_outage_is_retried_not_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    redis_startup = _fast_backoff(monkeypatch)
    _ping_answers_from(monkeypatch, 1)
    ran: list[str] = []
    failures = {"whitelist": 2}

    async def whitelist():
        if failures["whitelist"]:
            failures["whitelist"] -= 1
            raise redis.exceptions.TimeoutError("Timeout reading from redis-master:6379")
        ran.append("whitelist")

    rs = redis_startup.RedisStartup(redis_answered=False)
    await rs.run("whitelist", whitelist)
    await asyncio.wait_for(rs.start_deferred(), 5)
    assert ran == ["whitelist"]


@pytest.mark.asyncio
async def test_a_bug_still_fails_start_up_inline(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import redis_startup

    async def broken():
        raise KeyError("not an outage")

    rs = redis_startup.RedisStartup(redis_answered=True)
    with pytest.raises(KeyError):
        await rs.run("wildcards", broken)


@pytest.mark.asyncio
async def test_deferred_bug_is_logged_and_the_other_steps_still_run(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    redis_startup = _fast_backoff(monkeypatch)
    _ping_answers_from(monkeypatch, 1)
    ran: list[str] = []

    async def broken():
        ran.append("broken")
        raise KeyError("not an outage")

    async def fine():
        ran.append("fine")

    rs = redis_startup.RedisStartup(redis_answered=False)
    await rs.run("broken", broken)
    await rs.run("fine", fine)
    await asyncio.wait_for(rs.start_deferred(), 5)
    assert ran == ["broken", "fine"], "a bug is not retried in a loop"
    assert any("not retried" in r.getMessage() for r in caplog.records)


@pytest.mark.asyncio
async def test_deferred_task_stops_at_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    redis_startup = _fast_backoff(monkeypatch)
    _ping_answers_from(monkeypatch, 10_000)

    async def never():
        raise AssertionError("must not run while Redis is down")

    rs = redis_startup.RedisStartup(redis_answered=False)
    await rs.run("licence", never)
    task = rs.start_deferred()
    await asyncio.sleep(0.05)
    database_mod.shutdown_event.set()
    await asyncio.wait_for(task, 5)


# ---------- Pub/Sub ----------
class _FakePubSub:
    def __init__(self, owner: "_FakeSubClient") -> None:
        self.owner = owner

    async def subscribe(self, channel: str) -> None:
        self.owner.subscribe_attempts += 1
        if self.owner.refuse_subscribes > 0:
            self.owner.refuse_subscribes -= 1
            raise redis.exceptions.ConnectionError(REFUSED)
        self.owner.subscribed.append(channel)

    async def get_message(self, ignore_subscribe_messages: bool = True, timeout: float = 1.0):
        if self.owner.drop_reads > 0:
            self.owner.drop_reads -= 1
            raise redis.exceptions.ConnectionError("Connection closed by server.")
        if self.owner.messages:
            return {"type": "message", "data": self.owner.messages.pop(0)}
        database_mod.shutdown_event.set()
        return None

    async def unsubscribe(self, *_a) -> None:
        return None

    async def close(self) -> None:
        return None


class _FakeSubClient:
    def __init__(self, *, refuse_subscribes: int = 0, drop_reads: int = 0, messages=None) -> None:
        self.refuse_subscribes = refuse_subscribes
        self.drop_reads = drop_reads
        self.messages = list(messages or [])
        self.subscribe_attempts = 0
        self.subscribed: list[str] = []
        self.clients = 0
        self.closed = 0

    def __call__(self):  # stands in for create_async_redis_client
        self.clients += 1
        return self

    def pubsub(self, **_k):
        return _FakePubSub(self)

    async def aclose(self) -> None:
        self.closed += 1


@pytest.mark.parametrize("mod", [whitelist_local, blocklist_local], ids=["whitelist", "blocklist"])
@pytest.mark.parametrize(
    "outage",
    [{"refuse_subscribes": 2}, {"drop_reads": 1}],
    ids=["redis-down-at-start", "redis-lost-mid-read"],
)
@pytest.mark.asyncio
async def test_replica_pubsub_subscribes_again_after_an_outage(
    monkeypatch: pytest.MonkeyPatch, mod, outage: dict
) -> None:
    from sidecar.app import redis_client as redis_client_mod
    from sidecar.app import redis_pubsub

    monkeypatch.setattr(redis_pubsub, "RETRY_FIRST_SECONDS", 0.01)
    monkeypatch.setattr(redis_pubsub, "RETRY_MAX_SECONDS", 0.02)
    monkeypatch.setattr(database_mod, "shutdown_event", asyncio.Event())
    fake = _FakeSubClient(messages=['{"op": "reload", "tenant_id": "global"}'], **outage)
    monkeypatch.setattr(redis_client_mod, "create_async_redis_client", fake)
    handled: list[str] = []

    async def handle(data: str) -> None:
        handled.append(data)

    monkeypatch.setattr(mod, "_handle_pub_message", handle)

    await asyncio.wait_for(mod._pubsub_loop(), 5)

    assert handled == ['{"op": "reload", "tenant_id": "global"}'], "the loop lived through the outage"
    assert fake.subscribed, "subscribed once Redis answered"
    assert fake.clients == fake.closed, "every dedicated client closed"
    assert mod._pubsub_client is None
