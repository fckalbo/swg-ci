"""remember_source marks an address two devices used within the TTL as shared (the guard never excepts it)."""

from __future__ import annotations

import json

import pytest

from sidecar.app import database
from sidecar.app.policy import source_identity
from sidecar.app.policy.source_identity import SOURCE_BY_IP_TTL_SECONDS, SourceBinding, remember_source, source_by_ip_key


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def time(self):
        return self.t

    def tick(self, s):
        self.t += s

    def now(self):
        return self.t


class FakePipe:
    """WATCH / MULTI / EXEC over one key: execute raises WatchError when the key changed since watch()."""

    def __init__(self, r):
        self.r, self.watched, self.queued = r, None, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def watch(self, key):
        self.watched = (key, self.r.version.get(key, 0))

    async def get(self, key):
        return await self.r.get(key)

    def multi(self):
        pass

    def set(self, k, v, ex=None):
        self.queued.append((k, v))

    async def execute(self):
        from redis.exceptions import WatchError
        if self.watched and self.r.version.get(self.watched[0], 0) != self.watched[1]:
            raise WatchError("changed")
        for k, v in self.queued:
            await self.r.set(k, v)


class FakeRedis:
    def __init__(self):
        self.kv, self.version = {}, {}

    async def get(self, k):
        return self.kv.get(k)

    async def set(self, k, v, ex=None):
        self.kv[k] = v
        self.version[k] = self.version.get(k, 0) + 1

    def pipeline(self, transaction=True):
        return FakePipe(self)


@pytest.fixture
def fake_redis(monkeypatch):
    r = FakeRedis()
    monkeypatch.setattr(database, "redis_client", r)
    return r


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(source_identity, "time", c)
    return c


def binding(dev):
    return SourceBinding(device_id=dev, hostname=dev.upper(), os_user="k.amrani")


def stored(r, ip):
    return json.loads(r.kv[source_by_ip_key("global", ip)])


async def test_two_devices_on_one_address_mark_it_shared(fake_redis, clock):
    await remember_source("global", "10.0.0.9", binding("dev-a"))
    assert "shared_until" not in stored(fake_redis, "10.0.0.9")
    clock.tick(60)
    await remember_source("global", "10.0.0.9", binding("dev-b"))
    rec = stored(fake_redis, "10.0.0.9")
    assert rec["shared_until"] == clock.now() + SOURCE_BY_IP_TTL_SECONDS and rec["device_id"] == "dev-b"
    clock.tick(SOURCE_BY_IP_TTL_SECONDS + 1)
    await remember_source("global", "10.0.0.9", binding("dev-b"))
    assert stored(fake_redis, "10.0.0.9").get("shared_until", 0) <= clock.now()


async def test_the_same_device_again_keeps_an_existing_mark_and_never_shortens_it(fake_redis, clock):
    await remember_source("global", "10.0.0.9", binding("dev-a"))
    clock.tick(60)
    await remember_source("global", "10.0.0.9", binding("dev-b"))
    mark = stored(fake_redis, "10.0.0.9")["shared_until"]
    clock.tick(60)
    await remember_source("global", "10.0.0.9", binding("dev-b"))
    assert stored(fake_redis, "10.0.0.9")["shared_until"] == mark
    clock.tick(60)
    await remember_source("global", "10.0.0.9", binding("dev-a"))           # a switch again: extended, not shortened
    assert stored(fake_redis, "10.0.0.9")["shared_until"] == clock.now() + SOURCE_BY_IP_TTL_SECONDS


async def test_a_device_alone_on_an_address_is_never_marked(fake_redis, clock):
    for _ in range(3):
        await remember_source("global", "10.0.0.8", binding("dev-a"))
        clock.tick(30)
    assert "shared_until" not in stored(fake_redis, "10.0.0.8")


async def test_a_stale_record_of_another_device_does_not_mark(fake_redis, clock):
    await remember_source("global", "10.0.0.9", binding("dev-a"))
    clock.tick(SOURCE_BY_IP_TTL_SECONDS + 5)
    await remember_source("global", "10.0.0.9", binding("dev-b"))
    assert "shared_until" not in stored(fake_redis, "10.0.0.9")


async def test_a_failed_read_marks_the_address_shared_and_keeps_an_existing_mark(fake_redis, clock, monkeypatch):
    await remember_source("global", "10.0.0.9", binding("dev-a"))
    clock.tick(60)
    await remember_source("global", "10.0.0.9", binding("dev-b"))
    old_mark = stored(fake_redis, "10.0.0.9")["shared_until"]

    async def broken_get(k):
        raise ConnectionError("down")

    monkeypatch.setattr(fake_redis, "get", broken_get)
    clock.tick(30)
    await remember_source("global", "10.0.0.9", binding("dev-b"))
    mark = stored(fake_redis, "10.0.0.9")["shared_until"]
    assert mark == clock.now() + SOURCE_BY_IP_TTL_SECONDS and mark >= old_mark and mark > clock.now()
    await remember_source("global", "10.0.0.5", binding("dev-c"))      # a first sight with a failing read: marked too
    assert stored(fake_redis, "10.0.0.5")["shared_until"] > clock.now()


async def test_two_heartbeats_racing_cannot_drop_the_shared_mark(fake_redis, clock, monkeypatch):
    import asyncio
    await remember_source("global", "10.0.0.9", binding("dev-a"))
    clock.tick(60)
    # Both devices read the record before either writes: the read is held until the second one has also read.
    real_get, reads, gate = fake_redis.get, [], asyncio.Event()

    async def slow_get(k):
        v = await real_get(k)
        reads.append(1)
        if len(reads) >= 2:
            gate.set()
        await gate.wait()
        return v

    monkeypatch.setattr(fake_redis, "get", slow_get)
    await asyncio.gather(remember_source("global", "10.0.0.9", binding("dev-b")),
                         remember_source("global", "10.0.0.9", binding("dev-a")))
    assert stored(fake_redis, "10.0.0.9")["shared_until"] > clock.now()


async def test_constant_conflicts_end_marked_shared(fake_redis, clock, monkeypatch):
    from redis.exceptions import WatchError
    await remember_source("global", "10.0.0.9", binding("dev-a"))

    async def always_conflict(self):
        raise WatchError("busy")

    monkeypatch.setattr(FakePipe, "execute", always_conflict)
    await remember_source("global", "10.0.0.9", binding("dev-a"))
    assert stored(fake_redis, "10.0.0.9")["shared_until"] > clock.now()
