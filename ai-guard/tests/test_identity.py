import asyncio
import json
import time

from ai_guard.identity import IP_ONLY, SOURCE_KEY_FMT, make_redis, resolve_identity, source_key

KEY = "tenant:global:swg:source_by_ip:10.0.0.5"


class FakeRedis:
    def __init__(self, data=None, delay=0.0, error=None):
        self.data, self.delay, self.error, self.keys = data or {}, delay, error, []

    async def get(self, key):
        self.keys.append(key)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        return self.data.get(key)


def test_key_format():
    assert SOURCE_KEY_FMT == "tenant:global:swg:source_by_ip:{ip}"
    assert source_key("10.0.0.5") == KEY and source_key(" 10.0.0.5 ") == KEY


async def test_hit_is_the_agent():
    r = FakeRedis({KEY: json.dumps({"device_id": "dev-1", "hostname": "PC-FIN-07", "os_user": "k.amrani", "ts": 1}).encode()})
    assert await resolve_identity(r, "10.0.0.5") == {"source": "agent", "hostname": "PC-FIN-07", "os_user": "k.amrani", "device_id": "dev-1", "shared": False}
    assert r.keys == [KEY]


async def test_str_value_and_long_fields():
    r = FakeRedis({KEY: json.dumps({"device_id": "d" * 500, "hostname": "h" * 500, "os_user": 42})})
    ident = await resolve_identity(r, "10.0.0.5")
    assert ident["source"] == "agent" and len(ident["device_id"]) == 128 and len(ident["hostname"]) == 255 and ident["os_user"] == "42"


async def test_miss_is_ip():
    assert await resolve_identity(FakeRedis(), "10.0.0.5") == IP_ONLY


async def test_timeout_is_ip_within_50ms():
    t0 = time.monotonic()
    assert await resolve_identity(FakeRedis(delay=2.0), "10.0.0.5") == IP_ONLY
    assert time.monotonic() - t0 < 0.5


async def test_error_is_ip():
    assert await resolve_identity(FakeRedis(error=ConnectionError("down")), "10.0.0.5") == IP_ONLY


async def test_garbage_is_ip():
    for raw in (b"not json", b"[1,2]", b'"x"', json.dumps({"hostname": "", "os_user": "", "device_id": ""}).encode(), b"\xff\xfe"):
        assert await resolve_identity(FakeRedis({KEY: raw}), "10.0.0.5") == IP_ONLY


async def test_bad_ip_or_no_redis_is_ip_without_a_lookup():
    r = FakeRedis()
    for ip in ("", "nope", "10.0.0.5:80", None):
        assert await resolve_identity(r, ip) == IP_ONLY
    assert r.keys == []
    assert await resolve_identity(None, "10.0.0.5") == IP_ONLY


async def test_the_default_is_never_shared():
    a = await resolve_identity(None, "x")
    a["hostname"] = "changed"
    assert IP_ONLY["hostname"] == "" and (await resolve_identity(None, "x"))["hostname"] == ""


async def test_make_redis():
    assert make_redis(None) is None and make_redis("") is None
    r = make_redis("redis://aiguard:pw@127.0.0.1:1/0")      # no connection is made until a command runs
    try:
        assert await resolve_identity(r, "10.0.0.5") == IP_ONLY
    finally:
        await r.aclose()


async def test_a_recent_shared_mark_is_carried_and_an_old_one_is_not():
    now = time.time()
    rec = {"device_id": "d", "hostname": "PC-1", "os_user": "k.amrani", "ts": 1}
    r = FakeRedis({KEY: json.dumps({**rec, "shared_until": now + 600}).encode()})
    assert (await resolve_identity(r, "10.0.0.5"))["shared"] is True
    r = FakeRedis({KEY: json.dumps({**rec, "shared_until": now - 1}).encode()})
    assert (await resolve_identity(r, "10.0.0.5"))["shared"] is False
    r = FakeRedis({KEY: json.dumps(rec).encode()})
    assert (await resolve_identity(r, "10.0.0.5"))["shared"] is False
    r = FakeRedis({KEY: json.dumps({**rec, "shared_until": "soon"}).encode()})      # garbage: treated as shared (fail closed)
    assert (await resolve_identity(r, "10.0.0.5"))["shared"] is True
