"""P6: CASB access mode per tenant (monitor / enforce), env default, cached reads."""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app import config
from sidecar.app.m3 import casb_mode


class _Coll:
    def __init__(self):
        self.docs: dict[str, dict] = {}
        self.reads = 0

    async def find_one(self, q):
        self.reads += 1
        return self.docs.get(q["_id"])

    async def update_one(self, q, upd, upsert=False):
        self.docs.setdefault(q["_id"], {"_id": q["_id"]}).update(upd["$set"])


@pytest.fixture()
def coll(monkeypatch):
    c = _Coll()
    monkeypatch.setattr(casb_mode, "_coll", lambda: c)
    casb_mode._cache.clear()
    monkeypatch.setattr(config, "CASB_ACCESS_MODE", "monitor", raising=False)
    return c


def test_default_comes_from_env(coll):
    assert asyncio.run(casb_mode.tenant_mode("t1")) == "monitor"


def test_tenant_override_and_cache(coll):
    asyncio.run(casb_mode.set_mode("t1", "enforce", actor="sa"))
    assert asyncio.run(casb_mode.tenant_mode("t1")) == "enforce"
    reads = coll.reads
    for _ in range(50):
        asyncio.run(casb_mode.tenant_mode("t1"))
    assert coll.reads == reads  # request path served from cache
    assert asyncio.run(casb_mode.tenant_mode("other")) == "monitor"  # per tenant


def test_invalid_mode_rejected(coll):
    with pytest.raises(ValueError):
        asyncio.run(casb_mode.set_mode("t1", "block-all", actor="sa"))


def test_mongo_blip_keeps_last_value(coll, monkeypatch):
    asyncio.run(casb_mode.set_mode("t1", "enforce", actor="sa"))
    assert asyncio.run(casb_mode.tenant_mode("t1")) == "enforce"

    async def boom(_q):
        raise RuntimeError("mongo down")

    monkeypatch.setattr(coll, "find_one", boom)
    casb_mode._cache["t1"] = (0.0, "enforce")  # expired entry
    assert asyncio.run(casb_mode.tenant_mode("t1")) == "enforce"


def test_access_expiry_on_by_default(monkeypatch):
    import importlib

    monkeypatch.delenv("FF_ACCESS_ENFORCE_VALID_UNTIL", raising=False)
    src = (importlib.util.find_spec("sidecar.app.config").origin)
    text = open(src).read()
    assert 'os.getenv("FF_ACCESS_ENFORCE_VALID_UNTIL", "true")' in text
