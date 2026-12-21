"""W2-D fix round 3: appeal/wildcard approve/remove schedule edge rebuild; completeness."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import admin_appeals, admin_wildcards, config, database
from sidecar.app.auth import Identity
from sidecar.app.edge_policy import hooks as edge_hooks
from sidecar.tests.coalesce_fakes import ClockRedis
from sidecar.tests.test_policy_generation_writers_r1 import (
    _stub_remove_active_wildcard,
    APP_ROOT,
    _iter_functions,
    _writes_policy_set,
)


class _SetRedis(ClockRedis):
    def __init__(self) -> None:
        super().__init__()
        self._sets: dict[str, set[str]] = {}
        self._hashes: dict[str, dict[str, str]] = {}

    async def sadd(self, key: str, *members: str) -> int:
        bucket = self._sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(str(m) for m in members)
        return len(bucket) - before

    async def srem(self, key: str, *members: str) -> int:
        bucket = self._sets.get(key)
        if not bucket:
            return 0
        n = 0
        for m in members:
            if str(m) in bucket:
                bucket.discard(str(m))
                n += 1
        return n

    async def sismember(self, key: str, member: str) -> bool:
        return str(member) in self._sets.get(key, set())

    async def hset(self, key: str, field: str = None, value: str = None, mapping=None) -> int:
        h = self._hashes.setdefault(key, {})
        if mapping:
            h.update({str(k): str(v) for k, v in mapping.items()})
            return len(mapping)
        h[str(field)] = str(value)
        return 1

    async def hdel(self, key: str, *fields: str) -> int:
        h = self._hashes.get(key) or {}
        n = 0
        for f in fields:
            if str(f) in h:
                del h[str(f)]
                n += 1
        return n

    async def publish(self, *_a, **_k) -> int:
        return 1

    async def smembers(self, key: str):
        return set(self._sets.get(key, set()))


def _principal() -> Identity:
    return Identity(user_id="admin", tenant_id="global", claims={}, roles=["admin", "policy_editor"])


@pytest.fixture
def redis(monkeypatch):
    r = _SetRedis()
    monkeypatch.setattr(database, "redis_client", r)
    return r


@pytest.mark.asyncio
async def test_appeal_and_wildcard_approve_remove_schedule_edge_rebuild(monkeypatch, redis):
    monkeypatch.setattr(config, "EDGE_POLICY_ENABLED", True)
    scheduled: list[str] = []

    def _sched(tenant_id="global"):
        scheduled.append(tenant_id)

    monkeypatch.setattr(edge_hooks, "schedule_edge_policy_rebuild", _sched)
    # Also patch where admin modules import it lazily via blocklist publish paths.
    monkeypatch.setattr("sidecar.app.edge_policy.hooks.schedule_edge_policy_rebuild", _sched)

    from bson import ObjectId

    from sidecar.app.models import AppealIdRequest, DomainRequest

    oid = ObjectId()
    doc = {
        "_id": oid,
        "status": "pending",
        "tenant_id": "global",
        "wildcard_pattern": "*.ok.example",
    }

    class _Appeals:
        async def find_one(self, q):
            return None

        async def find_one_and_update(self, q, update, return_document=None):
            return dict(doc)

        async def update_one(self, *_a, **_k):
            return MagicMock()

    monkeypatch.setattr(admin_appeals, "_require_appeals_coll", lambda: None)
    monkeypatch.setattr(database, "appeals_collection", _Appeals())
    monkeypatch.setattr(database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(admin_appeals, "_audit", AsyncMock())
    _stub_remove_active_wildcard(monkeypatch, redis)
    monkeypatch.setattr(admin_wildcards, "_audit", AsyncMock())
    await redis.sadd("tenant:global:swg:suggested_wildcards", "*.ok.example")

    scheduled.clear()
    await admin_appeals.appeals_approve(AppealIdRequest(appeal_id=str(oid)), _principal())
    assert "global" in scheduled, "appeal approve must schedule edge rebuild"

    scheduled.clear()
    await redis.sadd("tenant:global:swg:suggested_wildcards", "*.a.example")
    await admin_wildcards.wildcards_approve(DomainRequest(domain="*.a.example"), _principal())
    assert "global" in scheduled, "wildcard approve must schedule edge rebuild"

    scheduled.clear()
    await redis.sadd("tenant:global:swg:active_wildcards", "*.c.example")
    await admin_wildcards.wildcards_remove(DomainRequest(domain="*.c.example"), _principal())
    assert "global" in scheduled, "wildcard remove must schedule edge rebuild"


_REBUILD_MARKERS = (
    "schedule_edge_policy_rebuild",
    "publish_add",
    "publish_reload",
)


def _rebuilds(chunk: str) -> bool:
    return any(m in chunk for m in _REBUILD_MARKERS)


def _caller_rebuilds(func_name: str) -> bool:
    import re

    call_re = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    for path in APP_ROOT.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if func_name not in text:
            continue
        for name, chunk in _iter_functions(path, text):
            if name == func_name:
                continue
            if call_re.search(chunk) and _rebuilds(chunk):
                return True
    return False


def test_every_policy_list_writer_bumps_and_schedules_edge_rebuild():
    """Walk writers: each must bump generation and schedule an edge rebuild."""
    from sidecar.tests.test_policy_generation_writers_r1 import (
        _KEY_RES,
        _WRITE_OP,
        _bumps,
        _caller_bumps,
    )

    writers: list[tuple[str, str]] = []
    for path in sorted(APP_ROOT.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if not any(rx.search(text) for rx in _KEY_RES):
            continue
        for name, chunk in _iter_functions(path, text):
            if not _writes_policy_set(chunk):
                continue
            if name.startswith("get_") or name.startswith("_member"):
                continue
            if name in ("sync_active_wildcard_bases", "update_wildcard_last_seen"):
                continue
            rel = str(path.relative_to(APP_ROOT.parent.parent))
            writers.append((f"{rel}:{name}", chunk))

    assert writers
    missing_bump = []
    missing_rebuild = []
    for label, chunk in writers:
        name = label.rsplit(":", 1)[-1]
        if not (_bumps(chunk) or _caller_bumps(name)):
            missing_bump.append(label)
        if not (_rebuilds(chunk) or _caller_rebuilds(name)):
            missing_rebuild.append(label)
    assert missing_bump == [], "writers without generation bump: " + ", ".join(missing_bump)
    assert missing_rebuild == [], "writers without edge rebuild: " + ", ".join(missing_rebuild)
