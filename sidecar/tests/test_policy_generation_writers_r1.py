"""W2-D fix round 1: appeal/wildcard/learner bump policy generation; completeness walk."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import admin_appeals, admin_wildcards, config, database
from sidecar.app.auth import Identity
from sidecar.app.workers import learner
from sidecar.tests.coalesce_fakes import ClockRedis

APP_ROOT = Path(__file__).resolve().parents[1] / "app"

_KEY_RES = (
    re.compile(r"""get_tenant_key\(\s*['"]swg:blocklist['"]"""),
    re.compile(r"""get_tenant_key\(\s*['"]swg:whitelist['"]"""),
    re.compile(r"""get_tenant_key\(\s*['"]swg:active_wildcards['"]"""),
    re.compile(r"""get_tenant_key\(\s*['"]swg:overrides['"]"""),
)
_WRITE_OP = re.compile(r"\.(?:sadd|srem|hset|hdel|delete)\s*\(")
_BUMP_MARKERS = (
    "invalidate_domain_cache_pattern",
    "publish_reload",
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


@pytest.fixture
def redis(monkeypatch):
    r = _SetRedis()
    monkeypatch.setattr(database, "redis_client", r)
    return r


def _principal() -> Identity:
    return Identity(user_id="admin", tenant_id="global", claims={}, roles=["admin", "policy_editor"])


@pytest.mark.asyncio
async def test_appeal_approve_bumps_policy_generation(monkeypatch, redis):
    from bson import ObjectId

    from sidecar.app.models import AppealIdRequest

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
    await redis.sadd("tenant:global:swg:suggested_wildcards", "*.ok.example")

    await admin_appeals.appeals_approve(AppealIdRequest(appeal_id=str(oid)), _principal())
    assert await redis.get("tenant:global:swg:policy_generation") == "1"


def _stub_remove_active_wildcard(monkeypatch, redis) -> None:
    """The fake has no WATCH/MULTI pipeline: remove the wildcard as one call (round 2 entry point)."""

    async def remove(wildcard, *, tenant_id):
        key = f"tenant:{tenant_id}:swg:active_wildcards"
        if not await redis.sismember(key, wildcard):
            return None
        await redis.srem(key, wildcard)
        return database.WildcardBasesChange(tenant_id, set(), set())

    monkeypatch.setattr(database, "remove_active_wildcard", remove)


@pytest.mark.asyncio
async def test_wildcard_approve_ignore_remove_bump_generation(monkeypatch, redis):
    monkeypatch.setattr(admin_wildcards, "_audit", AsyncMock())
    monkeypatch.setattr(database, "sync_active_wildcard_bases", AsyncMock())
    _stub_remove_active_wildcard(monkeypatch, redis)
    monkeypatch.setattr(config, "BLOCKLIST_LOCAL_ENABLED", True)
    from sidecar.app.models import DomainRequest

    await redis.sadd("tenant:global:swg:suggested_wildcards", "*.a.example")
    await admin_wildcards.wildcards_approve(DomainRequest(domain="*.a.example"), _principal())
    assert await redis.get("tenant:global:swg:policy_generation") == "1"

    await redis.sadd("tenant:global:swg:suggested_wildcards", "*.b.example")
    out = await admin_wildcards.wildcards_ignore(DomainRequest(domain="*.b.example"), _principal())
    assert await redis.get("tenant:global:swg:policy_generation") == "2"
    token = out.get("blocklist_domain") or "b.example"
    assert token in redis._sets.get("tenant:global:swg:blocklist", set())

    await redis.sadd("tenant:global:swg:active_wildcards", "*.c.example")
    await admin_wildcards.wildcards_remove(DomainRequest(domain="*.c.example"), _principal())
    assert await redis.get("tenant:global:swg:policy_generation") == "3"


@pytest.mark.asyncio
async def test_learner_auto_approve_bumps_generation(monkeypatch, redis):
    monkeypatch.setattr(config, "LEARNER_AUTO_MODE", True)
    monkeypatch.setattr(config, "LEARNER_DRY_RUN", False)
    monkeypatch.setattr(config, "LEARNER_THRESHOLD", 2)
    # googleapis.com is in the product's PRE_APPROVED_TLDS and parses as eTLD+1 offline.
    monkeypatch.setattr(config, "LEARNER_WINDOW_MINUTES", 60)

    class _LearnerActions:
        async def insert_one(self, *_a, **_k):
            return None

    class _DB:
        def __getitem__(self, _name):
            return _LearnerActions()

    mongo = MagicMock()
    mongo.distinct = AsyncMock(
        return_value=[
            "https://a.googleapis.com/",
            "https://b.googleapis.com/",
            "https://c.googleapis.com/",
        ]
    )
    mongo.database = _DB()
    monkeypatch.setattr(database, "mongo_collection", mongo)

    await learner.learner_task_run()
    assert await redis.get("tenant:global:swg:policy_generation") == "1"
    assert "*.googleapis.com" in redis._sets.get("tenant:global:swg:active_wildcards", set())


def _iter_functions(path: Path, text: str):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            chunk = ast.get_source_segment(text, node) or ""
            yield node.name, chunk


def _writes_policy_set(chunk: str) -> bool:
    if not _WRITE_OP.search(chunk):
        return False
    return any(rx.search(chunk) for rx in _KEY_RES)


def _bumps(chunk: str) -> bool:
    return any(m in chunk for m in _BUMP_MARKERS)


def _caller_bumps(func_name: str) -> bool:
    """True when some function in sidecar/app both calls ``func_name`` and bumps generation."""
    call_re = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    for path in APP_ROOT.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if func_name not in text:
            continue
        for name, chunk in _iter_functions(path, text):
            if name == func_name:
                continue
            if call_re.search(chunk) and _bumps(chunk):
                return True
    return False


def test_every_policy_list_writer_bumps_generation():
    """Walk Redis list/wildcard/override writers; each must bump (or a caller must)."""
    writers: list[tuple[str, str]] = []
    for path in sorted(APP_ROOT.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if not any(rx.search(text) for rx in _KEY_RES):
            continue
        for name, chunk in _iter_functions(path, text):
            if not _writes_policy_set(chunk):
                continue
            # Read-only helpers that only mention the key for SISMEMBER/SMEMBERS.
            if name.startswith("get_") or name.startswith("_member"):
                continue
            # sync of bases from active set is not a policy change by itself.
            if name == "sync_active_wildcard_bases":
                continue
            # last-seen meta update does not change membership.
            if name == "update_wildcard_last_seen":
                continue
            rel = str(path.relative_to(APP_ROOT.parent.parent))
            writers.append((f"{rel}:{name}", chunk))

    assert writers, "expected to discover writers by Redis key walk"
    missing = []
    for label, chunk in writers:
        name = label.rsplit(":", 1)[-1]
        if _bumps(chunk) or _caller_bumps(name):
            continue
        missing.append(label)
    assert missing == [], "writers without generation bump: " + ", ".join(missing)
