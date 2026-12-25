"""W11 s4: the app wired to ``identity_rules_fakes`` for the route tests (no Mongo, no Redis server).

The console principal is set by overriding ``get_admin_identity`` (the gate under ``rbac.require_role``), so
the role check itself stays real; the token and session paths are in ``test_w11_s04_identity_rules_roles``.
The trail guard is real; only its row writer is the spy. The Redis double is conftest's ``FakeRedis``;
``DownRedis`` answers every read the floor and the category list make with a connection error.

Round 2b: the D1 exception store is bound too. A write outside a transaction fails the test, except the one the
D1 projection makes after the commit (``identity_rule_exceptions`` ``update_one``: its pending mark).

W11 M6 (the rev floor): the rule counter takes ``max(rev + 1, now in ms)``; the fixture sets its clock
(``rules._rev_clock_ms``) to a :class:`RevClock` at 0, where the floor is plain +1, so each exact rev the s4 tests
pin stays exact. A test moves ``api.clock.now`` to put the clock ahead of or behind the counter.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Iterator

import pytest
import redis.exceptions
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app.identity import rules as rules_mod
from sidecar.app.licensing.keys import category_block_key, category_index_key
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.identity_directory_env import group, load_directory
from sidecar.tests.identity_rules_fakes import FakeMongo, TrailSpy
from sidecar.tests.test_logs_api import _patch_lifespan_deps

BASE = "/api/v1/identity/rules"
PERSON = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
GROUP = "6b29fc40-ca47-1067-b31d-00dd010662da"
DAY_MS = 86_400_000
LIC = "open-core"
TRAIL_DOWN = "The admin trail is unavailable; this change was not made."


class RevClock:
    """The rule counter's clock for a test (W11 M6): ``now`` in ms. At 0, the default, the floor is plain +1."""

    def __init__(self, now: int = 0) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def set_rev_clock(monkeypatch: pytest.MonkeyPatch, now: int = 0) -> RevClock:
    clock = RevClock(now)
    monkeypatch.setattr(rules_mod, "_rev_clock_ms", clock, raising=False)
    return clock


class DownRedis(FakeRedis):
    """Redis that does not answer the reads behind the floor and the category list."""

    async def get(self, key: str):
        raise redis.exceptions.ConnectionError("redis down (test)")

    async def sismember(self, key: str, member: str):
        raise redis.exceptions.ConnectionError("redis down (test)")

    async def smembers(self, key: str):
        raise redis.exceptions.ConnectionError("redis down (test)")


def now_ms() -> int:
    return int(time.time() * 1000)


#: The API's time form (round 2a, shapes contract §c): UTC, millisecond precision, a literal Z.
ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")


def iso(ms: int) -> str:
    """Unix ms as the API writes it. Built here with datetime, not with the helper under test."""
    dt = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def iso_offset(ms: int, hours: int, minutes: int = 0) -> str:
    """The same instant written in another zone, e.g. ``...T17:30:00.000+05:30``."""
    zone = timezone(timedelta(hours=hours, minutes=minutes if hours >= 0 else -minutes))
    dt = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms)
    return dt.astimezone(zone).isoformat(timespec="milliseconds")


def body(**kw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "scope": "person",
        "subject": PERSON,
        "target": {"kind": "host", "value": "example.com"},
        "verdict": "block",
        "reason": "test rule",
    }
    out.update(kw)
    return out


def host(value: str, subdomains: bool = False) -> dict[str, Any]:
    return {"kind": "host", "value": value, "subdomains": subdomains}


def category(value: str) -> dict[str, Any]:
    return {"kind": "category", "value": value, "subdomains": False}


def threat_feed(redis: FakeRedis, name: str, *, attacker: bool = False) -> None:
    redis.kv[f"ioc:domain:attacker:{name}" if attacker else f"ioc:domain:{name}"] = "1"


def in_category(redis: FakeRedis, cid: str, name: str, tenant: str = "global") -> None:
    redis.sets.setdefault(category_block_key(cid, tenant_id=tenant, lic_id=LIC), set()).add(name)


def admin_category(redis: FakeRedis, cid: str, tenant: str = "global") -> None:
    redis.sets.setdefault(category_index_key(tenant_id=tenant, lic_id=LIC), set()).add(cid)


def stored_row(i: int, **kw: Any) -> dict[str, Any]:
    """A row as the routes store it, for seeding the fake directly."""
    doc: dict[str, Any] = {
        "_id": f"ir_{i:016x}",
        "tenant_id": "global",
        "scope": "person",
        "subject": PERSON,
        "target": host(f"s{i}.example", True),
        "verdict": "block",
        "status": "active",
        "source": "manual",
        "expires_at": None,
        "reason": "",
        "given_by": "seed",
        "asked_by": None,
        "created_at": 1,
        "updated_at": 1,
        "ended_by": None,
        "end_reason": None,
        "rev": 1,
    }
    doc.update(kw)
    return doc


def reset_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.circuit_breaker import circuit_breaker as cb

    # Redis errors below must not leave the shared breaker open for later tests.
    for attr in ("state", "failure_count", "last_failure_time", "open_until"):
        monkeypatch.setattr(cb, attr, getattr(cb, attr))


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    _patch_lifespan_deps(monkeypatch)
    reset_breaker(monkeypatch)
    events: list[tuple[str, ...]] = []
    mongo = FakeMongo(events)
    # raising=False: before slice 4 the handles do not exist; the routes then answer 404 and the tests fail.
    monkeypatch.setattr(database_mod, "identity_rules_collection", mongo.rules, raising=False)
    monkeypatch.setattr(database_mod, "identity_rules_rev_collection", mongo.revs, raising=False)
    monkeypatch.setattr(database_mod, "identity_rule_writes_collection", mongo.writes, raising=False)
    monkeypatch.setattr(database_mod, "identity_rule_exceptions_collection", mongo.exceptions, raising=False)
    trail = TrailSpy(events)
    monkeypatch.setattr(admin_audit_chain, "record_admin_change", trail.record)
    from sidecar.app.categories import service as category_service
    from sidecar.app.policy import brand_lookalike

    async def _lic() -> str:
        return LIC

    monkeypatch.setattr(category_service, "_resolve_lic_id", _lic)
    brand_lookalike.clear_brands_cache()
    redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    # W11 M6: a group rule must name a group the directory index maps to its objectGUID; the index holds GROUP.
    load_directory(monkeypatch, [group(GROUP, "Finance")])
    clock = set_rev_clock(monkeypatch)
    who = SimpleNamespace(roles=["policy_editor"], tenant="global", user="editor-1")

    async def _principal() -> Identity:
        return Identity(tenant_id=who.tenant, user_id=who.user, claims={}, roles=list(who.roles))

    app_main.app.dependency_overrides[get_admin_identity] = _principal
    try:
        with TestClient(app_main.app, raise_server_exceptions=False) as client:
            env = SimpleNamespace(
                client=client, mongo=mongo, trail=trail, events=events, who=who, redis=redis, clock=clock
            )

            def redis_down() -> None:
                down = DownRedis()
                monkeypatch.setattr(database_mod, "redis_client", down)
                env.redis = down

            env.redis_down = redis_down
            yield env
    finally:
        app_main.app.dependency_overrides.pop(get_admin_identity, None)
    outside = [w for w in mongo.outside_writes if w != ("identity_rule_exceptions", "update_one")]
    assert outside == [], f"a write outside a transaction: {outside}"
