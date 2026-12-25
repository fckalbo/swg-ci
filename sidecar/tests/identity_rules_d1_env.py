"""W11 s4 round 2b: the D1 test environment on top of ``identity_rules_env.api``.

- the inbox is W8's in-memory Mongo (``test_w8c_bell.MiniDB``) behind ``database.mongo_collection``;
- the person's groups come from the reader in the seam (``person_groups``): the app start installs the member-index
  adapter (W11 M6); a test installs its own with ``env.groups(reader)``;
- the everyone layer: ``policy.repository.is_whitelisted`` and ``get_override`` are replaced by fakes reading
  ``env.listed`` / ``env.overrides`` (``CIRCUIT_OPEN`` when ``env.wl_down`` / ``env.ov_down``); the admin-made
  marks are conftest's ``FakeRedis`` set ``tenant:<t>:swg:whitelist:manual`` (``env.manual(host)``).
"""

from __future__ import annotations

import asyncio
import importlib
from types import SimpleNamespace
from typing import Any, Iterator
from urllib.parse import urlparse

import pytest
from prometheus_client import REGISTRY

from sidecar.app import database as database_mod
from sidecar.tests.identity_rules_env import (  # noqa: F401 - api is a fixture
    BASE,
    GROUP,
    PERSON,
    api,
    body,
    category,
    host,
    stored_row,
)
from sidecar.tests.test_w8c_bell import MiniColl, MiniDB

GROUP_B = "9a1b2c3d-0000-4000-8000-00000000000b"
GROUP_C = "9a1b2c3d-0000-4000-8000-00000000000c"
FINANCE = (GROUP, "Finance")
SALES = (GROUP_B, "Sales")


def d1():
    return importlib.import_module("sidecar.app.identity.more_than_group")


def seam():
    return importlib.import_module("sidecar.app.identity.person_groups")


def readable(groups: list[tuple[str, str]] = (FINANCE,), allow: list[str] | None = None, name: str | None = None):
    """A reader that answers the person's groups (``allow`` defaults to every group)."""
    pg = seam()
    allow_ids = [g[0] for g in groups] if allow is None else allow

    async def reader(_tenant: str, _guid: str):
        return pg.PersonGroups(
            readable=True, reason="ok", person_name=name, groups=tuple(groups), allow_groups=frozenset(allow_ids)
        )

    return reader


def counter(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels or None) or 0.0


class _Requests(MiniColl):
    """``database.mongo_collection`` (the requests collection) whose ``.database`` is the in-memory Mongo."""

    def __init__(self, mdb: MiniDB) -> None:
        super().__init__("requests")
        self.database = mdb


@pytest.fixture
def env(api, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    from sidecar.app.notifications import bell
    from sidecar.app.policy import repository

    try:
        from sidecar.circuit_breaker import CIRCUIT_OPEN
    except ImportError:  # pragma: no cover
        from circuit_breaker import CIRCUIT_OPEN

    mdb = MiniDB()
    monkeypatch.setattr(database_mod, "mongo_collection", _Requests(mdb))
    bell.clear_cache()
    pg = seam()
    monkeypatch.setattr(pg, "_reader", pg._reader)  # restored after the test, whatever it installs
    api.mdb = mdb
    api.inbox = mdb["notifications_inbox"]
    api.listed: set[str] = set()
    api.overrides: dict[str, str] = {}
    api.wl_down = False
    api.ov_down = False
    api.wl_calls: list[str] = []
    api.ov_calls: list[str] = []

    async def is_whitelisted(url: str, *, tenant_id: str | None = None):
        api.wl_calls.append(url)
        if api.wl_down:
            return CIRCUIT_OPEN
        return urlparse(url).hostname in api.listed

    async def get_override(url: str, *, tenant_id: str | None = None):
        api.ov_calls.append(url)
        if api.ov_down:
            return CIRCUIT_OPEN
        return api.overrides.get(urlparse(url).hostname)

    monkeypatch.setattr(repository, "is_whitelisted", is_whitelisted)
    monkeypatch.setattr(repository, "get_override", get_override)

    def manual(name: str, tenant: str = "global") -> None:
        api.redis.sets.setdefault(f"tenant:{tenant}:swg:whitelist:manual", set()).add(name)

    def groups(reader=None) -> None:
        pg.set_reader(reader)

    def item(rule_id: str) -> dict[str, Any] | None:
        return api.inbox.by_id(f"rules.more_than_group:{rule_id}")

    def exc(rule_id: str) -> dict[str, Any] | None:
        return api.mongo.exceptions.docs.get(rule_id)

    def create(**kw: Any):
        kw.setdefault("verdict", "allow")
        return api.client.post(BASE, json=body(**kw))

    def sweep(now_ms: int | None = None) -> dict:
        return asyncio.run(d1().sweep_once(now_ms=now_ms))

    def trail(action: str, state: str) -> list[dict[str, Any]]:
        return [r["details"] for r in api.trail.rows if r["action"] == action and r["details"]["state"] == state]

    api.manual, api.groups, api.item, api.exc, api.create = manual, groups, item, exc, create
    api.sweep, api.trail_rows = sweep, trail
    yield api
