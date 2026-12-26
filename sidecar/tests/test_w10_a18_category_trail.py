"""W10 A18 (book B-001): a category change is written to the admin trail, before the change.

Adding sites to a category and clearing a category each write one trail entry on the same chained trail
as rules (``admin_audit_chain``): a ``started`` row before the category store is touched and a
``completed`` row after, the contract of ``test_audit_writes_inventory.py``. The row names the category,
the number of sites and at most five of them. ``/sync`` rebuilds the gateway snapshot and is not an
admin change: no row. A request the role gate refuses writes nothing; when the trail cannot be written
the change is not made (503).
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbac
from sidecar.app.auth import Identity
from sidecar.app.categories import service as category_service
from sidecar.app.routes import categories as categories_routes
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta

SOURCE = "203.0.113.9"
EDITOR = Identity(tenant_id="global", user_id="it-karim", claims={}, roles=["policy_editor"])
AUDITOR = Identity(tenant_id="global", user_id="ana-audit", claims={}, roles=["auditor"])
# Seven entries, two of them the same site written another way: six sites.
SITES = [
    "bet365.com",
    "https://PokerStars.com/lobby",
    "unibet.com",
    ".betway.com",
    "888casino.com",
    "williamhill.com",
    "BET365.COM",
]
SIX = sorted({"bet365.com", "pokerstars.com", "unibet.com", "betway.com", "888casino.com", "williamhill.com"})


def _request() -> Request:
    return Request({"type": "http", "headers": [], "client": (SOURCE, 50123)})


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch) -> MemColl:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    return coll


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    rds = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(category_service, "get_active_lic_id", AsyncMock(return_value="lic-test"))
    monkeypatch.setattr(category_service, "_write_category_domains_disk", lambda *_a, **_k: None)
    monkeypatch.setattr("sidecar.app.policy.cache_invalidation.invalidate_domain_cache_pattern", AsyncMock())
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", False)
    return rds


def _rows_seen_by(monkeypatch: pytest.MonkeyPatch, name: str, trail: MemColl) -> list[int]:
    """Wrap one store function and note how many trail rows exist when it is called."""
    seen: list[int] = []
    real = getattr(category_service, name)

    async def spy(*a, **k):
        seen.append(len(trail.rows))
        return await real(*a, **k)

    monkeypatch.setattr(category_service, name, spy)
    return seen


@pytest.mark.asyncio
async def test_adding_sites_writes_one_trail_entry_before_the_change(trail, store, monkeypatch) -> None:
    seen = _rows_seen_by(monkeypatch, "add_domains_to_category", trail)
    out = await categories_routes.add_category_domains(
        cat_id="Gambling",
        body=categories_routes.CategoryDomainsBody(domains=SITES),
        request=_request(),
        principal=EDITOR,
    )

    assert out["added"] == 6
    assert seen == [1], "the started row must exist before the category store is touched"
    assert [r["action"] for r in trail.rows] == ["category_domains_add", "category_domains_add"]
    assert [r["details"]["state"] for r in trail.rows] == ["started", "completed"]
    for row in trail.rows:
        assert row["user_id"] == "it-karim"
        assert row["tenant_id"] == "global"
        assert row["details"]["source_ip"] == SOURCE
        assert row["details"]["category"] == "gambling"
        assert row["details"]["domain_count"] == 6
        assert row["details"]["domains_sample"] == SIX[:5]
    assert sorted(await category_service.list_category_domains("global", "gambling")) == SIX


@pytest.mark.asyncio
async def test_clearing_a_category_writes_one_trail_entry_before_the_change(trail, store, monkeypatch) -> None:
    await category_service.add_domains_to_category("global", "gambling", SITES)
    assert trail.rows == []
    seen = _rows_seen_by(monkeypatch, "clear_category", trail)

    out = await categories_routes.clear_category(cat_id="gambling", request=_request(), principal=EDITOR)

    assert out["removed_domains"] == 6
    assert seen == [1], "the started row must exist before the category is cleared"
    assert [r["action"] for r in trail.rows] == ["category_clear", "category_clear"]
    assert [r["details"]["state"] for r in trail.rows] == ["started", "completed"]
    for row in trail.rows:
        assert row["user_id"] == "it-karim"
        assert row["details"]["category"] == "gambling"
        assert row["details"]["domain_count"] == 6
        assert row["details"]["domains_sample"] == SIX[:5]
    assert await category_service.list_categories("global") == []


@pytest.mark.asyncio
async def test_sync_is_not_an_admin_change(trail, store, monkeypatch) -> None:
    monkeypatch.setattr(categories_routes, "build_edge_policy_snapshot", AsyncMock(return_value={"version": 3}))
    out = await categories_routes.sync_categories_to_snapshot(principal=EDITOR)
    assert out["snapshot"] == {"version": 3}
    assert trail.rows == []


@pytest.mark.asyncio
@pytest.mark.parametrize("call", ["add", "clear"])
async def test_trail_down_refuses_the_change(call, trail, store, monkeypatch) -> None:
    await category_service.add_domains_to_category("global", "social_media", ["x.com"])
    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", AsyncMock(side_effect=RuntimeError("trail down")))
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        if call == "add":
            await categories_routes.add_category_domains(
                cat_id="gambling",
                body=categories_routes.CategoryDomainsBody(domains=["bet365.com"]),
                request=_request(),
                principal=EDITOR,
            )
        else:
            await categories_routes.clear_category(cat_id="social_media", request=_request(), principal=EDITOR)
    assert exc.value.status_code == 503
    # Nothing changed: social_media is still there, gambling was never created.
    assert [c["id"] for c in await category_service.list_categories("global")] == ["social_media"]


@pytest.fixture
def auditor_client(monkeypatch: pytest.MonkeyPatch, trail, store) -> TestClient:
    app = FastAPI()
    app.include_router(categories_routes.router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: AUDITOR
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("POST", "/admin/categories/gambling/domains", {"domains": ["bet365.com"]}),
        ("DELETE", "/admin/categories/gambling", None),
    ],
)
def test_a_refused_request_writes_no_row(auditor_client: TestClient, trail: MemColl, method, path, body) -> None:
    resp = auditor_client.request(method, path, json=body)
    assert resp.status_code == 403, resp.text
    assert trail.rows == []
