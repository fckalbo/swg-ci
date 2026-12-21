"""Broken-hunt P2 console (reports/broken-hunt-2026-12-21/console.md C-02, C-03, C-04, C-06 / AG-06).

Each test drives the sidecar side of a console contract that was broken on a9e65f52:

- C-02: ``GET /admin/categories`` sends ``domain_count`` (the console now reads that name) and a
  category turns off and back on.
- C-03: global search links open Activity with ``?q=`` (the only parameter Activity reads), encoded.
- C-04: Network › Name servers shows the resolvers the gateways really use (the host-rendered
  ``proxy-dns.json``), is read-only, and the never-read Redis list is gone.
- C-06 / AG-06: the Computers list pages on the server, counts and searches over every PC, not the
  first 100 by heartbeat.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import HTTPException

from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.tests.conftest import FakeRedis

ADMIN = Identity(tenant_id="global", user_id="karim", claims={}, roles=["admin"])


# --------------------------------------------------------------------------- C-02 categories


@pytest.fixture
def category_redis(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    from sidecar.app.categories import service

    rds = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(service, "get_active_lic_id", AsyncMock(return_value="lic-test"))
    monkeypatch.setattr(service, "_write_category_domains_disk", lambda *_a, **_k: None)
    monkeypatch.setattr(
        "sidecar.app.policy.cache_invalidation.invalidate_domain_cache_pattern", AsyncMock()
    )
    return rds


@pytest.mark.asyncio
async def test_categories_list_sends_domain_count_the_console_reads(category_redis: FakeRedis) -> None:
    """One name on both sides: the API row carries ``domain_count`` (int), never a ``domains`` array."""
    from sidecar.app.categories import service

    await service.add_domains_to_category("global", "gambling", ["bet365.com", "pokerstars.com"])
    rows = await service.list_categories("global")
    assert rows == [{"id": "gambling", "name": "Gambling", "domain_count": 2}]
    assert "domains" not in rows[0]


@pytest.mark.asyncio
async def test_category_turns_off_and_back_on(category_redis: FakeRedis) -> None:
    from sidecar.app.categories import service

    await service.add_domains_to_category("global", "social_media", ["facebook.com", "x.com"])
    assert [r["id"] for r in await service.list_categories("global")] == ["social_media"]
    assert await service.clear_category("global", "social_media") == {"category": "social_media", "removed_domains": 2}
    assert await service.list_categories("global") == []
    await service.add_domains_to_category("global", "social_media", ["facebook.com"])
    assert await service.list_categories("global") == [
        {"id": "social_media", "name": "Social Media", "domain_count": 1}
    ]


# --------------------------------------------------------------------------- C-03 search links


class _Cursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = list(docs)

    def sort(self, *_a, **_k) -> "_Cursor":
        return self

    def limit(self, n: int) -> "_Cursor":
        self._docs = self._docs[:n]
        return self

    def __aiter__(self):
        async def _gen():
            for d in self._docs:
                yield d

        return _gen()


class _Coll:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.docs = docs

    def find(self, *_a, **_k) -> _Cursor:
        return _Cursor(self.docs)


def _activity_q(href: str) -> str:
    parts = urlsplit(href)
    assert parts.path == "/activity", href
    qs = parse_qs(parts.query)
    assert "search" not in qs, f"Activity reads ?q=, not ?search= ({href})"
    assert list(qs) == ["q"], href
    return qs["q"][0]


@pytest.mark.asyncio
async def test_search_person_link_opens_activity_with_q(monkeypatch: pytest.MonkeyPatch) -> None:
    import re

    from sidecar.app import search_api

    monkeypatch.setattr(database_mod, "admin_users_collection", _Coll([{"username": "nadia&co #1"}]), raising=False)
    out = await search_api._people_results("nadia", re.compile("nadia", re.I), "global")
    assert _activity_q(out[0]["href"]) == "nadia&co #1"


@pytest.mark.asyncio
async def test_search_activity_link_opens_activity_with_q(monkeypatch: pytest.MonkeyPatch) -> None:
    import re

    from sidecar.app import search_api

    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        _Coll([{"user_id": "nadia@corp.example", "client_ip": "10.1.2.3", "verdict": "block", "reason": "x"}]),
    )
    out = await search_api._ip_activity_results("nadia", re.compile("nadia", re.I), "global", {"admin"})
    assert _activity_q(out[0]["href"]) == "nadia@corp.example"


@pytest.mark.asyncio
async def test_search_pc_without_device_id_opens_activity_with_q(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fleet(monkeypatch, [{"hostname": "PC 7/a", "status": "active", "last_heartbeat": NOW}])
    body = await _global_search(monkeypatch, "PC 7")
    assert _activity_q(_pcs(body)[0]["href"]) == "PC 7/a"


# --------------------------------------------------------------------------- C-04 name servers


def _write_guard(path: Path, resolvers: list[dict[str, Any]], source: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "resolvers": resolvers,
                "resolver_source": source,
                "appliance_addresses": ["10.20.0.5"],
                "intranet_allowlist": [],
            }
        ),
        encoding="utf-8",
    )
    return path


@pytest.mark.asyncio
async def test_name_servers_shows_the_resolvers_in_force_not_a_redis_list(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from sidecar.app import admin_network_dns as dns_mod

    rds = FakeRedis()
    rds.kv["swg:dns_resolvers"] = json.dumps(["8.8.8.8", "1.1.1.1"])  # the old, never-read list
    monkeypatch.setattr(database_mod, "redis_client", rds)
    guard = _write_guard(
        tmp_path / "dynamic" / "proxy-dns.json",
        [{"address": "10.9.8.7", "port": 53}, {"address": "10.9.8.8", "port": 5353}],
        "/run/systemd/resolve/resolv.conf",
    )
    monkeypatch.setattr(dns_mod, "GUARD_FILE", guard, raising=False)
    body = await dns_mod.dns_resolvers_get(principal=ADMIN)
    assert body["resolvers"] == ["10.9.8.7", "10.9.8.8:5353"]
    assert body["source"] == "/run/systemd/resolve/resolv.conf"
    assert body["read_only"] is True
    assert "SWG_PROXY_DNS_RESOLVERS" in body["change_how"]
    assert "8.8.8.8" not in json.dumps(body)


@pytest.mark.asyncio
async def test_name_servers_missing_guard_is_an_error_not_a_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from sidecar.app import admin_network_dns as dns_mod

    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(dns_mod, "GUARD_FILE", tmp_path / "absent" / "proxy-dns.json", raising=False)
    with pytest.raises(HTTPException) as exc:
        await dns_mod.dns_resolvers_get(principal=ADMIN)
    assert exc.value.status_code == 503


def test_name_servers_cannot_be_saved_from_the_console() -> None:
    """Nothing reads a console-saved list, so there is no PUT and no Redis seed of 8.8.8.8."""
    from sidecar.app import admin_network_dns as dns_mod

    methods = {
        m
        for r in dns_mod.router.routes
        if getattr(r, "path", "") == "/admin/network/dns"
        for m in (getattr(r, "methods", None) or set())
    }
    assert "GET" in methods
    assert "PUT" not in methods
    assert not hasattr(dns_mod, "ensure_bootstrap_dns_resolvers")
    assert not hasattr(dns_mod, "DEFAULT_DNS_RESOLVERS")
    main_src = (Path(__file__).resolve().parents[1] / "app" / "main.py").read_text(encoding="utf-8")
    assert "ensure_bootstrap_dns_resolvers" not in main_src


@pytest.mark.asyncio
async def test_name_server_test_uses_the_resolvers_in_force(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import dns.resolver

    from sidecar.app import admin_network_dns as dns_mod
    from sidecar.app.models import DnsVerifyRequest

    rds = FakeRedis()
    rds.kv["swg:dns_resolvers"] = json.dumps(["8.8.8.8"])
    monkeypatch.setattr(database_mod, "redis_client", rds)
    guard = _write_guard(
        tmp_path / "dynamic" / "proxy-dns.json",
        [{"address": "10.9.8.7", "port": 53}, {"address": "10.9.8.8", "port": 5353}],
        "SWG_PROXY_DNS_RESOLVERS (/opt/amastan/.env)",
    )
    monkeypatch.setattr(dns_mod, "GUARD_FILE", guard, raising=False)
    seen: dict[str, Any] = {}

    def _resolve(self, host, rdtype):
        seen["nameservers"] = [(getattr(x, "address", str(x)), getattr(x, "port", 53)) for x in self.nameservers]
        seen["host"] = host
        return ["93.184.216.34"]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", _resolve)
    out = await dns_mod.dns_verify(DnsVerifyRequest(hostname="example.com"), principal=ADMIN)
    assert out["ok"] is True
    assert seen["nameservers"] == [("10.9.8.7", 53), ("10.9.8.8", 5353)]


# --------------------------------------------------------------------------- C-06 computers


NOW = datetime.now(timezone.utc)


def _fleet(n_recent: int = 100, n_silent: int = 50) -> list[dict[str, Any]]:
    """150 live PCs: the 50 silent ones (heartbeat 5+ days ago) sort after the 100 recent ones."""
    docs: list[dict[str, Any]] = []
    for i in range(1, n_recent + n_silent + 1):
        silent = i > n_recent
        hb = NOW - (timedelta(days=5, minutes=i) if silent else timedelta(minutes=i))
        docs.append(
            {
                "device_id": f"dev-{i:03d}",
                "hostname": f"PC-{i:03d}",
                "tenant_id": "global",
                "status": "active",
                "last_heartbeat": hb,
                "telemetry": {"proxy_ok": True, "ca_ok": True},
                "desired_state_ack": {"proxy_ok": True},
            }
        )
    return docs


def _install_fleet(monkeypatch: pytest.MonkeyPatch, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fake pilot store (Mongo order: last heartbeat first; honours skip/limit) and serializer deps."""
    from sidecar.app.pilot import admin_routes, store

    async def _list(*, tenant_id: str, skip: int = 0, limit: int = 100, status: str = "all"):
        rows = [dict(d) for d in docs if status in ("live", "all")]
        rows.sort(key=lambda d: d["last_heartbeat"], reverse=True)
        return rows[skip : skip + limit]

    ctx = SimpleNamespace(
        payload=SimpleNamespace(max_endpoints=500),
        status=SimpleNamespace(value="valid"),
        is_valid=True,
        message="",
    )
    monkeypatch.setattr(store, "list_endpoints", _list)
    monkeypatch.setattr(store, "count_active_endpoints", AsyncMock(return_value=len(docs)))
    monkeypatch.setattr(admin_routes, "resolve_license_context", AsyncMock(return_value=ctx))
    monkeypatch.setattr(admin_routes, "_ad_names_by_host", AsyncMock(return_value={}))
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "", "ca_cert_pem": ""}
    )
    return docs


@pytest.fixture
def fleet(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    return _install_fleet(monkeypatch, _fleet())


async def _list_endpoints(**kw: Any) -> dict[str, Any]:
    from sidecar.app.pilot import admin_routes

    args: dict[str, Any] = {
        "skip": 0,
        "limit": 100,
        "status": "live",
        "q": "",
        "health": "",
        "order": "heartbeat",
        "principal": ADMIN,
    }
    args.update(kw)
    return await admin_routes.list_endpoints(**args)


@pytest.mark.asyncio
async def test_computers_counts_cover_every_pc_not_the_first_100(fleet) -> None:
    body = await _list_endpoints(limit=50)
    assert len(body["items"]) == 50
    assert body["total"] == 150
    assert body["status_total"] == 150
    health = body["health"]
    assert health["total"] == 150
    assert health["silent"] == 50
    assert health["onPath"] == 100
    assert health["offPath"] == 0
    assert health["samples"]["silent"][:2] == ["PC-101", "PC-102"]


@pytest.mark.asyncio
async def test_computers_pages_past_the_first_100(fleet) -> None:
    body = await _list_endpoints(skip=100, limit=50)
    assert [r["hostname"] for r in body["items"]] == [f"PC-{i:03d}" for i in range(101, 151)]
    assert body["total"] == 150
    assert body["skip"] == 100
    assert body["limit"] == 50


@pytest.mark.asyncio
async def test_computers_search_finds_pc_141_on_the_server(fleet) -> None:
    body = await _list_endpoints(q="pc-141", limit=10)
    assert [r["hostname"] for r in body["items"]] == ["PC-141"]
    assert body["total"] == 1
    assert body["status_total"] == 150
    assert body["health"]["silent"] == 50  # tiles stay whole-fleet while a search is typed


@pytest.mark.asyncio
async def test_computers_silent_filter_and_problems_first_on_the_server(fleet) -> None:
    body = await _list_endpoints(health="silent", limit=10)
    assert body["total"] == 50
    assert len(body["items"]) == 10
    assert all(r["path_status"] == "silent" for r in body["items"])

    first = await _list_endpoints(order="problems", limit=50)
    assert all(r["path_status"] == "silent" for r in first["items"])


@pytest.mark.asyncio
async def test_computers_unknown_health_filter_is_refused(fleet) -> None:
    with pytest.raises(HTTPException) as exc:
        await _list_endpoints(health="green")
    assert exc.value.status_code == 400


# --------------------------------------------------------------------------- Round 2: global search PCs


HELPDESK = Identity(tenant_id="global", user_id="hana", claims={}, roles=["helpdesk"])


async def _global_search(monkeypatch: pytest.MonkeyPatch, q: str) -> dict[str, Any]:
    """GET /api/search as helpdesk (people / PCs / activity only); no people or activity rows."""
    from sidecar.app import search_api

    monkeypatch.setattr(database_mod, "admin_users_collection", _Coll([]), raising=False)
    monkeypatch.setattr(database_mod, "mongo_collection", _Coll([]))
    return await search_api.global_search(q=q, principal=HELPDESK)


def _pcs(body: dict[str, Any]) -> list[dict[str, Any]]:
    return next(g["items"] for g in body["groups"] if g["id"] == "pcs")


def _fleet_past_200() -> list[dict[str, Any]]:
    """The 150-PC fixture plus PCs 151-210, older still: PC-205 sorts past the first 200."""
    docs = _fleet()
    for i in range(151, 211):
        docs.append(
            {
                "device_id": f"dev-{i:03d}",
                "hostname": f"PC-{i:03d}",
                "tenant_id": "global",
                "status": "active",
                "last_heartbeat": NOW - timedelta(days=10, minutes=i),
                "telemetry": {"proxy_ok": True, "ca_ok": True},
            }
        )
    return docs


@pytest.mark.asyncio
async def test_global_search_finds_pc_141_of_the_150_pc_fleet(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fleet(monkeypatch, _fleet())
    pcs = _pcs(await _global_search(monkeypatch, "pc-141"))
    assert [p["value"] for p in pcs] == ["PC-141"]
    assert pcs[0]["href"] == "/computers/dev-141"


@pytest.mark.asyncio
async def test_global_search_finds_a_pc_past_the_first_200(monkeypatch: pytest.MonkeyPatch) -> None:
    """Base scanned only the 200 most recent heartbeats (search_api ``limit=200``)."""
    _install_fleet(monkeypatch, _fleet_past_200())
    pcs = _pcs(await _global_search(monkeypatch, "pc-205"))
    assert [p["value"] for p in pcs] == ["PC-205"]
    assert pcs[0]["href"] == "/computers/dev-205"


@pytest.mark.asyncio
async def test_global_search_pcs_use_the_computers_endpoint_search(monkeypatch: pytest.MonkeyPatch) -> None:
    """One search for PCs: the same matcher as GET /admin/endpoints?q= (AD name, user, UPN, IPs too)."""
    _install_fleet(
        monkeypatch,
        [
            {
                "device_id": "dev-x",
                "hostname": "WS-0001",
                "status": "active",
                "last_heartbeat": NOW,
                "upn": "nadia@corp.example",
            }
        ],
    )
    pcs = _pcs(await _global_search(monkeypatch, "nadia@corp"))
    assert [p["value"] for p in pcs] == ["WS-0001"]



# --------------------------------------------------------------------------- round 3 (review R2, R3, R5)


def test_computers_page_size_is_capped_at_500_by_the_api(fleet) -> None:
    """R2: ``limit`` above the 500 cap is refused (422), not silently served; 500 still works."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from sidecar.app import admin_identity
    from sidecar.app.pilot import admin_routes

    app = FastAPI()
    app.include_router(admin_routes.router)

    async def _admin() -> Identity:
        return ADMIN

    app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    with TestClient(app) as client:
        too_big = client.get("/admin/endpoints", params={"limit": 501})
        biggest = client.get("/admin/endpoints", params={"limit": 500})
    assert too_big.status_code == 422, too_big.text
    assert biggest.status_code == 200, biggest.text
    assert len(biggest.json()["items"]) == 150


def _assert_dns_read_only(spec: dict[str, Any], source: str) -> None:
    dns_ops = spec["paths"].get("/admin/network/dns", {})
    assert "get" in dns_ops, f"{source}: GET /admin/network/dns is not documented"
    assert "put" not in dns_ops, f"{source}: still documents PUT /admin/network/dns"
    assert "DnsResolversPutRequest" not in spec.get("components", {}).get("schemas", {}), source


def test_openapi_snapshot_no_longer_documents_a_dns_write() -> None:
    """R3: the API schema must not advertise PUT /admin/network/dns (the API is read-only).

    The schema is built from the sidecar app itself, so the check runs wherever the sidecar
    does (docs/ is not published with it). When the docs/api/openapi.json snapshot is present,
    it must say the same thing."""
    from sidecar.app.main import app

    _assert_dns_read_only(app.openapi(), "app.openapi()")

    snapshot = Path(__file__).resolve().parents[2] / "docs/api/openapi.json"
    if snapshot.is_file():
        _assert_dns_read_only(json.loads(snapshot.read_text("utf-8")), str(snapshot))


def _role(*roles: str) -> Identity:
    return Identity(tenant_id="global", user_id="u-" + "-".join(roles), claims={}, roles=list(roles))


async def _global_search_as(monkeypatch: pytest.MonkeyPatch, principal: Identity, q: str) -> dict[str, Any]:
    from sidecar.app import search_api

    monkeypatch.setattr(database_mod, "admin_users_collection", _Coll([]), raising=False)
    monkeypatch.setattr(database_mod, "mongo_collection", _Coll([]))
    monkeypatch.setattr(database_mod, "admin_audit_collection", _Coll([]), raising=False)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    return await search_api.global_search(q=q, principal=principal)


@pytest.mark.asyncio
@pytest.mark.parametrize("roles", [("policy_editor",), ("soc_analyst",)], ids=["policy_editor", "soc_analyst"])
async def test_global_search_shows_no_pcs_to_roles_that_cannot_list_computers(
    monkeypatch: pytest.MonkeyPatch, roles: tuple[str, ...]
) -> None:
    """R5: search_read is wider than endpoint_reader; PCs follow the Computers list rule."""
    from sidecar.app.pilot import admin_routes
    from sidecar.app.rbac import principal_has_required_role

    principal = _role(*roles)
    assert principal_has_required_role(principal, "search_read")
    assert not principal_has_required_role(principal, "endpoint_reader")
    _install_fleet(monkeypatch, _fleet())
    lookup = AsyncMock(wraps=admin_routes.query_endpoints)
    monkeypatch.setattr(admin_routes, "query_endpoints", lookup)

    body = await _global_search_as(monkeypatch, principal, "pc-141")
    assert _pcs(body) == []
    assert lookup.await_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "roles", [("admin",), ("auditor",), ("helpdesk",)], ids=["admin", "auditor", "helpdesk"]
)
async def test_global_search_still_shows_pcs_to_roles_that_can_list_computers(
    monkeypatch: pytest.MonkeyPatch, roles: tuple[str, ...]
) -> None:
    from sidecar.app.rbac import principal_has_required_role

    principal = _role(*roles)
    assert principal_has_required_role(principal, "endpoint_reader")
    _install_fleet(monkeypatch, _fleet())
    body = await _global_search_as(monkeypatch, principal, "pc-141")
    assert [p["value"] for p in _pcs(body)] == ["PC-141"]


# --------------------------------------------------------------------------- round 4 (review2 §4)
# Global search must never show a row the caller could not get from the matching list API:
# Policies <- GET /admin/whitelist, /admin/blocklist, /admin/overrides (require_role("auditor")),
# Audit <- GET /admin/audit (require_role("audit_reader")),
# Scripts <- GET /admin/scripts/registry (require_role("superadmin")).


async def _seeded_search_as(monkeypatch: pytest.MonkeyPatch, principal: Identity, q: str) -> dict[str, Any]:
    """GET /api/search with one allow, one block, one override and one audit row seeded."""
    from sidecar.app import search_api
    from sidecar.app.auth import get_tenant_key

    rds = FakeRedis()
    rds.sets[get_tenant_key("swg:whitelist", tenant_id="global")] = {"probe-allow.example"}
    rds.sets[get_tenant_key("swg:blocklist", tenant_id="global")] = {"probe-block.example"}
    rds.hashes[get_tenant_key("swg:overrides", tenant_id="global")] = {"probe-ovr.example": "block"}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "admin_users_collection", _Coll([]), raising=False)
    monkeypatch.setattr(database_mod, "mongo_collection", _Coll([]))
    audit = _Coll([{"seq": 7, "action": "probe.edit", "user_id": "karim", "details": {"domain": "probe-allow.example"}}])
    monkeypatch.setattr(database_mod, "admin_audit_collection", audit, raising=False)
    return await search_api.global_search(q=q, principal=principal)


def _group(body: dict[str, Any], gid: str) -> list[dict[str, Any]]:
    return next(g["items"] for g in body["groups"] if g["id"] == gid)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("roles", "allowed"),
    [(("soc_analyst",), False), (("policy_editor",), True), (("auditor",), True), (("admin",), True)],
    ids=["soc_analyst", "policy_editor", "auditor", "admin"],
)
async def test_global_search_policies_follow_the_policy_list_role(
    monkeypatch: pytest.MonkeyPatch, roles: tuple[str, ...], allowed: bool
) -> None:
    """Allow/block lists and overrides list under require_role("auditor"); soc_analyst fails it."""
    from sidecar.app.rbac import principal_has_required_role

    principal = _role(*roles)
    assert principal_has_required_role(principal, "search_read")
    assert principal_has_required_role(principal, "auditor") is allowed
    policies = _group(await _seeded_search_as(monkeypatch, principal, "probe"), "policies")
    if allowed:
        assert sorted(p["kind"] for p in policies) == ["blocklist", "override", "whitelist"]
    else:
        assert policies == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("roles", "allowed"),
    [(("soc_analyst",), False), (("policy_editor",), False), (("auditor",), True), (("admin",), True)],
    ids=["soc_analyst", "policy_editor", "auditor", "admin"],
)
async def test_global_search_audit_follows_the_audit_list_role(
    monkeypatch: pytest.MonkeyPatch, roles: tuple[str, ...], allowed: bool
) -> None:
    """GET /admin/audit is require_role("audit_reader"): admin | superadmin | auditor only."""
    from sidecar.app.rbac import principal_has_required_role

    principal = _role(*roles)
    assert principal_has_required_role(principal, "search_read")
    assert principal_has_required_role(principal, "audit_reader") is allowed
    audit = _group(await _seeded_search_as(monkeypatch, principal, "probe"), "audit")
    if allowed:
        assert [a["seq"] for a in audit] == [7]
    else:
        assert audit == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("roles", "allowed"),
    [
        (("admin",), False),
        (("auditor",), False),
        (("policy_editor",), False),
        (("soc_analyst",), False),
        (("superadmin",), True),
    ],
    ids=["admin", "auditor", "policy_editor", "soc_analyst", "superadmin"],
)
async def test_global_search_scripts_follow_the_scripts_list_role(
    monkeypatch: pytest.MonkeyPatch, roles: tuple[str, ...], allowed: bool
) -> None:
    """GET /admin/scripts/registry is require_role("superadmin")."""
    from sidecar.app.rbac import principal_has_required_role

    principal = _role(*roles)
    assert principal_has_required_role(principal, "search_read")
    assert principal_has_required_role(principal, "superadmin") is allowed
    scripts = _group(await _seeded_search_as(monkeypatch, principal, "jwt"), "scripts")
    if allowed:
        assert "generate_jwt" in [s["name"] for s in scripts]
    else:
        assert scripts == []


# --------------------------------------------------------------------------- round 5 (CTO ruling on review2 P3)
# People rows come only from console accounts (admin_users_collection); GET /admin/users is
# require_role("admin"), so People follows that gate too. Activity identities stay in "activity".


class _CountingColl(_Coll):
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        super().__init__(docs)
        self.finds = 0

    def find(self, *_a, **_k) -> _Cursor:
        self.finds += 1
        return super().find(*_a, **_k)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("roles", "allowed"),
    [
        (("auditor",), False),
        (("policy_editor",), False),
        (("soc_analyst",), False),
        (("helpdesk",), False),
        (("admin",), True),
    ],
    ids=["auditor", "policy_editor", "soc_analyst", "helpdesk", "admin"],
)
async def test_global_search_people_follow_the_users_list_role(
    monkeypatch: pytest.MonkeyPatch, roles: tuple[str, ...], allowed: bool
) -> None:
    """Console accounts list under require_role("admin"); no other search_read role sees them."""
    from sidecar.app import search_api
    from sidecar.app.rbac import principal_has_required_role

    principal = _role(*roles)
    assert principal_has_required_role(principal, "search_read")
    assert principal_has_required_role(principal, "admin") is allowed
    _install_fleet(monkeypatch, _fleet())
    accounts = _CountingColl([{"username": "nadia.admin", "email": "nadia@corp.example"}])
    monkeypatch.setattr(database_mod, "admin_users_collection", accounts, raising=False)
    monkeypatch.setattr(database_mod, "mongo_collection", _Coll([]))
    monkeypatch.setattr(database_mod, "admin_audit_collection", _Coll([]), raising=False)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())

    body = await search_api.global_search(q="nadia", principal=principal)
    people = _group(body, "people")
    if allowed:
        assert [p["value"] for p in people] == ["nadia.admin"]
    else:
        assert people == []
        assert accounts.finds == 0
