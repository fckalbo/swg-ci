"""W4-H: ``helpdesk`` permission matrix.

One search for a person / PC / IP; Activity only when scoped by that search;
no export; re-enrol / repair that already exist; appeals assigned to them.
No policy, list, settings, user or key rights.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.rbac import principal_has_required_role
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_console_roles_includes_helpdesk() -> None:
    assert "helpdesk" in auth_mod.CONSOLE_ROLES


def test_helpdesk_matrix_gates() -> None:
    p = Identity(tenant_id="global", user_id="hd", claims={}, roles=["helpdesk"])
    assert principal_has_required_role(p, "helpdesk") is True
    assert principal_has_required_role(p, "helpdesk_or_admin") is True
    assert principal_has_required_role(p, "soc_reader") is False
    assert principal_has_required_role(p, "admin") is False
    assert principal_has_required_role(p, "policy_editor") is False
    assert principal_has_required_role(p, "auditor") is False
    assert principal_has_required_role(p, "superadmin") is False


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}

    async def get(self, key: str):
        return self.kv.get(key)

    async def set(self, key: str, value: str, ex=None, nx=False, xx=False):
        if nx and key in self.kv:
            return False
        if xx and key not in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, *keys: str):
        for key in keys:
            self.kv.pop(key, None)

    async def ping(self):
        return True

    async def aclose(self):
        return None

    async def eval(self, *_a, **_k):
        return 1

    async def incr(self, key: str) -> int:
        cur = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(cur)
        return cur

    async def hgetall(self, key: str):
        return dict(self.hashes.get(key) or {})

    async def sinter(self, *_a, **_k):
        return set()

    async def smembers(self, key: str):
        return set(self.sets.get(key) or set())

    async def sscan(self, key: str, cursor: int = 0, count: int = 100):
        members = list(self.sets.get(key) or set())
        return 0, members


class _EmptyCursor:
    def sort(self, *_a, **_k):
        return self

    def limit(self, *_a, **_k):
        return self

    def skip(self, *_a, **_k):
        return self

    async def to_list(self, length=None):
        return []

    def __aiter__(self):
        async def _gen():
            if False:
                yield None

        return _gen()


class _EmptyColl:
    def find(self, *_a, **_k):
        return _EmptyCursor()

    async def find_one(self, *_a, **_k):
        return None

    async def count_documents(self, *_a, **_k):
        return 0

    async def insert_one(self, *_a, **_k):
        return MagicMock(inserted_id="000000000000000000000001")

    async def update_one(self, *_a, **_k):
        return MagicMock(modified_count=0)


@pytest.fixture
def helpdesk_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(app_main.database, "redis_client", redis)
    empty = _EmptyColl()
    for name in (
        "mongo_collection",
        "dlp_events_collection",
        "dlp_cases_collection",
        "investigation_cases_collection",
        "acknowledged_logs_collection",
        "rbi_sessions_collection",
        "admin_audit_collection",
        "admin_audit_meta_collection",
        "appeals_collection",
    ):
        monkeypatch.setattr(database_mod, name, empty)
    monkeypatch.setattr(
        "sidecar.app.rbi_service.reconcile_sessions_after_goblin_restart",
        AsyncMock(return_value=0),
    )
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["helpdesk"], sub="nadia")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        yield client, headers


def test_helpdesk_activity_without_search_refused(helpdesk_client) -> None:
    client, headers = helpdesk_client
    r = client.get("/api/dashboard/traffic-requests?hours=1&limit=1", headers=headers)
    assert r.status_code == 403
    assert r.json().get("detail") == "Insufficient permissions" or "search" in str(
        r.json().get("detail")
    ).lower()


def test_helpdesk_activity_with_search_allowed(helpdesk_client) -> None:
    client, headers = helpdesk_client
    r = client.get(
        "/api/dashboard/traffic-requests?hours=1&limit=1&search=nadia",
        headers=headers,
    )
    assert r.status_code == 200, r.text


def test_helpdesk_activity_short_search_refused(helpdesk_client) -> None:
    """P2: helpdesk Activity search needs ≥ 3 characters (search=e is not enough)."""
    client, headers = helpdesk_client
    r = client.get(
        "/api/dashboard/traffic-requests?hours=1&limit=1&search=e",
        headers=headers,
    )
    assert r.status_code == 400, r.text
    assert "3" in str(r.json().get("detail") or "")


def test_helpdesk_activity_export_refused(helpdesk_client) -> None:
    client, headers = helpdesk_client
    r = client.get(
        "/api/dashboard/traffic-requests/export?hours=1&search=nadia",
        headers=headers,
    )
    assert r.status_code == 403
    assert r.json().get("detail") == "Insufficient permissions"


def test_helpdesk_global_search_short_query_refused(helpdesk_client) -> None:
    """P2: helpdesk /api/search needs ≥ 3 characters (same rule as Activity)."""
    client, headers = helpdesk_client
    r = client.get("/api/search?q=e", headers=headers)
    assert r.status_code == 400, r.text
    assert "3" in str(r.json().get("detail") or "")


def test_helpdesk_global_search_people_pcs_ips_only(helpdesk_client) -> None:
    """P1: helpdesk /api/search content is people/PCs/IPs — never policy/audit/scripts."""
    client, headers = helpdesk_client
    r = client.get("/api/search?q=nadia", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    groups = body.get("groups") or []
    ids = [g.get("id") for g in groups]
    assert "people" in ids
    assert "pcs" in ids
    assert "activity" in ids
    assert "policies" not in ids
    assert "audit" not in ids
    assert "scripts" not in ids
    for g in groups:
        assert g.get("id") in {"people", "pcs", "activity"}
        for item in g.get("items") or []:
            kind = str(item.get("kind") or item.get("name") or "")
            assert "whitelist" not in kind.lower()
            assert "blocklist" not in kind.lower()
            assert "override" not in kind.lower()
            href = str(item.get("href") or "")
            assert "/policies" not in href
            assert "/audit" not in href
            assert "/scripts" not in href


def test_admin_global_search_still_includes_policies(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Non-helpdesk search still returns policy/audit/scripts groups."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    redis = _FakeRedis()
    redis.sets["swg:whitelist"] = {"nadia-allow.example"}
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(app_main.database, "redis_client", redis)
    empty = _EmptyColl()
    for name in (
        "mongo_collection",
        "dlp_events_collection",
        "dlp_cases_collection",
        "investigation_cases_collection",
        "acknowledged_logs_collection",
        "rbi_sessions_collection",
        "admin_audit_collection",
        "admin_audit_meta_collection",
        "appeals_collection",
    ):
        monkeypatch.setattr(database_mod, name, empty)
    monkeypatch.setattr(
        "sidecar.app.rbi_service.reconcile_sessions_after_goblin_restart",
        AsyncMock(return_value=0),
    )
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="karim")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        r = client.get("/api/search?q=nadia", headers=headers)
    assert r.status_code == 200, r.text
    ids = [g.get("id") for g in (r.json().get("groups") or [])]
    assert "policies" in ids
    assert "audit" in ids
    assert "scripts" in ids


def test_helpdesk_endpoints_list_allowed(helpdesk_client) -> None:
    client, headers = helpdesk_client
    r = client.get("/admin/endpoints", headers=headers)
    assert r.status_code == 200, r.text


def test_helpdesk_appeals_assigned_only(helpdesk_client) -> None:
    client, headers = helpdesk_client
    r = client.get("/admin/appeals", headers=headers)
    assert r.status_code == 200, r.text


# --- Mutating route families: every one refused for helpdesk ---


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("POST", "/admin/blocklist/add", {"domain": "evil.example"}),
        ("POST", "/admin/whitelist/add", {"domain": "good.example"}),
        ("GET", "/admin/users", None),
        ("GET", "/admin/network/intranet-cidrs", None),
        ("PUT", "/api/v1/admin/identity/console-role-map", {"group": "X", "role": "admin"}),
        ("GET", "/admin/integrations/log-export", None),
        ("POST", "/admin/integrations/diagnostics/support-bundle", {"consent": True}),
        ("POST", "/admin/rbi/sessions", {"url": "https://example.test"}),
        ("POST", "/api/v1/cases/case-1/export", {}),
        ("POST", "/admin/classify/test", {"url": "https://example.test"}),
    ],
)
def test_helpdesk_403_mutating_and_elevated(helpdesk_client, method, path, body) -> None:
    client, headers = helpdesk_client
    if method == "GET":
        r = client.get(path, headers=headers)
    else:
        r = client.request(method, path, json=body or {}, headers=headers)
    assert r.status_code == 403, (path, r.status_code, r.text)
    assert r.json().get("detail") == "Insufficient permissions"
