"""W4-R: ``soc_analyst`` permission matrix (D25).

Reads Activity / Logs / Data leaks / Cases / Safe browser history; may annotate,
assign, close cases and mark logs reviewed; 403 on mutating rule/list/settings/
user/key families.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.rbac import principal_has_required_role
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_soc_analyst_matrix_gates() -> None:
    p = Identity(tenant_id="global", user_id="soc", claims={}, roles=["soc_analyst"])
    assert principal_has_required_role(p, "soc_reader") is True
    assert principal_has_required_role(p, "admin_or_soc") is True
    assert principal_has_required_role(p, "auditor") is False
    assert principal_has_required_role(p, "admin") is False
    assert principal_has_required_role(p, "policy_editor") is False
    assert principal_has_required_role(p, "superadmin") is False


def test_auditor_still_satisfies_soc_reader() -> None:
    p = Identity(tenant_id="global", user_id="a", claims={}, roles=["auditor"])
    assert principal_has_required_role(p, "soc_reader") is True
    assert principal_has_required_role(p, "admin_or_soc") is False


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}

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


class _EmptyCursor:
    def sort(self, *_a, **_k):
        return self

    def limit(self, *_a, **_k):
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
def soc_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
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
    ):
        monkeypatch.setattr(database_mod, name, empty)
    # Avoid Goblin reconcile touching a MagicMock cursor during lifespan.
    monkeypatch.setattr(
        "sidecar.app.rbi_service.reconcile_sessions_after_goblin_restart",
        AsyncMock(return_value=0),
    )
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["soc_analyst"], sub="alice")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        yield client, headers


def test_soc_can_read_activity(soc_client) -> None:
    client, headers = soc_client
    r = client.get("/api/dashboard/traffic-requests?hours=1&limit=1", headers=headers)
    assert r.status_code == 200, r.text


def test_soc_can_read_logs_services(soc_client) -> None:
    client, headers = soc_client
    r = client.get("/api/logs/services", headers=headers)
    assert r.status_code == 200, r.text


def test_soc_can_read_cases(soc_client) -> None:
    client, headers = soc_client
    r = client.get("/api/v1/cases?limit=1", headers=headers)
    assert r.status_code == 200, r.text


def test_soc_can_read_dlp_events(soc_client) -> None:
    client, headers = soc_client
    r = client.get("/api/v1/admin/dlp/events?limit=1&hours=1", headers=headers)
    # Role gate passed; license entitlement is a separate 402 (not Insufficient permissions).
    assert r.status_code == 402, r.text
    assert r.json().get("detail") != "Insufficient permissions"


def test_soc_can_read_safe_browser_history(soc_client) -> None:
    client, headers = soc_client
    r = client.get("/admin/rbi/sessions", headers=headers)
    assert r.status_code == 200, r.text


def test_soc_can_mark_logs_reviewed(soc_client, monkeypatch: pytest.MonkeyPatch) -> None:
    client, headers = soc_client
    monkeypatch.setattr(config_mod, "LOG_SERVICE_ALLOWLIST", ["sidecar"])
    body = {
        "service": "sidecar",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T01:00:00Z",
        "note": "reviewed",
    }
    r = client.post("/api/logs/acknowledge", json=body, headers=headers)
    # Role gate passed; empty audit trail yields 503 (not Insufficient permissions).
    assert r.status_code == 503, r.text
    assert r.json().get("detail") != "Insufficient permissions"


def test_soc_can_patch_case(soc_client) -> None:
    client, headers = soc_client
    r = client.patch("/api/v1/cases/case-1", json={"status": "closed"}, headers=headers)
    # Role gate passed; missing case is 404 (not Insufficient permissions).
    assert r.status_code == 404, r.text
    assert r.json().get("detail") != "Insufficient permissions"


# --- Mutating route families: one test each proving 403 for soc_analyst ---


def test_soc_403_policy_blocklist(soc_client) -> None:
    client, headers = soc_client
    r = client.post("/admin/blocklist/add", json={"domain": "evil.example"}, headers=headers)
    assert r.status_code == 403
    assert r.json().get("detail") == "Insufficient permissions"


def test_soc_403_admin_users(soc_client) -> None:
    client, headers = soc_client
    r = client.get("/admin/users", headers=headers)
    assert r.status_code == 403


def test_soc_403_case_export(soc_client) -> None:
    client, headers = soc_client
    r = client.post("/api/v1/cases/case-1/export", json={}, headers=headers)
    assert r.status_code == 403
    assert r.json().get("detail") == "Insufficient permissions"


def test_soc_403_webhooks_configure(soc_client) -> None:
    client, headers = soc_client
    r = client.post(
        "/api/v1/security/webhooks/configure",
        json={"url": "https://example.test/hook", "enabled": True},
        headers=headers,
    )
    assert r.status_code == 403


def test_soc_403_rbi_session_create(soc_client) -> None:
    client, headers = soc_client
    r = client.post("/admin/rbi/sessions", json={"url": "https://example.test"}, headers=headers)
    assert r.status_code == 403


def test_soc_403_dlp_exception_create(soc_client) -> None:
    client, headers = soc_client
    r = client.post(
        "/api/v1/admin/dlp/exceptions",
        json={"pattern": "x", "note": "no"},
        headers=headers,
    )
    assert r.status_code == 403


def test_soc_403_network_settings(soc_client) -> None:
    client, headers = soc_client
    r = client.get("/admin/network/intranet-cidrs", headers=headers)
    assert r.status_code == 403
    assert r.json().get("detail") == "Insufficient permissions"


def test_soc_403_console_role_map(soc_client) -> None:
    client, headers = soc_client
    r = client.put(
        "/api/v1/admin/identity/console-role-map",
        json={"group": "X", "role": "admin"},
        headers=headers,
    )
    assert r.status_code == 403
