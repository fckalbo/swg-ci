"""Logs BFF: RBAC, allowlist, Loki proxy."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import auth as auth_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH


@pytest.fixture(autouse=True)
def _disable_logs_discovery(monkeypatch):
    """Logs service list is allowlist-only; keep discovery flag off for tests that assume no Loki discovery."""
    monkeypatch.setattr(config_mod, "LOG_DISCOVERY_ENABLED", False)


def _mint_bearer(
    monkeypatch,
    tmp_path,
    *,
    roles: list[str],
    tenant_id: str = "t-acme",
    sub: str = "alice",
    audience: str | None = None,
):
    from sidecar.tests.conftest import mint_rs256_token

    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    return mint_rs256_token(
        roles=roles,
        tenant_id=tenant_id,
        sub=sub,
        audience=audience,
    )


class _FakeRedis:
    """Async Redis stub so lifespan shutdown can call get/delete without MagicMock await errors."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}

    async def get(self, key: str):
        return self.kv.get(key)

    async def delete(self, key: str):
        self.kv.pop(key, None)

    async def set(self, key: str, value: str, ex=None, nx=False):
        if nx and key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def setex(self, key: str, _ttl: int, value):
        self.kv[key] = value
        return True

    async def expire(self, key: str, seconds: int):
        return True

    async def ping(self):
        return True

    async def aclose(self):
        return None

    async def eval(self, *_a, **_k):
        return 1

    async def incr(self, key: str) -> int:
        cur = int(self.kv.get(key, "0"))
        cur += 1
        self.kv[key] = str(cur)
        return cur


def _patch_lifespan_deps(monkeypatch):
    from sidecar.tests.conftest import patch_local_policy_lifespan

    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "ensure_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(config_mod, "ADMIN_ALLOW_BASIC_AUTH", False)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")


class _FakeLokiClient:
    def __init__(self) -> None:
        self.last_params: dict | None = None

    async def get(self, url, params=None):
        self.last_params = dict(params or {})

        class R:
            status_code = 200
            text = ""

            def json(self_inner):
                if "/label/container/values" in url:
                    return {
                        "status": "success",
                        "data": ["swg-sidecar-a", "dynamic-test", "adminlegacy.io_deadbeef"],
                    }
                return {
                    "status": "success",
                    "data": {
                        "resultType": "streams",
                        "result": [
                            {
                                "stream": {"container": "swg-sidecar-a"},
                                "values": [
                                    ["1730000000000000000", "log line one"],
                                ],
                            }
                        ],
                    },
                }

        return R()

    async def post(self, url, json=None, headers=None):
        class R:
            status_code = 200
            content = b'{"delete_request_id":"dr-test-1"}'
            text = '{"delete_request_id":"dr-test-1"}'

            def json(self_inner):
                return {"delete_request_id": "dr-test-1"}

        return R()


class _FakeAckColl:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    async def insert_one(self, doc: dict):
        self.docs.append(doc)

        class Ins:
            inserted_id = "507f1f77bcf86cd799439011"

        return Ins()

    def find(self, _query):
        return self

    def sort(self, _k, _d):
        return self

    def limit(self, _n):
        return self

    def __aiter__(self):
        async def _gen():
            for d in self.docs:
                yield d

        return _gen()


def test_logs_query_forbidden_without_role(monkeypatch, tmp_path):
    """Verify logs query forbidden without role."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    token = _mint_bearer(monkeypatch, tmp_path, roles=[])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/api/logs/query",
            params={"service": "swg-sidecar-a"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 403


def test_logs_query_rejects_unknown_service(monkeypatch, tmp_path):
    """Verify logs query rejects unknown service."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "LOG_DISCOVERY_ENABLED", False)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    fake = _FakeLokiClient()
    monkeypatch.setattr(classifier, "http_client", fake)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/api/logs/query",
            params={"service": "evil-container"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 400


def test_logs_query_ok(monkeypatch, tmp_path):
    """Verify logs query ok."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    fake = _FakeLokiClient()
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(classifier, "http_client", fake)
        r = client.get(
            "/api/logs/query",
            params={"service": "swg-sidecar-a", "search": "hello", "minutes": 5},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 1
    assert len(body["lines"]) == 1
    assert body["lines"][0]["line"] == "log line one"
    assert "container" in body["lines"][0]
    q = fake.last_params.get("query", "")
    assert "swg-sidecar-a" in q
    assert "hello" in q


def test_logs_delete_forbidden_for_auditor(monkeypatch, tmp_path):
    """Verify logs delete forbidden for auditor."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    now = datetime.now(UTC)
    start = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    end = now.isoformat().replace("+00:00", "Z")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/api/logs/delete",
            json={"service": "swg-sidecar-a", "start_time": start, "end_time": end},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 403


def test_logs_delete_superadmin(monkeypatch, tmp_path):
    """Verify logs delete superadmin."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    fake = _FakeLokiClient()
    async def _fake_guarded(_request, **kwargs):
        return await kwargs["perform"]()

    monkeypatch.setattr("sidecar.app.logs_api.guarded_admin_change", _fake_guarded)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    now = datetime.now(UTC)
    start = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    end = now.isoformat().replace("+00:00", "Z")
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(classifier, "http_client", fake)
        r = client.post(
            "/api/logs/delete",
            json={"service": "swg-sidecar-a", "start_time": start, "end_time": end},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200
    assert r.json().get("status") == "accepted"
    assert r.json().get("delete_request_id") == "dr-test-1"


def test_logs_acknowledge_inserts(monkeypatch, tmp_path):
    """Verify logs acknowledge inserts."""
    from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    coll = _FakeAckColl()
    monkeypatch.setattr(database_mod, "acknowledged_logs_collection", coll)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    now = datetime.now(UTC)
    start = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    end = now.isoformat().replace("+00:00", "Z")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/api/logs/acknowledge",
            json={
                "service": "swg-sidecar-a",
                "start_time": start,
                "end_time": end,
                "filters": {"minutes": 60},
                "note": "reviewed batch",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200
    assert r.json().get("acknowledged") is True
    assert len(coll.docs) == 1
    assert coll.docs[0]["service"] == "swg-sidecar-a"
    assert coll.docs[0]["tenant_id"] == "t-acme"


def test_logs_services_filters_adminlegacy_from_allowlist_env(monkeypatch, tmp_path):
    """Mis-set env must not surface adminlegacy.* in the picker (defense in depth)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(
        config_mod,
        "LOG_SERVICE_ALLOWLIST",
        frozenset({"swg-redis", "adminlegacy.io_foo", "adminlegacy.lo_bar", "Adminlegacy.Baz"}),
    )
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/api/logs/services", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    names = r.json()["services"]
    assert names == ["swg-redis"]
    assert not any(x.lower().startswith("adminlegacy.") for x in names)


def test_logs_services_allowlist_only_even_if_discovery_enabled(monkeypatch, tmp_path):
    """Verify logs services allowlist only even if discovery enabled."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "LOG_DISCOVERY_ENABLED", True)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    fake = _FakeLokiClient()
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(classifier, "http_client", fake)
        r = client.get("/api/logs/services", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    names = r.json()["services"]
    assert "swg-sidecar-a" in names
    assert "dynamic-test" not in names
    assert "adminlegacy.io_deadbeef" not in names
    assert "adminlegacy.lo_cafe" not in names


class _ThreeLineLoki(_FakeLokiClient):
    async def get(self, url, params=None):
        self.last_params = dict(params or {})

        class R:
            status_code = 200
            text = ""

            def json(self_inner):
                if "/label/container/values" in url:
                    return {"status": "success", "data": []}
                return {
                    "status": "success",
                    "data": {
                        "resultType": "streams",
                        "result": [
                            {
                                "stream": {"container": "swg-sidecar-a"},
                                "values": [
                                    ["1730000003000000000", "c0"],
                                    ["1730000002000000000", "c1"],
                                    ["1730000001000000000", "c2"],
                                ],
                            }
                        ],
                    },
                }

        return R()


def test_logs_query_cursor_pagination(monkeypatch, tmp_path):
    """Verify logs query cursor pagination."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    fake = _ThreeLineLoki()
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(classifier, "http_client", fake)
        r1 = client.get(
            "/api/logs/query",
            params={"service": "swg-sidecar-a", "minutes": 60, "limit": 2},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["has_more"] is True
        assert len(b1["lines"]) == 2
        assert b1["lines"][0]["line"] == "c0"
        assert b1["next_cursor"]
        r2 = client.get(
            "/api/logs/query",
            params={"service": "swg-sidecar-a", "minutes": 60, "limit": 2, "cursor": b1["next_cursor"]},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r2.status_code == 200
        assert int(fake.last_params["end"]) == 1730000002000000000 - 1


_HA_PROMTAIL_LABELS = (
    "swg-sidecar-c",
    "swg-sidecar-d",
    "swg-redis-replica",
    "swg-redis-sentinel",
    "swg-cert-rotator",
    "swg-mongo-rs-1",
    "swg-mongo-rs-2",
    "swg-alertmanager",
    "swg-cadvisor",
    "swg-dlp-worker",
    "swg-dlp-engine",
)


def test_default_allowlist_includes_ha_promtail_labels():
    """HA compose labels must be queryable without a custom LOG_SERVICE_ALLOWLIST env."""
    allow = config_mod.LOG_SERVICE_ALLOWLIST
    for name in _HA_PROMTAIL_LABELS:
        assert name in allow, name
    assert "swg-sidecar-a" in allow
    assert "sidecar" not in allow
    assert "all" not in allow


def test_logs_services_includes_ha_sidecar_replicas(monkeypatch, tmp_path):
    """Picker lists sidecar-c/d from the default allowlist."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/api/logs/services", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    names = r.json()["services"]
    assert "swg-sidecar-a" in names
    assert "swg-sidecar-c" in names
    assert "swg-sidecar-d" in names
    assert "sidecar" not in names
    assert "all" not in names


def test_logs_query_rejects_ui_placeholder_aliases(monkeypatch, tmp_path):
    """Empty-field fallback `sidecar` and placeholder `all` stay 400 (not in allowlist)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    fake = _FakeLokiClient()
    monkeypatch.setattr(classifier, "http_client", fake)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        for name in ("sidecar", "all", "SIDECAR", "All"):
            r = client.get(
                "/api/logs/query",
                params={"service": name, "minutes": 15, "limit": 5},
                headers={"Authorization": f"Bearer {token}"},
            )
            assert r.status_code == 400, name
            assert r.json()["detail"] == "Service is not in the allowlist"
    assert fake.last_params is None
