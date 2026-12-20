"""Audit hash chain and admin RBAC (JWT roles)."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin as admin_mod
from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.admin_audit_chain import append_admin_audit_entry, verify_audit_chain
from sidecar.app.rbac import principal_has_required_role
from sidecar.app.auth import Identity
from sidecar.app import classifier
from sidecar.app import database as database_mod
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH


class _FakeMetaColl:
    def __init__(self) -> None:
        self._last_seq = 0
        self._head_hash: str | None = None

    async def find_one_and_update(self, _filt, upd, upsert=True, **_kwargs):
        self._last_seq += upd["$inc"]["last_seq"]
        return {"last_seq": self._last_seq, "head_hash": self._head_hash}

    async def update_one(self, _filt, upd, **_kwargs):
        if "$set" in upd and "head_hash" in upd["$set"]:
            self._head_hash = upd["$set"]["head_hash"]
        return MagicMock(modified_count=1)

    async def find_one(self, filt, **_kwargs):
        if (filt or {}).get("_id") == "singleton":
            return {"_id": "singleton", "last_seq": self._last_seq, "head_hash": self._head_hash}
        return None


class _FakeAuditCursor:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = list(rows)
        self._sort_key = "seq"
        self._sort_dir = 1
        self._lim: int | None = None

    def sort(self, key: str, direction: int):
        self._sort_key = key
        self._sort_dir = direction
        return self

    def limit(self, n: int):
        self._lim = n
        return self

    async def to_list(self, length=None):
        rev = self._sort_dir == -1

        def keyf(d: dict):
            return d.get(self._sort_key)

        out = sorted(self._rows, key=keyf, reverse=rev)
        if self._lim is not None:
            out = out[: self._lim]
        return out

    def __aiter__(self):
        async def _gen():
            for row in await self.to_list():
                yield row

        return _gen()


class _FakeAuditColl:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def find(self, query: dict | None = None):
        q = query or {}
        rows = list(self.rows)
        eh = q.get("entry_hash")
        if isinstance(eh, dict) and eh.get("$exists") is True:
            rows = [r for r in rows if r.get("entry_hash") is not None]
        return _FakeAuditCursor(rows)

    async def insert_one(self, doc: dict):
        from bson import ObjectId

        row = dict(doc)
        if "_id" not in row:
            row["_id"] = ObjectId()
        self.rows.append(row)

        class _Ins:
            def __init__(self, oid):
                self.inserted_id = oid

        return _Ins(row["_id"])

    async def update_one(self, filt: dict, upd: dict):
        for r in self.rows:
            if r.get("_id") == filt.get("_id"):
                r.update(upd.get("$set", {}))
                return MagicMock(modified_count=1)
        return MagicMock(modified_count=0)


@pytest.mark.asyncio
@pytest.mark.parametrize("signed", [True, False], ids=["key", "no_key"])
async def test_append_admin_audit_entry_chain_verifies(signed: bool, monkeypatch: pytest.MonkeyPatch):
    """Verify append admin audit entry chain verifies (W6-R: only when signed; unsigned is not ok)."""
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "k" * 44 if signed else "")
    meta = _FakeMetaColl()
    coll = _FakeAuditColl()
    await append_admin_audit_entry(
        coll,
        meta_coll=meta,
        user_id="u1",
        tenant_id="t1",
        action="whitelist_add",
        details={"domain": "a.com"},
    )
    await append_admin_audit_entry(
        coll,
        meta_coll=meta,
        user_id="u1",
        tenant_id="t1",
        action="blocklist_add",
        details={"domain": "b.com"},
    )
    ok, issues = await verify_audit_chain(coll)
    assert ok is signed, issues
    assert issues[0] == {"reason": "_status", "status": "intact" if signed else "unsigned"}
    hard = [i for i in issues if i.get("reason") not in ("_status", "message")]
    assert hard == []
    assert len(coll.rows) == 2


def _mint_bearer(monkeypatch, tmp_path, *, roles: list[str], tenant_id: str = "t-acme", sub: str = "alice"):
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    now = datetime.now(UTC)
    payload = {
        "sub": sub,
        "tenant_id": tenant_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "aud": config_mod.JWT_AUDIENCE_ADMIN,
        "iss": config_mod.JWT_ISSUER,
    }
    if roles:
        payload["roles"] = roles
    token = jwt.encode(payload, RSA_PRIVATE_KEY_PATH.read_text(), algorithm="RS256")
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token


def _patch_lifespan_deps(monkeypatch):
    from sidecar.tests.conftest import patch_local_policy_lifespan

    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "ensure_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(config_mod, "ADMIN_ALLOW_BASIC_AUTH", False)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")


class _FakeRedis:
    def __init__(self) -> None:
        self.sets: dict[str, set] = {}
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

    async def expire(self, key: str, seconds: int):
        return True

    async def ping(self):
        return True

    async def aclose(self):
        return None

    async def sadd(self, key: str, member: str):
        self.sets.setdefault(key, set()).add(member)

    async def srem(self, key: str, member: str):
        self.sets.setdefault(key, set()).discard(member)

    async def smembers(self, key: str):
        return set(self.sets.get(key, set()))

    async def hgetall(self, key: str):
        return {}

    async def hset(self, key: str, field: str, value: str):
        pass

    async def hdel(self, key: str, field: str):
        pass

    async def eval(self, *_a, **_k):
        return 1

    async def incr(self, key: str) -> int:
        cur = int(self.kv.get(key, "0"))
        cur += 1
        self.kv[key] = str(cur)
        return cur

    async def publish(self, channel: str, message: str) -> int:
        _ = (channel, message)
        return 1


def test_rbac_principal_has_required_role_matrix():
    """Verify rbac principal has required role matrix."""
    assert principal_has_required_role(Identity("t", "u", {}, ["auditor"]), "auditor")
    assert not principal_has_required_role(Identity("t", "u", {}, ["auditor"]), "policy_editor")
    assert principal_has_required_role(Identity("t", "u", {}, ["policy_editor"]), "auditor")
    assert principal_has_required_role(Identity("t", "u", {}, ["policy_editor"]), "policy_editor")
    assert not principal_has_required_role(Identity("t", "u", {}, ["policy_editor"]), "superadmin")
    assert principal_has_required_role(Identity("t", "u", {}, ["superadmin"]), "policy_editor")
    assert principal_has_required_role(Identity("t", "u", {}, ["superadmin"]), "superadmin")


def test_auditor_forbidden_on_policy_post(monkeypatch, tmp_path):
    """Verify auditor forbidden on policy post."""
    _patch_lifespan_deps(monkeypatch)
    fake_redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    monkeypatch.setattr(admin_mod, "write_audit_entry", AsyncMock())

    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/whitelist/add",
            json={"domain": "x.com"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 403


def test_policy_editor_whitelist_add_ok(monkeypatch, tmp_path):
    """Verify policy editor whitelist add ok."""
    _patch_lifespan_deps(monkeypatch)
    fake_redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())

    token = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/whitelist/add",
            json={"domain": "allowed.example"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200
    assert r.json().get("status") == "added"


def test_policy_editor_learner_forbidden(monkeypatch, tmp_path):
    """Verify policy editor learner forbidden."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(admin_mod, "write_audit_entry", AsyncMock())

    token = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/trigger-learner",
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 403


def test_superadmin_learner_ok(monkeypatch, tmp_path):
    """Verify superadmin learner ok."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(admin_mod, "write_audit_entry", AsyncMock())
    monkeypatch.setattr(admin_mod, "run_manual_learner_if_leader", AsyncMock(return_value=True))

    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/trigger-learner",
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200


def test_audit_list_superadmin_can_filter_tenant(monkeypatch, tmp_path):
    """Verify audit list superadmin can filter tenant."""
    _patch_lifespan_deps(monkeypatch)
    captured: dict = {}

    async def fake_list(_coll, **kwargs):
        captured["tenant_id_filter"] = kwargs.get("tenant_id_filter")
        return []

    monkeypatch.setattr(admin_mod, "list_audit_entries", fake_list)

    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/audit",
            params={"tenant_id": "other-tenant"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200
    assert captured.get("tenant_id_filter") == "other-tenant"


def test_audit_list_non_superadmin_scoped_to_jwt_tenant(monkeypatch, tmp_path):
    """Verify audit list non superadmin scoped to jwt tenant."""
    _patch_lifespan_deps(monkeypatch)
    captured: dict = {}

    async def fake_list(_coll, **kwargs):
        captured["tenant_id_filter"] = kwargs.get("tenant_id_filter")
        return []

    monkeypatch.setattr(admin_mod, "list_audit_entries", fake_list)

    token = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"], tenant_id="jwt-tenant-1")
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/audit",
            params={"tenant_id": "should-be-ignored"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200
    assert captured.get("tenant_id_filter") == "jwt-tenant-1"