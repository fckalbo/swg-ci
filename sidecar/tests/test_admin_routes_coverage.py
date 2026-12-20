"""HTTP coverage for sidecar.app.admin policy routes, audit list, users CRUD, trigger learner."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin as admin_mod
from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import (
    RSA_PRIVATE_KEY_PATH,
    RSA_PUBLIC_KEY_PATH,
    _mint_bearer,
    _patch_lifespan_deps,
)


class PolicyRedis(FakeRedis):
    """In-memory sadd/srem/hgetall/hdel for policy keys."""

    async def sadd(self, key: str, *members: str) -> int:
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key: str, *members: str) -> int:
        s = self.sets.setdefault(key, set())
        n = 0
        for m in members:
            if m in s:
                s.remove(m)
                n += 1
        return n

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.hashes.get(key, {}))

    async def hdel(self, key: str, *fields: str) -> int:
        h = self.hashes.setdefault(key, {})
        c = 0
        for f in fields:
            if f in h:
                del h[f]
                c += 1
        return c

    async def incr(self, key: str) -> int:
        cur = int(self.kv.get(key, "0"))
        cur += 1
        self.kv[key] = str(cur)
        return cur

    async def publish(self, channel: str, message: str) -> int:
        _ = (channel, message)
        return 1

    def sync_sadd(self, key: str, *members: str) -> None:
        self.sets.setdefault(key, set()).update(members)


def _audit_setup(monkeypatch: pytest.MonkeyPatch) -> tuple[_FakeMetaColl, _FakeAuditColl]:
    meta = _FakeMetaColl()
    audit = _FakeAuditColl()
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "admin_audit_collection", audit)
    return meta, audit


def test_whitelist_get_invalid_page_size(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify whitelist get invalid page size."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/whitelist", params={"page_size": 999}, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 422


def test_whitelist_get_paginated_and_add_remove(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify whitelist get paginated and add remove."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    wl_key = "tenant:t-acme:swg:whitelist"
    rds.sets[wl_key] = {"zeta.io", "alpha.io", "beta.io"}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    tok_aud = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    tok_pol = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        g = client.get(
            "/admin/whitelist",
            params={"page": 1, "page_size": 50, "q": ""},
            headers={"Authorization": f"Bearer {tok_aud}"},
        )
    assert g.status_code == 200
    body = g.json()
    assert body["total"] == 3
    assert body["domains"] == ["alpha.io", "beta.io", "zeta.io"]

    with TestClient(app_main.app) as client:
        a = client.post(
            "/admin/whitelist/add",
            json={"domain": "newitem.example"},
            headers={"Authorization": f"Bearer {tok_pol}"},
        )
    assert a.status_code == 200
    assert wl_key in rds.sets and "newitem.example" in rds.sets[wl_key]

    with TestClient(app_main.app) as client:
        rm = client.post(
            "/admin/whitelist/remove",
            json={"domain": "newitem.example"},
            headers={"Authorization": f"Bearer {tok_pol}"},
        )
    assert rm.status_code == 200
    assert "newitem.example" not in rds.sets.get(wl_key, set())


def test_blocklist_routes(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify blocklist routes."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    bl_key = "tenant:t-acme:swg:blocklist"
    rds.sets[bl_key] = {"bad.com"}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok_aud = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    tok_pol = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/blocklist", headers={"Authorization": f"Bearer {tok_aud}"})
    assert r.status_code == 200
    with TestClient(app_main.app) as client:
        client.post(
            "/admin/blocklist/add",
            json={"domain": "evil.org"},
            headers={"Authorization": f"Bearer {tok_pol}"},
        )
    assert "evil.org" in rds.sets.get(bl_key, set())
    with TestClient(app_main.app) as client:
        client.post(
            "/admin/blocklist/remove",
            json={"domain": "evil.org"},
            headers={"Authorization": f"Bearer {tok_pol}"},
        )
    assert "evil.org" not in rds.sets.get(bl_key, set())


def test_overrides_get_set_remove_and_bad_verdict(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify overrides get set remove and bad verdict."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    ov = "tenant:t-acme:swg:overrides"
    rds.hashes[ov] = {"old.com": "allow"}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok_aud = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    tok_pol = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"])
    with TestClient(app_main.app) as client:
        h = client.get("/admin/overrides", headers={"Authorization": f"Bearer {tok_aud}"})
    assert h.status_code == 200
    assert "old.com" in h.json()["overrides"]  # paginated response now

    with TestClient(app_main.app) as client:
        s = client.post(
            "/admin/override/set",
            json={"url": "https://x.com/p", "verdict": "block"},
            headers={"Authorization": f"Bearer {tok_pol}"},
        )
    assert s.status_code == 200
    assert rds.hashes[ov].get("x.com") == "block"

    with TestClient(app_main.app) as client:
        bad = client.post(
            "/admin/override/set",
            json={"url": "https://y.com", "verdict": "maybe"},
            headers={"Authorization": f"Bearer {tok_pol}"},
        )
    assert bad.status_code == 422  # a bad verdict is a client error now, not 200 + "error"
    assert "verdict" in bad.json()["detail"]

    with TestClient(app_main.app) as client:
        client.post(
            "/admin/override/remove",
            json={"url": "https://x.com/p"},
            headers={"Authorization": f"Bearer {tok_pol}"},
        )
    assert "x.com" not in rds.hashes.get(ov, {})


def test_trigger_learner_superadmin(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify trigger learner superadmin."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    created: list[object] = []

    def fake_create_task(coro, *, name=None):
        created.append(coro)
        coro.close()
        t = MagicMock()
        t.done = MagicMock(return_value=True)
        return t

    monkeypatch.setattr(admin_mod, "create_tracked_task", fake_create_task)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        database_mod.background_leader = True
        r = client.post("/admin/trigger-learner", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert created, "learner background task should be scheduled"


def test_admin_auth_check(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify admin auth check."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert r.json().get("authenticated") is True


def test_audit_list_superadmin_filter(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify audit list superadmin filter."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    sample = [
        {
            "seq": 1,
            "timestamp": datetime.now(UTC),
            "user_id": "u",
            "tenant_id": "t-acme",
            "action": "x",
            "details": {},
            "prev_hash": "0" * 64,
        }
    ]
    # Route uses list_audit_entries (F-055 paging); keep the same list contract.
    monkeypatch.setattr(admin_mod, "list_audit_entries", AsyncMock(return_value=sample))

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/audit", params={"tenant_id": "t-acme", "limit": 10}, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert len(r.json().get("entries", [])) == 1


def test_policy_routes_forbidden_for_wrong_role(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify policy routes forbidden for wrong role."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/whitelist/add",
            json={"domain": "x.com"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 403


class _UserCursor:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = rows

    def sort(self, *_a, **_k):
        return self

    def skip(self, *_a, **_k):
        return self

    def limit(self, *_a, **_k):
        return self

    def __aiter__(self):
        async def _g():
            for row in self._rows:
                yield row

        return _g()


def test_admin_users_list_and_create(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify admin users list and create."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    users = MagicMock()
    users.count_documents = AsyncMock(return_value=1)
    users.find = MagicMock(
        return_value=_UserCursor(
            [
                {
                    "username": "alice",
                    "roles": ["auditor"],
                    "created_at": datetime.now(UTC),
                    "created_by": "bootstrap",
                }
            ]
        )
    )
    async def _find_one(q: dict):
        un = (q or {}).get("username")
        # JWT binding looks up the bearer subject; create looks up the new username.
        if un == "root":
            return {"username": "root", "roles": ["superadmin"], "auth_changed_at": 0}
        return None

    users.find_one = AsyncMock(side_effect=_find_one)
    users.insert_one = AsyncMock()
    monkeypatch.setattr(database_mod, "admin_users_collection", users)

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")
    with TestClient(app_main.app) as client:
        lst = client.get("/admin/users", headers={"Authorization": f"Bearer {tok}"})
    assert lst.status_code == 200
    assert lst.json()["users"][0]["username"] == "alice"

    with TestClient(app_main.app) as client:
        cr = client.post(
            "/admin/users",
            json={"username": "bob", "password": "longpassword1", "roles": ["auditor"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert cr.status_code == 200
    users.insert_one.assert_called()


def test_admin_users_create_validation_errors(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify admin users create validation errors."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    users = MagicMock()
    users.find = MagicMock(return_value=_UserCursor([]))

    async def _find_one(q: dict):
        un = (q or {}).get("username")
        if un == "root":
            return {"username": "root", "roles": ["superadmin"], "auth_changed_at": 0}
        if un == "exists":
            return {"username": "exists", "roles": ["auditor"]}
        return None

    users.find_one = AsyncMock(side_effect=_find_one)
    users.insert_one = AsyncMock()
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")

    with TestClient(app_main.app) as client:
        r1 = client.post(
            "/admin/users",
            json={"username": "x", "password": "pwlongenough", "roles": []},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r1.status_code == 400

    with TestClient(app_main.app) as client:
        r2 = client.post(
            "/admin/users",
            json={"username": "newbad", "password": "valid-console-99", "roles": ["not_a_role"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r2.status_code == 400

    with TestClient(app_main.app) as client:
        r3 = client.post(
            "/admin/users",
            json={"username": "exists", "password": "valid-console-99", "roles": ["auditor"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r3.status_code == 409


def test_admin_cannot_assign_superadmin(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Non-superadmin admin must not create users with the superadmin role."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    users = MagicMock()

    async def _find_one(q: dict):
        un = (q or {}).get("username")
        if un == "admin1":
            return {"username": "admin1", "roles": ["admin"], "auth_changed_at": 0}
        return None

    users.find_one = AsyncMock(side_effect=_find_one)
    users.insert_one = AsyncMock()
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="admin1")

    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/users",
            json={"username": "elevated", "password": "valid-console-99", "roles": ["superadmin"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 403
    users.insert_one.assert_not_called()


def test_admin_users_put_password_then_login(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """PUT /admin/users/{username}/password must bcrypt-hash the same field /api/auth/login checks."""
    import bcrypt
    from sidecar.app import jwt_tokens as jt

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    jt._load_jwt_private_key.cache_clear()

    class _Store:
        def __init__(self) -> None:
            self.doc = {
                "username": "admin",
                "password_hash": bcrypt.hashpw(b"oldpass12", bcrypt.gensalt()).decode("utf-8"),
                "roles": ["admin"],
            }

        async def find_one(self, q: dict):
            if (q or {}).get("username") == "admin":
                return dict(self.doc)
            return None

        async def update_one(self, filt: dict, update: dict):
            if filt.get("username") == "admin":
                self.doc.update(update.get("$set") or {})
                for k, v in (update.get("$inc") or {}).items():
                    self.doc[k] = int(self.doc.get(k) or 0) + int(v)
                for k in update.get("$unset") or {}:
                    self.doc.pop(k, None)
            from unittest.mock import MagicMock

            return MagicMock(matched_count=1, modified_count=1)

    store = _Store()
    store.doc["auth_changed_at"] = 0
    monkeypatch.setattr(database_mod, "admin_users_collection", store)
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(database={"admin_auth_log": MagicMock(insert_one=AsyncMock())}),
    )

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="admin")
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/users/admin/password",
            json={"new_password": "fresh-console-99"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200, r.text

    with TestClient(app_main.app) as client:
        forced = client.post(
            "/api/auth/forced-password-change",
            json={
                "username": "admin",
                "current_password": "fresh-console-99",
                "new_password": "longer-console-9z",
            },
        )
    assert forced.status_code == 200, forced.text
    with TestClient(app_main.app) as client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "longer-console-9z"})
    assert login.status_code == 200
    assert login.json().get("access_token") or login.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)

    # Password reset ends prior bearer JWTs; mint a fresh one for the 404 probe.
    tok2 = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="admin")
    # Align iat with post-reset auth_changed_at so binding allows this new token.
    store.doc["auth_changed_at"] = 0
    with TestClient(app_main.app) as client:
        bad = client.put(
            "/admin/users/nobody/password",
            json={"new_password": "fresh-console-99"},
            headers={"Authorization": f"Bearer {tok2}"},
        )
    assert bad.status_code == 404


def test_admin_users_delete_paths(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify admin users delete paths."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    users = MagicMock()
    users.find = MagicMock(return_value=_UserCursor([]))
    root_doc = {"username": "root", "roles": ["superadmin"], "auth_changed_at": 0}

    async def _find_root_or_none(q: dict):
        un = (q or {}).get("username")
        if un == "root":
            return dict(root_doc)
        return None

    users.find_one = AsyncMock(side_effect=_find_root_or_none)
    users.count_documents = AsyncMock(return_value=2)
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")

    with TestClient(app_main.app) as client:
        r0 = client.delete("/admin/users/root", headers={"Authorization": f"Bearer {tok}"})
    assert r0.status_code == 400

    with TestClient(app_main.app) as client:
        r1 = client.delete("/admin/users/nobody", headers={"Authorization": f"Bearer {tok}"})
    assert r1.status_code == 404

    async def _find_victim(q: dict):
        un = (q or {}).get("username")
        if un == "root":
            return dict(root_doc)
        if un == "victim":
            return {"username": "victim", "roles": ["auditor"]}
        return None

    users.find_one = AsyncMock(side_effect=_find_victim)
    users.delete_one = AsyncMock(return_value=MagicMock(deleted_count=1))
    users.count_documents = AsyncMock(return_value=2)
    with TestClient(app_main.app) as client:
        r2 = client.delete("/admin/users/victim", headers={"Authorization": f"Bearer {tok}"})
    assert r2.status_code == 200

    async def _find_lastsu(q: dict):
        un = (q or {}).get("username")
        if un == "root":
            return dict(root_doc)
        if un == "lastsu":
            return {"username": "lastsu", "roles": ["superadmin"]}
        return None

    users.find_one = AsyncMock(side_effect=_find_lastsu)
    users.count_documents = AsyncMock(return_value=1)
    with TestClient(app_main.app) as client:
        r3 = client.delete("/admin/users/lastsu", headers={"Authorization": f"Bearer {tok}"})
    assert r3.status_code == 400


def test_blocklist_invalid_page_size(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify blocklist invalid page size."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/blocklist", params={"page_size": 3}, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 422


def test_admin_audit_verify_route(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify admin audit verify route."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    # F-098 (W3-S2): verify is read-only for auditor and above (was admin-only).
    tok_aud = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    tok_adm = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "k" * 44)
    with TestClient(app_main.app) as client:
        r_aud = client.get("/admin/audit/verify", headers={"Authorization": f"Bearer {tok_aud}"})
    assert r_aud.status_code == 200
    with TestClient(app_main.app) as client:
        r200 = client.get("/admin/audit/verify", headers={"Authorization": f"Bearer {tok_adm}"})
    assert r200.status_code == 200
    body = r200.json()
    assert body["ok"] is True
    assert body["status"] == "empty"
    assert [i for i in body["issues"] if i.get("reason") not in ("_status", "message")] == []
    # W6-R (ruling L3141): without a usable signing key the trail cannot be verified.
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    with TestClient(app_main.app) as client:
        r_nokey = client.get("/admin/audit/verify", headers={"Authorization": f"Bearer {tok_adm}"})
    assert r_nokey.status_code == 200
    assert (r_nokey.json()["ok"], r_nokey.json()["status"]) == (False, "unsigned")


def test_admin_traffic_log_delete_uses_authenticated_collection(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Traffic log delete must not bool-test PyMongo Collection (or fallback)."""
    from bson import ObjectId
    from unittest.mock import MagicMock

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    oid = ObjectId()
    doc = {"_id": oid, "url": "https://e2e.example/", "verdict": "block", "tenant_id": "global"}

    class _RequestsColl:
        async def find_one(self, q: dict):
            if q.get("_id") == oid:
                return dict(doc)
            return None

        async def delete_one(self, q: dict):
            from unittest.mock import MagicMock

            return MagicMock(deleted_count=1)

    requests_coll = _RequestsColl()
    monkeypatch.setattr(database_mod, "mongo_collection", requests_coll)
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: requests_coll)

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], sub="editor1", tenant_id="global")
    with TestClient(app_main.app) as client:
        r = client.delete(f"/admin/traffic-logs/{oid}", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    assert r.json().get("status") == "deleted"
