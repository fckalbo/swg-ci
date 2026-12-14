"""In-memory console accounts and session helpers for the W2-E tests (no Mongo, no Redis server).

``FakeUsers`` applies the update operators the admin routes use (``$set``, ``$inc``, ``$unset``)
so a password reset, a role change or a lock really changes the stored account. Session cookies
are passed per request by ``as_user`` (one TestClient, no shared cookie jar between operators).
Passwords below are test fixtures; tests never print them, nor any cookie or token.
"""

from __future__ import annotations

import asyncio
import copy
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import bcrypt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_session as session_mod
from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import http_client_ip as client_ip_mod
from sidecar.tests.conftest import FakeRedis, RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _patch_lifespan_deps

PASSWORD = "correct-horse-battery-1"
WRONG = "not-the-password-9"

# Subjects the suite commonly puts in console bearer JWTs (mint_rs256_token / _mint_bearer).
# Seeded by conftest so binding can look the account up without each file repeating the list.
STANDARD_CONSOLE_JWT_SUBJECTS: tuple[str, ...] = (
    "a",
    "admin",
    "admin-a",
    "admin-gui-probe",
    "admin1",
    "admin2",
    "alice",
    "aud-1",
    "aud1",
    "b",
    "block-user",
    "bob",
    "cert-admin",
    "cert-aud",
    "editor1",
    "harness-admin",
    "harness-user",
    "karim",
    "keycloak-user-42",
    "live-harness",
    "nadia",
    "ops",
    "reviewer",
    "root",
    "same-sub",
    "shadow-e2e",
    "someone-else",
    "stress-ping",
    "sync-admin",
    "u1",
    "whitelist-user",
)

# Accounts whose store roles matter beyond binding (RBAC paths that re-read the user).
_STANDARD_ROLE_OVERRIDES: dict[str, list[str]] = {
    "root": ["superadmin"],
    "karim": ["superadmin"],
    "admin": ["admin"],
    "admin1": ["admin"],
    "admin2": ["admin"],
    "ops": ["admin"],
    "cert-admin": ["admin"],
    "editor1": ["policy_editor"],
    "nadia": ["policy_editor"],
    "reviewer": ["policy_editor"],
    "alice": ["auditor"],
    "bob": ["auditor"],
    "aud-1": ["auditor"],
    "aud1": ["auditor"],
    "cert-aud": ["auditor"],
}


def hash_pw(pw: str = PASSWORD) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=4)).decode()


def account(username: str, roles: list[str], **extra: Any) -> dict[str, Any]:
    return {"username": username, "password_hash": hash_pw(), "roles": list(roles), **extra}


def standard_console_accounts() -> list[dict[str, Any]]:
    """Seed rows for console JWT binding: enabled, auth_changed_at=0, known roles."""
    docs: list[dict[str, Any]] = []
    for name in STANDARD_CONSOLE_JWT_SUBJECTS:
        roles = _STANDARD_ROLE_OVERRIDES.get(name, ["auditor"])
        docs.append(account(name, roles, auth_changed_at=0))
    return docs


def seeded_fake_users() -> FakeUsers:
    """Fresh FakeUsers populated with ``standard_console_accounts``."""
    return FakeUsers(standard_console_accounts())


class FakeUsers:
    """``admin_users`` collection held in a dict keyed by username.

    Filters honour equality (``roles`` as a whole list, or a single role as Mongo's element match)
    and ``{"$ne": x}``, so conditional writes behave as in Mongo. ``latency`` makes every call wait
    like a Motor round-trip (race tests); ``after_find(username)`` runs after each ``find_one``.
    """

    def __init__(self, docs: list[dict[str, Any]], latency: float = 0.0) -> None:
        self.docs: dict[str, dict[str, Any]] = {d["username"]: copy.deepcopy(d) for d in docs}
        self.reads = 0
        self.latency = latency
        self.after_find = None

    async def _hop(self) -> None:
        if self.latency:
            await asyncio.sleep(self.latency)

    @staticmethod
    def _matches(doc: dict[str, Any], filt: dict | None) -> bool:
        for k, v in (filt or {}).items():
            have = doc.get(k)
            if isinstance(v, dict) and "$ne" in v:
                if have == v["$ne"]:
                    return False
            elif k == "roles" and isinstance(v, str):
                if v not in (have or []):
                    return False
            elif isinstance(have, list) and not isinstance(v, (dict, list)):
                # Mongo element match: field is an array containing v (recovery-code claim).
                if v not in have:
                    return False
            elif have != v:
                return False
        return True

    async def find_one(self, query: dict | None, *_a: Any, **_k: Any):
        await self._hop()
        self.reads += 1
        name = (query or {}).get("username")
        doc = self.docs.get(name)
        out = copy.deepcopy(doc) if doc is not None and self._matches(doc, query) else None
        if self.after_find is not None:
            self.after_find(name)
        return out

    async def update_one(self, filt: dict, update: dict, **_k: Any):
        await self._hop()
        doc = self.docs.get(filt.get("username"))
        if doc is None or not self._matches(doc, filt):
            return MagicMock(matched_count=0, modified_count=0)
        for k, v in (update.get("$set") or {}).items():
            doc[k] = v
        for k, v in (update.get("$inc") or {}).items():
            doc[k] = int(doc.get(k) or 0) + int(v)
        for k, v in (update.get("$pull") or {}).items():
            cur = doc.get(k)
            if isinstance(cur, list):
                doc[k] = [x for x in cur if x != v]
        for k in update.get("$unset") or {}:
            if isinstance(k, str):
                doc.pop(k, None)
            else:
                doc.pop(str(k), None)
        return MagicMock(matched_count=1, modified_count=1)

    async def delete_one(self, filt: dict):
        await self._hop()
        doc = self.docs.get(filt.get("username"))
        if doc is None or not self._matches(doc, filt):
            return MagicMock(deleted_count=0)
        self.docs.pop(filt.get("username"))
        return MagicMock(deleted_count=1)

    async def insert_one(self, doc: dict):
        await self._hop()
        self.docs[doc["username"]] = copy.deepcopy(doc)
        return MagicMock(inserted_id=doc["username"])

    async def count_documents(self, query: dict | None) -> int:
        await self._hop()
        return sum(1 for doc in self.docs.values() if self._matches(doc, query))

    def find(self, query: dict | None = None, *_a: Any, **_k: Any):
        query = query or {}
        parent = self

        class _Cursor:
            def __init__(self_inner) -> None:
                self_inner._sort_key: str | None = None
                self_inner._sort_dir = 1
                self_inner._skip = 0
                self_inner._limit: int | None = None

            def sort(self_inner, key: str, direction: int = 1):
                self_inner._sort_key = key
                self_inner._sort_dir = direction
                return self_inner

            def skip(self_inner, n: int):
                self_inner._skip = int(n)
                return self_inner

            def limit(self_inner, n: int):
                self_inner._limit = int(n)
                return self_inner

            async def _rows(self_inner) -> list[dict[str, Any]]:
                await parent._hop()
                rows = [copy.deepcopy(d) for d in parent.docs.values() if parent._matches(d, query)]
                if self_inner._sort_key:
                    rows.sort(
                        key=lambda d: (d.get(self_inner._sort_key) is None, d.get(self_inner._sort_key)),
                        reverse=self_inner._sort_dir < 0,
                    )
                if self_inner._skip:
                    rows = rows[self_inner._skip :]
                if self_inner._limit is not None:
                    rows = rows[: self_inner._limit]
                return rows

            def __aiter__(self_inner):
                async def _iter():
                    for doc in await self_inner._rows():
                        yield doc

                return _iter()

            async def to_list(self_inner, length: int = 1000):
                rows = await self_inner._rows()
                return rows[:length]

        return _Cursor()

    def enabled_superadmins(self) -> list[str]:
        return sorted(
            u for u, d in self.docs.items() if "superadmin" in (d.get("roles") or []) and not d.get("disabled")
        )


class YieldingRedis(FakeRedis):
    """FakeRedis whose every call yields to the event loop first, as a network round-trip does,
    so check-then-act races show. The Lua scripts the sign-in code runs are emulated exactly."""

    def __init__(self) -> None:
        super().__init__()
        self.ttls: dict[str, int] = {}

    async def _hop(self) -> None:
        await asyncio.sleep(0)

    async def get(self, key: str):
        await self._hop()
        return await super().get(key)

    async def getdel(self, key: str):
        """Atomic GETDEL after one yield (no get-then-delete race window)."""
        await self._hop()
        self.ttls.pop(key, None)
        return self.kv.pop(key, None)

    async def set(self, key: str, value: str, ex=None, nx=False, xx=False):
        await self._hop()
        if xx and key not in self.kv:
            return None
        ok = await super().set(key, value, ex=ex, nx=nx)
        if ok and ex:
            self.ttls[key] = int(ex)
        return ok

    async def setex(self, key: str, ttl: int, value):
        await self._hop()
        self.ttls[key] = int(ttl)
        return await super().setex(key, ttl, value)

    async def delete(self, *keys: str):
        await self._hop()
        for k in keys:
            self.ttls.pop(k, None)
        return await super().delete(*keys)

    async def expire(self, key: str, seconds: int):
        await self._hop()
        self.ttls[key] = int(seconds)
        return True

    async def ttl(self, key: str) -> int:
        await self._hop()
        if key not in self.kv and key not in self.sets:
            return -2
        return self.ttls.get(key, -1)

    async def sadd(self, key: str, *members: str) -> int:
        await self._hop()
        return await super().sadd(key, *members)

    async def srem(self, key: str, *members: str) -> int:
        await self._hop()
        return await super().srem(key, *members)

    async def smembers(self, key: str):
        await self._hop()
        return await super().smembers(key)

    async def eval(self, script, numkeys, *args):
        await self._hop()
        from sidecar.app import login_throttle, redis_rate_limit

        key = args[0] if args else ""
        if script == redis_rate_limit._RATE_LIMIT_LUA:
            cur = int(self.kv.get(key, "0")) + 1
            self.kv[key] = str(cur)
            if cur == 1:
                self.ttls[key] = int(args[1])
            return cur
        if script == getattr(login_throttle, "_REFUND_LUA", None):
            cur = int(self.kv.get(key, "0"))
            if cur > 0:
                cur -= 1
                self.kv[key] = str(cur)
            return cur
        return await super().eval(script, numkeys, *args)


def parallel(calls: list) -> list:
    """Run zero-argument callables at once (threads into one TestClient: concurrent tasks, one loop)."""
    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        futures = [pool.submit(c) for c in calls]
        return [f.result() for f in futures]


def cookie_header(sid: str) -> dict[str, str]:
    """Session cookie as a header: safe when several threads share one TestClient."""
    return {"Cookie": f"{config_mod.ADMIN_SESSION_COOKIE_NAME}={sid}"}


class FakeInbox:
    """``notifications_inbox`` collection: records upserts (spray alert)."""

    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}

    async def find_one(self, query: dict, *_a: Any, **_k: Any):
        return self.rows.get(query.get("_id"))

    async def update_one(self, filt: dict, update: dict, upsert: bool = False, **_k: Any):
        row = self.rows.setdefault(filt["_id"], {"_id": filt["_id"], "upserts": 0})
        row.update(update.get("$set") or {})
        row["upserts"] += 1
        return MagicMock(modified_count=1)


def session_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    docs: list[dict[str, Any]],
) -> tuple[YieldingRedis, FakeUsers, _FakeAuditColl, FakeInbox]:
    """Patch the app for cookie sessions over plain http with an in-memory store."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    redis = YieldingRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE", True)
    # TestClient talks http: a Secure cookie would never be sent back.
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE_SECURE", False)
    monkeypatch.setattr(config_mod, "ADMIN_SESSION_COOKIE_PATH", "/")
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    (tmp_path / "pub.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    (tmp_path / "priv.pem").write_text(RSA_PRIVATE_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    from sidecar.app import jwt_tokens as jt

    jt._load_jwt_private_key.cache_clear()
    try:
        from sidecar.app import totp_crypto as totp_crypto_mod

        totp_crypto_mod.clear_key_cache()
    except Exception:
        pass
    users = FakeUsers(docs)
    monkeypatch.setattr(database_mod, "admin_users_collection", users)
    inbox = FakeInbox()
    monkeypatch.setattr(
        database_mod,
        "mongo_collection",
        MagicMock(
            database={
                "admin_auth_log": MagicMock(insert_one=AsyncMock()),
                "notifications_inbox": inbox,
            }
        ),
    )
    audit = _FakeAuditColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", audit)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    # Per-process caches start empty in every test (raising=False: absent before the fix).
    monkeypatch.setattr(session_mod, "_session_user_cache", {}, raising=False)
    monkeypatch.setattr(client_ip_mod, "_console_proxy_cache", {}, raising=False)
    # Unknown users are checked against a dummy hash (timing); a cheap one keeps tests fast.
    from sidecar.app.routers import auth as auth_router_mod

    monkeypatch.setattr(auth_router_mod, "_dummy_password_hash", hash_pw("dummy-not-a-password"), raising=False)
    return redis, users, audit, inbox


def login(
    client: TestClient,
    username: str,
    password: str = PASSWORD,
    *,
    totp_code: str | None = None,
    **kw: Any,
) -> tuple[int, str | None]:
    """POST /api/auth/login; return (status, session id) and leave the client jar empty."""
    client.cookies.clear()
    body: dict[str, Any] = {"username": username, "password": password}
    if totp_code:
        body["totp_code"] = totp_code
    r = client.post("/api/auth/login", json=body, **kw)
    sid = r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME)
    client.cookies.clear()
    return r.status_code, sid


def as_user(client: TestClient, sid: str | None, method: str, path: str, **kw: Any):
    """One request carrying only ``sid`` as the session cookie."""
    client.cookies.clear()
    if sid:
        client.cookies.set(config_mod.ADMIN_SESSION_COOKIE_NAME, sid, path="/")
    try:
        return client.request(method, path, **kw)
    finally:
        client.cookies.clear()


def refused_rows(audit: _FakeAuditColl) -> list[dict[str, Any]]:
    return [r for r in audit.rows if r.get("action") == "admin.users.refused"]
