"""F-057 API tokens: role ceiling, expiry, revoke, path guards."""

from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env


class FakeApiTokens:
    def __init__(self) -> None:
        self.docs: dict[str, dict] = {}
        self._seq = 0

    async def insert_one(self, doc: dict):
        self._seq += 1
        doc = {**doc, "_id": self._seq}
        self.docs[doc["token_id"]] = doc
        return MagicMock(inserted_id=self._seq)

    async def find_one(self, query: dict, *_a, **_k):
        if query.get("token_hash"):
            for d in self.docs.values():
                if d.get("token_hash") == query["token_hash"] and d.get("revoked_at") is None:
                    if float(d.get("expires_at") or 0) > time.time():
                        return dict(d)
            return None
        tid = query.get("token_id")
        if tid:
            d = self.docs.get(tid)
            if d and d.get("revoked_at") is None:
                return dict(d)
        return None

    async def update_one(self, filt, update, **_k):
        d = None
        if filt.get("token_id"):
            d = self.docs.get(filt["token_id"])
        elif filt.get("_id") is not None:
            for cand in self.docs.values():
                if cand.get("_id") == filt["_id"]:
                    d = cand
                    break
        if d:
            d.update(update.get("$set") or {})
        return MagicMock(modified_count=1 if d else 0)

    async def update_many(self, filt, update):
        n = 0
        for d in self.docs.values():
            if d.get("username") == filt.get("username"):
                d.update(update.get("$set") or {})
                n += 1
        return MagicMock(modified_count=n)

    def find(self, *_a, **_k):
        async def _iter():
            for d in self.docs.values():
                if d.get("revoked_at") is None and float(d.get("expires_at") or 0) > time.time():
                    yield d

        return _AsyncCursor(_iter())


class _AsyncCursor:
    def __init__(self, gen):
        self.gen = gen

    def sort(self, *_a, **_k):
        return self

    def limit(self, *_a, **_k):
        return self

    def __aiter__(self):
        return self.gen()


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    e = session_env(
        monkeypatch,
        tmp_path,
        [account("root", ["superadmin"]), account("mgr", ["admin"]), account("aud", ["auditor"])],
    )
    store = FakeApiTokens()
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: store if name == "api_tokens" else None)
    return e, store


def test_token_role_ceiling_and_revoke(env) -> None:
    _, store = env
    with TestClient(app_main.app) as client:
        mgr_sid = login(client, "mgr")[1]
        bad = client.post(
            "/admin/api-tokens",
            json={"name": "automation", "role": "superadmin", "expires_in_days": 30},
            headers=cookie_header(mgr_sid),
        )
        assert bad.status_code == 403
        sid = login(client, "root")[1]
        ok = client.post(
            "/admin/api-tokens",
            json={"name": "read-activity", "role": "auditor", "expires_in_days": 7},
            headers=cookie_header(sid),
        )
        assert ok.status_code == 200
        token = ok.json()["token"]
        assert token.startswith("amst_")
        client.cookies.clear()
        r = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        tid = ok.json()["token_id"]
        client.post("/admin/api-tokens/revoke", json={"token_id": tid}, headers=cookie_header(sid))
        r2 = client.get("/admin/auth-check", headers={"Authorization": f"Bearer {token}"})
        assert r2.status_code == 401


def test_token_not_on_classify(env) -> None:
    _, store = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        ok = client.post(
            "/admin/api-tokens",
            json={"name": "x", "role": "admin", "expires_in_days": 1},
            headers=cookie_header(sid),
        )
        token = ok.json()["token"]
        r = client.post(
            "/classify",
            json={"url": "https://example.com"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code in (401, 403, 405)