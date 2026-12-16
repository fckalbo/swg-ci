"""Appeal signed-token, CSRF, and origin validation tests (PR-2)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from bson import ObjectId
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar.app import appeals as appeals_mod
from sidecar.app import auth as auth_mod
from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.appeal_tokens import (
    canonical_appeal_url,
    generate_csrf_token,
    issue_appeal_token,
    verify_appeal_token,
)


def _appeal_origin(url: str) -> str:
    from urllib.parse import urlparse

    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _appeal_form_fields(url: str, tenant_id: str = "t-acme", user_id: str = "alice") -> dict[str, str]:
    csrf = generate_csrf_token()
    token = issue_appeal_token(tenant_id=tenant_id, user_id=user_id, url=url, csrf_token=csrf)
    return {"url": url, "appeal_token": token, "csrf_token": csrf}


@pytest.fixture
def fake_appeals_store():
    docs_list: list = []

    async def insert_one(doc):
        oid = ObjectId()
        docs_list.append({**doc, "_id": oid})
        return SimpleNamespace(inserted_id=oid)

    class _Cur:
        def __init__(self, filt):
            self.filt = dict(filt)
            self._skip = 0
            self._limit = None

        def sort(self, *_a, **_k):
            return self

        def skip(self, n):
            self._skip = int(n)
            return self

        def limit(self, n):
            self._limit = int(n)
            return self

        async def to_list(self, length=None):
            out = []
            for d in docs_list:
                if all(d.get(k) == v for k, v in self.filt.items()):
                    out.append(d)
            out.sort(key=lambda x: x.get("created_at") or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
            out = out[self._skip :]
            lim = self._limit if self._limit is not None else length
            return out[: (lim or 200)]

    def find(filt):
        return _Cur(filt)

    async def find_one(filt):
        for d in docs_list:
            if all(d.get(k) == v for k, v in filt.items()):
                return d
        return None

    async def update_one(filt, update):
        for d in docs_list:
            if all(d.get(k) == v for k, v in filt.items()):
                if "$set" in update:
                    d.update(update["$set"])
                return SimpleNamespace(modified_count=1)
        return SimpleNamespace(modified_count=0)

    async def find_one_and_update(filt, update, return_document=None):
        for d in docs_list:
            if all(d.get(k) == v for k, v in filt.items()):
                before = dict(d)
                if "$set" in update:
                    d.update(update["$set"])
                return before
        return None

    async def count_documents(filt):
        return sum(1 for d in docs_list if all(d.get(k) == v for k, v in filt.items()))

    return SimpleNamespace(
        insert_one=insert_one,
        find=find,
        find_one=find_one,
        update_one=update_one,
        find_one_and_update=find_one_and_update,
        count_documents=count_documents,
        docs=docs_list,
    )


def test_classify_block_includes_signed_appeal_fields(
    monkeypatch: pytest.MonkeyPatch, jwt_key_paths
) -> None:
    """Block HTML embeds appeal_token + csrf_token, not tenant/user or classify JWT."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(classifier_mod, "is_blocklisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier_mod, "log_and_update_wildcard", AsyncMock())

    async def _id(request: Request):
        return auth_mod.Identity(tenant_id="t1", user_id="u1", claims={}, roles=[])

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _id
    try:
        with TestClient(app_main.app) as client:
            r = client.post(
                "/classify",
                json={"url": "https://evil.example/path", "method": "GET", "jwt_token": "Bearer test.jwt"},
            )
        assert r.status_code == 200
        body = r.json()
        assert body["verdict"] == "block"
        html = body["block_html"]
        assert "Request a review" in html
        assert 'name="appeal_token"' in html
        assert 'name="csrf_token"' in html
        assert 'name="tenant_id"' not in html
        assert 'name="user_id"' not in html
        assert 'name="jwt_token"' not in html
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


def test_appeal_submit_with_signed_token(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    """Block-page appeals use signed appeal_token + csrf_token."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    url = "https://blocked.example/path"
    form = _appeal_form_fields(url, tenant_id="t-acme", user_id="alice")

    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal",
            data={**form, "reason": "please review"},
            headers={"Origin": _appeal_origin(url)},
        )
    assert r.status_code == 200
    assert fake_appeals_store.docs[-1]["tenant_id"] == "t-acme"
    assert fake_appeals_store.docs[-1]["user_id"] == "alice"


def test_appeal_rejects_bare_form_identity(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    """Unauthenticated tenant_id/user_id without tokens are rejected (B-014)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)

    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal",
            data={
                "url": "https://blocked.example/path",
                "reason": "please review",
                "tenant_id": "t-acme",
                "user_id": "alice",
            },
        )
    assert r.status_code == 401


def test_appeal_rejects_csrf_mismatch(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    url = "https://blocked.example/path"
    form = _appeal_form_fields(url)
    form["csrf_token"] = "wrong-csrf"

    with TestClient(app_main.app) as client:
        r = client.post("/appeal", data=form, headers={"Origin": _appeal_origin(url)})
    assert r.status_code == 401


def test_appeal_rejects_url_mismatch(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    url = "https://blocked.example/path"
    tampered = "https://other.example/path"
    form = _appeal_form_fields(url)
    form["url"] = tampered

    with TestClient(app_main.app) as client:
        r = client.post("/appeal", data=form, headers={"Origin": _appeal_origin(tampered)})
    assert r.status_code == 401


def test_appeal_rejects_missing_origin_for_token_path(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    form = _appeal_form_fields("https://blocked.example/path")

    with TestClient(app_main.app) as client:
        r = client.post("/appeal", data=form)
    assert r.status_code == 403


def test_appeal_submit_and_rate_limit(monkeypatch: pytest.MonkeyPatch, tmp_path, fake_appeals_store) -> None:
    """Verified classify JWT path still works for automation; per-user rate limit applies."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)

    async def _appeal_identity(
        _token: str,
        *,
        default_tenant: str = "global",
        expected_audience: str | None = None,
    ) -> auth_mod.Identity:
        return auth_mod.Identity(
            tenant_id="t-acme", user_id="alice", claims={"sub": "alice"}, roles=[]
        )

    monkeypatch.setattr(appeals_mod, "verify_token_with_fallback_async", _appeal_identity)

    with TestClient(app_main.app) as client:
        r1 = client.post(
            "/appeal",
            data={
                "url": "https://deep.malware.com/page",
                "reason": "legit",
                "jwt_token": "any",
            },
        )
    assert r1.status_code == 200
    assert "Thank you" in r1.text

    with TestClient(app_main.app) as client:
        r2 = client.post(
            "/appeal",
            data={
                "url": "https://other.malware.com/",
                "jwt_token": "any",
            },
        )
    assert r2.status_code == 429

    sug = auth_mod.get_tenant_key("swg:suggested_wildcards", tenant_id="t-acme")
    assert "*.malware.com" in rds.sets.get(sug, set())


def test_appeal_ip_rate_limit(monkeypatch: pytest.MonkeyPatch, fake_appeals_store) -> None:
    """Appeals are rate limited per client IP across users (B-025)."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)

    user_ids = iter(f"user-{i}" for i in range(25))

    async def _appeal_identity(
        _token: str,
        *,
        default_tenant: str = "global",
        expected_audience: str | None = None,
    ) -> auth_mod.Identity:
        uid = next(user_ids)
        return auth_mod.Identity(tenant_id="t-acme", user_id=uid, claims={"sub": uid}, roles=[])

    monkeypatch.setattr(appeals_mod, "verify_token_with_fallback_async", _appeal_identity)

    with TestClient(app_main.app) as client:
        for i in range(20):
            r = client.post(
                "/appeal",
                data={
                    "url": f"https://blocked-{i}.example/path",
                    "reason": "please review",
                    "jwt_token": f"tok-{i}",
                },
            )
            assert r.status_code == 200, r.text
        blocked = client.post(
            "/appeal",
            data={
                "url": "https://blocked-21.example/path",
                "reason": "please review",
                "jwt_token": "tok-21",
            },
        )
    assert blocked.status_code == 429
    assert "address" in blocked.json()["detail"].lower()


def _anon_appeal_form(url: str) -> dict[str, str]:
    csrf = generate_csrf_token()
    token = issue_appeal_token(tenant_id="global", user_id="anonymous", url=url, csrf_token=csrf)
    return {"url": url, "appeal_token": token, "csrf_token": csrf, "reason": "please review"}


def test_appeal_anonymous_rate_limit_per_client_ip(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    """Two anonymous block-page appeals from different IPs both succeed within the 5-minute user slot."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    ips = iter(["203.0.113.10", "203.0.113.11"])

    def _ip(_request: Request) -> str:
        return next(ips)

    monkeypatch.setattr(appeals_mod, "client_ip_for_rate_limit", _ip)
    url_a = "https://blocked-a.example/path"
    url_b = "https://blocked-b.example/path"
    with TestClient(app_main.app) as client:
        r1 = client.post("/appeal", data=_anon_appeal_form(url_a), headers={"Origin": _appeal_origin(url_a)})
        r2 = client.post("/appeal", data=_anon_appeal_form(url_b), headers={"Origin": _appeal_origin(url_b)})
    assert r1.status_code == 200, r1.text
    assert r2.status_code == 200, r2.text
    slot_a = auth_mod.get_tenant_key("appeal_limit:anonymous@203.0.113.10", tenant_id="global")
    slot_b = auth_mod.get_tenant_key("appeal_limit:anonymous@203.0.113.11", tenant_id="global")
    assert slot_a in rds.kv
    assert slot_b in rds.kv
    assert auth_mod.get_tenant_key("appeal_limit:anonymous", tenant_id="global") not in rds.kv


def test_appeal_anonymous_same_ip_rate_limited(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    """Same anonymous client IP cannot submit two appeals within 5 minutes."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    monkeypatch.setattr(appeals_mod, "client_ip_for_rate_limit", lambda _request: "203.0.113.50")

    url_one = "https://blocked-one.example/"
    url_two = "https://blocked-two.example/"
    with TestClient(app_main.app) as client:
        r1 = client.post(
            "/appeal",
            data=_anon_appeal_form(url_one),
            headers={"Origin": _appeal_origin(url_one)},
        )
        r2 = client.post(
            "/appeal",
            data=_anon_appeal_form(url_two),
            headers={"Origin": _appeal_origin(url_two)},
        )
    assert r1.status_code == 200
    assert r2.status_code == 429
    assert "5 minutes" in r2.json()["detail"]


class _AppealRateRedisBroken(PolicyRedis):
    async def set(self, key: str, value: str, ex=None, nx=False):
        if "appeal_limit:" in key and nx:
            raise ConnectionError("redis unavailable")
        return await super().set(key, value, ex=ex, nx=nx)


def test_appeal_per_user_rate_limit_redis_error_503(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    """Per-user appeal rate limit fails closed when Redis SET NX errors."""
    _patch_lifespan_deps(monkeypatch)
    rds = _AppealRateRedisBroken()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    monkeypatch.setattr(appeals_mod, "client_ip_for_rate_limit", lambda _request: "127.0.0.1")

    url = "https://blocked.example/"
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal",
            data=_anon_appeal_form(url),
            headers={"Origin": _appeal_origin(url)},
        )
    assert r.status_code == 503
    assert "Rate limiting" in r.json()["detail"]


def test_appeal_rejects_tenant_mismatch(monkeypatch: pytest.MonkeyPatch, fake_appeals_store) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)

    async def _appeal_identity(
        _token: str,
        *,
        default_tenant: str = "global",
        expected_audience: str | None = None,
    ) -> auth_mod.Identity:
        return auth_mod.Identity(tenant_id="t-acme", user_id="alice", claims={}, roles=[])

    monkeypatch.setattr(appeals_mod, "verify_token_with_fallback_async", _appeal_identity)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal",
            data={
                "url": "https://x.com",
                "jwt_token": "x",
                "tenant_id": "other",
            },
        )
    assert r.status_code == 400


def test_appeal_invalid_jwt(monkeypatch: pytest.MonkeyPatch, fake_appeals_store) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)

    async def _boom(
        _token: str,
        *,
        default_tenant: str = "global",
        expected_audience: str | None = None,
    ) -> auth_mod.Identity:
        raise ValueError("bad token")

    monkeypatch.setattr(appeals_mod, "verify_token_with_fallback_async", _boom)
    with TestClient(app_main.app) as client:
        r = client.post("/appeal", data={"url": "https://x.com", "jwt_token": "bad"})
    assert r.status_code == 401


def test_verify_appeal_token_roundtrip(jwt_key_paths) -> None:
    url = "https://example.com/page"
    csrf = generate_csrf_token()
    token = issue_appeal_token(tenant_id="t1", user_id="u1", url=url, csrf_token=csrf)
    pub = jwt_key_paths[1].read_text(encoding="utf-8")
    tenant, user, _jti, _exp = verify_appeal_token(token, csrf_token=csrf, url=url, public_key_pem=pub)
    assert tenant == "t1"
    assert user == "u1"


def test_admin_appeals_list_policy_editor(monkeypatch: pytest.MonkeyPatch, tmp_path, fake_appeals_store) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    with TestClient(app_main.app) as client:
        r = client.get("/admin/appeals?status=pending", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200


def test_admin_appeals_list_auditor(monkeypatch: pytest.MonkeyPatch, tmp_path, fake_appeals_store) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    _audit_setup(monkeypatch)
    now = datetime.now(timezone.utc)
    oid = ObjectId()
    fake_appeals_store.docs.append(
        {
            "_id": oid,
            "url": "https://a.com/x",
            "reason": "r",
            "user_id": "alice",
            "tenant_id": "t-acme",
            "wildcard_pattern": "*.a.com",
            "created_at": now,
            "status": "pending",
        }
    )

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"], tenant_id="t-acme")
    with TestClient(app_main.app) as client:
        r = client.get("/admin/appeals?status=pending", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    data = r.json()
    assert data["total"] >= 1
    assert any(x.get("appeal_id") == str(oid) for x in data["appeals"])


def test_admin_appeal_deny(monkeypatch: pytest.MonkeyPatch, tmp_path, fake_appeals_store) -> None:
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    sug = auth_mod.get_tenant_key("swg:suggested_wildcards", tenant_id="t-acme")
    rds.sets[sug] = {"*.deny.test"}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    _audit_setup(monkeypatch)

    oid = ObjectId()
    fake_appeals_store.docs.append(
        {
            "_id": oid,
            "url": "https://x.deny.test",
            "reason": "",
            "user_id": "u",
            "tenant_id": "t-acme",
            "wildcard_pattern": "*.deny.test",
            "status": "pending",
            "created_at": datetime.now(timezone.utc),
        }
    )

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/appeals/deny",
            json={"appeal_id": str(oid)},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    assert "*.deny.test" not in rds.sets.get(sug, set())
    assert fake_appeals_store.docs[0].get("status") == "denied"


def test_admin_appeal_approve(monkeypatch: pytest.MonkeyPatch, tmp_path, fake_appeals_store) -> None:
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    sug = auth_mod.get_tenant_key("swg:suggested_wildcards", tenant_id="t-acme")
    act = auth_mod.get_tenant_key("swg:active_wildcards", tenant_id="t-acme")
    rds.sets[sug] = {"*.approve.test"}
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    monkeypatch.setattr(database_mod, "sync_active_wildcard_bases", AsyncMock())
    _audit_setup(monkeypatch)

    oid = ObjectId()
    fake_appeals_store.docs.append(
        {
            "_id": oid,
            "url": "https://x.approve.test",
            "reason": "",
            "user_id": "u",
            "tenant_id": "t-acme",
            "wildcard_pattern": "*.approve.test",
            "status": "pending",
            "created_at": datetime.now(timezone.utc),
        }
    )

    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/appeals/approve",
            json={"appeal_id": str(oid)},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    assert "*.approve.test" in rds.sets.get(act, set())


def test_build_block_page_escapes(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(classifier_mod.config, "APPEAL_BASE_URL", "https://gw.example.com")
    h = classifier_mod.build_block_page_html(
        'https://evil.com?q="><script>',
        't<script>',
        "user&",
        "",
    )
    # The page has exactly one script of its own (remote-browser button); user input never appears raw.
    assert h.count("<script") == 1
    assert h.count("<script>") == 1 and h.count("</script>") == 1
    assert "alert" not in h
    assert '"><script>' not in h and "t<script>" not in h and "user&" not in h.replace("user&amp;", "")
    assert "https://gw.example.com/appeal" in h
    assert 'name="appeal_token"' in h
    assert 'name="csrf_token"' in h


def test_block_page_tokens_are_submittable(
    monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths
) -> None:
    """Parse tokens from block HTML and submit appeal end-to-end."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "https://gw.example.com")
    url = "https://evil.example/path"
    html = classifier_mod.build_block_page_html(url, "t-acme", "alice", "")
    appeal_token = re.search(r'name="appeal_token" value="([^"]+)"', html)
    csrf_token = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert appeal_token and csrf_token

    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal",
            data={
                "url": url,
                "appeal_token": appeal_token.group(1),
                "csrf_token": csrf_token.group(1),
                "reason": "review",
            },
            headers={"Origin": "https://gw.example.com"},
        )
    assert r.status_code == 200
    assert fake_appeals_store.docs[-1]["user_id"] == "alice"


def test_build_license_fault_page_escapes_and_no_appeal() -> None:
    h = classifier_mod.build_license_fault_page_html(
        code='MISSING"><script>',
        message='No license & "bad"',
        required_feature="EMAIL_FILTERING",
    )
    assert "<script>" not in h
    assert "Submit appeal" not in h
    assert "web security policy block" in h.lower()
    assert "EMAIL_FILTERING" in h
