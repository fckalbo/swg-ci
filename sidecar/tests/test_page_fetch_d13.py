"""A2b / D13: page fetch follows redirects with an SSRF check on every hop; Milvus learns only
from confirmed blocks (admin confirm, rejected appeal) — never automatically on an AI block."""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

import numpy as np
import pytest

from urllib.parse import urlparse

from sidecar.app import classifier as clf
from sidecar.app import classifier_ml as ml
from sidecar.app import classifier_utils as cu
from sidecar.app import config as config_mod


class _Resp:
    def __init__(self, status: int, body: bytes = b"", location: str | None = None):
        self.status_code = status
        self.headers = {"location": location} if location else {}
        self._body = body

    async def aiter_bytes(self):
        yield self._body


class _Client:
    """Fake httpx client: ``routes`` maps URL → _Resp; records every URL requested."""

    def __init__(self, routes: dict[str, _Resp]):
        self.routes = routes
        self.requested: list[str] = []

    @asynccontextmanager
    async def stream(self, method, url, timeout=None, follow_redirects=None, headers=None, extensions=None):
        assert follow_redirects is False  # every hop must pass the SSRF check first
        self.requested.append(url)
        yield self.routes[url]


def _internal(url: str) -> bool:
    return "169.254.169.254" in url or "127.0.0.1" in url or "10.0.0.5" in url


def _passthrough_pin(url: str):
    """D13 redirect tests: skip real DNS; still honour SSRF URL literals."""
    if _internal(url):
        return None
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    scheme = (parsed.scheme or "http").lower()
    headers = {"Host": hostname} if hostname else {}
    extensions = {"sni_hostname": hostname} if scheme == "https" and hostname else {}
    return url, headers, extensions


@pytest.fixture
def fetch_env(monkeypatch):
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    monkeypatch.setattr(clf, "is_internal_or_reserved", _internal)
    monkeypatch.setattr(cu, "build_pinned_page_fetch_request", _passthrough_pin)
    monkeypatch.setattr(clf, "build_pinned_page_fetch_request", _passthrough_pin)

    def install(routes):
        client = _Client(routes)

        @asynccontextmanager
        async def _pin_ctx():
            yield client

        monkeypatch.setattr(ml, "_page_fetch_client_ctx", _pin_ctx)
        return client

    return install


@pytest.mark.asyncio
async def test_follows_redirect_to_public_page(fetch_env):
    client = fetch_env({
        "http://shop.example/": _Resp(301, location="https://shop.example/"),
        "https://shop.example/": _Resp(302, location="/home"),
        "https://shop.example/home": _Resp(200, b"<html><body><p>Welcome to the shop</p></body></html>"),
    })
    text = await ml.fetch_page_text("http://shop.example/")
    assert "Welcome to the shop" in text
    assert client.requested == ["http://shop.example/", "https://shop.example/", "https://shop.example/home"]


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8010/admin", "http://10.0.0.5/"])
async def test_redirect_to_internal_address_is_never_fetched(fetch_env, target):
    client = fetch_env({"https://evil.example/": _Resp(302, location=target)})
    assert await ml.fetch_page_text("https://evil.example/") == ""
    assert client.requested == ["https://evil.example/"]  # the internal hop was not requested


@pytest.mark.asyncio
async def test_internal_start_url_is_never_fetched(fetch_env):
    client = fetch_env({})
    assert await ml.fetch_page_text("http://169.254.169.254/") == ""
    assert client.requested == []


@pytest.mark.asyncio
async def test_redirect_loop_is_bounded(fetch_env):
    client = fetch_env({
        "https://a.example/": _Resp(302, location="https://b.example/"),
        "https://b.example/": _Resp(302, location="https://a.example/"),
    })
    assert await ml.fetch_page_text("https://a.example/") == ""
    assert len(client.requested) == ml._PAGE_FETCH_MAX_REDIRECTS + 1


@pytest.mark.asyncio
async def test_ai_block_does_not_teach_milvus(monkeypatch):
    """D13: slow_path_full_parallel may block but must never insert automatically."""
    monkeypatch.setattr(ml, "fetch_page_text", AsyncMock(return_value="login to your bank now"))
    monkeypatch.setattr(ml, "call_triton", AsyncMock(return_value=0.99))
    monkeypatch.setattr(ml, "generate_embedding", AsyncMock(return_value=np.array([0.1], dtype=np.float32)))
    monkeypatch.setattr(ml, "milvus_search_async", AsyncMock(return_value=0.95))
    insert = AsyncMock()
    monkeypatch.setattr(ml, "milvus_insert_async", insert)
    monkeypatch.setattr(clf, "milvus_insert_async", insert, raising=False)
    score, _heavy = await ml.slow_path_full_parallel(0.9, "https://phish.example/")
    assert ml.get_verdict(score) == "block"
    insert.assert_not_awaited()


@pytest.mark.asyncio
async def test_confirmed_learn_inserts_once(monkeypatch):
    monkeypatch.setattr(config_mod, "MILVUS_INSERTS_DISABLED", False)
    monkeypatch.setattr(ml, "fetch_page_text", AsyncMock(return_value="login to your bank now"))
    monkeypatch.setattr(ml, "generate_embedding", AsyncMock(return_value=np.array([0.1], dtype=np.float32)))
    insert = AsyncMock()
    monkeypatch.setattr(ml, "milvus_insert_async", insert)
    out = await ml.milvus_learn_from_confirmed_block("https://phish.example/", source="appeal_deny")
    insert.assert_awaited_once()
    assert insert.await_args.args[1] == "phishing"
    assert out.get("status") in ("inserted", "ok")


@pytest.mark.asyncio
async def test_confirmed_learn_milvus_insert_error(monkeypatch):
    monkeypatch.setattr(config_mod, "MILVUS_INSERTS_DISABLED", False)
    monkeypatch.setattr(ml, "fetch_page_text", AsyncMock(return_value="login to your bank now"))
    monkeypatch.setattr(ml, "generate_embedding", AsyncMock(return_value=np.array([0.1], dtype=np.float32)))

    async def _boom(*_a, **_k):
        raise ml.MilvusInsertError("insert_failed")

    monkeypatch.setattr(ml, "milvus_insert_async", _boom)
    out = await ml.milvus_learn_from_confirmed_block("https://phish.example/", source="appeal_deny")
    assert out["status"] == "error"
    assert out.get("reason") == "milvus_insert_failed"


@pytest.mark.asyncio
async def test_milvus_insert_async_raises_on_timeout(monkeypatch):
    monkeypatch.setattr(config_mod, "MILVUS_INSERTS_DISABLED", False)

    class _SlowColl:
        def insert(self, *_a, **_k):
            import time

            time.sleep(5)

        def flush(self):
            pass

    monkeypatch.setattr(ml, "milvus_collection", _SlowColl())

    with pytest.raises(ml.MilvusInsertError, match="timeout"):
        await ml.milvus_insert_async(np.array([0.1], dtype=np.float32), "phishing")


@pytest.mark.asyncio
async def test_milvus_insert_async_raises_on_write_error(monkeypatch):
    monkeypatch.setattr(config_mod, "MILVUS_INSERTS_DISABLED", False)

    class _BadColl:
        def insert(self, *_a, **_k):
            raise RuntimeError("milvus down")

        def flush(self):
            pass

    monkeypatch.setattr(ml, "milvus_collection", _BadColl())
    with pytest.raises(ml.MilvusInsertError, match="insert_failed"):
        await ml.milvus_insert_async(np.array([0.1], dtype=np.float32), "phishing")


@pytest.mark.asyncio
async def test_milvus_insert_async_raises_when_collection_unavailable(monkeypatch):
    monkeypatch.setattr(config_mod, "MILVUS_INSERTS_DISABLED", False)
    monkeypatch.setattr(ml, "milvus_collection", None)
    with pytest.raises(ml.MilvusInsertError, match="collection_unavailable"):
        await ml.milvus_insert_async(np.array([0.1], dtype=np.float32), "phishing")


@pytest.mark.asyncio
async def test_confirmed_learn_respects_kill_switch(monkeypatch):
    monkeypatch.setattr(config_mod, "MILVUS_INSERTS_DISABLED", True)
    insert = AsyncMock()
    monkeypatch.setattr(ml, "milvus_insert_async", insert)
    await ml.milvus_learn_from_confirmed_block("https://phish.example/", source="admin_confirm_block")
    insert.assert_not_awaited()
