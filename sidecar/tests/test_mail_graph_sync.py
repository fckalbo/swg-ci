"""ME-5: Microsoft 365 (Graph) read-only mailbox sync → .eml into the inbound watch folder."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import httpx
import pytest

from sidecar.app.mail_engine import sync_graph

NOW = datetime(2026, 11, 2, 10, 0, tzinfo=UTC)
BOX = "ceo@customer.test"


def _transport(pages: dict[str, dict], mime: dict[str, bytes], token_status=200):
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        calls.append(url)
        if "oauth2/v2.0/token" in url:
            if token_status != 200:
                return httpx.Response(token_status, json={"error_description": "AADSTS7000215: Invalid client secret"})
            return httpx.Response(200, json={"access_token": "tok"})
        assert req.headers.get("authorization") == "Bearer tok"
        if url.endswith("/$value"):
            mid = url.split("/messages/")[1].split("/")[0]
            return httpx.Response(200, content=mime[mid])
        for key, page in pages.items():
            if key in url:
                return httpx.Response(200, json=page)
        return httpx.Response(404)

    return httpx.MockTransport(handler), calls


def test_first_sync_is_backfill_bounded_and_writes_eml(tmp_path, monkeypatch):
    monkeypatch.setenv("EMAIL_EML_WATCH_DIR", str(tmp_path))
    pages = {
        "messages/delta?": {"value": [{"id": "m1"}, {"id": "m2"}, {"@removed": {}, "id": "gone"}],
                            "@odata.nextLink": "https://graph.microsoft.com/v1.0/next-page"},
        "next-page": {"value": [], "@odata.deltaLink": "https://graph.microsoft.com/v1.0/delta-token-1"},
    }
    tr, calls = _transport(pages, {"m1": b"Subject: a\r\n\r\nhttp://x.test", "m2": b"Subject: b\r\n\r\nhi"})

    async def go():
        async with httpx.AsyncClient(transport=tr) as c:
            return await sync_graph.sync_mailbox(c, "tok", BOX, None, now=NOW)

    n, link = asyncio.run(go())
    assert n == 2 and link.endswith("delta-token-1")
    assert "receivedDateTime+ge+2026-11-01T10:00:00Z" in calls[0]  # 24 h backfill, not the whole mailbox
    files = sorted(p.read_bytes() for p in tmp_path.glob("*.eml"))
    assert files == [b"Subject: a\r\n\r\nhttp://x.test", b"Subject: b\r\n\r\nhi"]
    assert not list(tmp_path.glob(".*part"))


def test_next_sync_uses_delta_link_only(tmp_path, monkeypatch):
    monkeypatch.setenv("EMAIL_EML_WATCH_DIR", str(tmp_path))
    pages = {"delta-token-1": {"value": [{"id": "m3"}], "@odata.deltaLink": "https://graph.microsoft.com/v1.0/delta-token-2"}}
    tr, calls = _transport(pages, {"m3": b"Subject: c\r\n\r\n"})

    async def go():
        async with httpx.AsyncClient(transport=tr) as c:
            return await sync_graph.sync_mailbox(c, "tok", BOX, "https://graph.microsoft.com/v1.0/delta-token-1", now=NOW)

    n, link = asyncio.run(go())
    assert n == 1 and link.endswith("delta-token-2") and "delta-token-1" in calls[0]


def test_bad_secret_is_a_clear_error(monkeypatch):
    tr, _ = _transport({}, {}, token_status=401)
    s = {"tenant_id": "11111111-1111-1111-1111-111111111111", "client_id": "22222222-2222-2222-2222-222222222222", "secret": "x"}

    async def go():
        async with httpx.AsyncClient(transport=tr) as c:
            return await sync_graph._token(c, s)

    with pytest.raises(PermissionError, match="Invalid client secret"):
        asyncio.run(go())


@pytest.mark.parametrize("body", [
    {"tenant_id": "contoso.onmicrosoft.com"}, {"client_id": "nope"},
    {"mailboxes": ["not-an-address"]}, {"mailboxes": ["a@b.c, d@e.f"]},
])
def test_validation(body):
    with pytest.raises(ValueError):
        sync_graph.validate(body)


def test_enabled_needs_all_parts():
    out = sync_graph.validate({"enabled": True, "tenant_id": "11111111-1111-1111-1111-111111111111"})
    assert out["enabled"] is False
