"""Phase 4 / X7: gen-AI usage report (licensed add-on)."""

from __future__ import annotations

import csv
import io
import time

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database
from sidecar.app.reporting import genai, runner
from sidecar.app.reporting.catalog import get_report


class _Cursor:
    def __init__(self, docs):
        self.docs = docs

    def limit(self, _n):
        return self

    def __aiter__(self):
        async def gen():
            for d in self.docs:
                yield d

        return gen()


class _Visits:
    """Applies the real $regex the report sends, then groups like Mongo would."""

    def __init__(self, docs):
        self.docs = docs
        self.match = None

    def aggregate(self, pipeline):
        import re

        self.match = pipeline[0]["$match"]
        rx = re.compile(self.match["url"]["$regex"], re.I)
        groups: dict[tuple, int] = {}
        for d in self.docs:
            if d["tenant_id"] != self.match["tenant_id"] or not rx.search(d["url"]):
                continue
            k = (d["url"], d.get("user_id"), d["verdict"])
            groups[k] = groups.get(k, 0) + 1
        return _Cursor([{"_id": {"url": u, "user": us, "verdict": v}, "n": n} for (u, us, v), n in groups.items()])


class _Dlp:
    def __init__(self, docs):
        self.docs = docs

    def find(self, q, _proj=None):
        return _Cursor([d for d in self.docs if d["tenant_id"] == q["tenant_id"]])


VISITS = [
    {"tenant_id": "t1", "url": "https://chatgpt.com/c/abc", "user_id": "alice", "verdict": "allow"},
    {"tenant_id": "t1", "url": "https://chatgpt.com/backend-api", "user_id": "alice", "verdict": "allow"},
    {"tenant_id": "t1", "url": "chat.openai.com/", "user_id": "bob", "verdict": "block"},
    {"tenant_id": "t1", "url": "https://claude.ai/new", "user_id": "bob", "verdict": "rbi"},
    {"tenant_id": "t1", "url": "https://www.bing.com/search?q=x", "user_id": "bob", "verdict": "allow"},
    {"tenant_id": "t1", "url": "https://notchatgpt.com/", "user_id": "eve", "verdict": "allow"},
    {"tenant_id": "t1", "url": "https://example.com/?u=chatgpt.com", "user_id": "eve", "verdict": "allow"},
    {"tenant_id": "t2", "url": "https://chatgpt.com/", "user_id": "other-tenant", "verdict": "allow"},
]
DLP = [
    {"tenant_id": "t1", "dest_host": "chatgpt.com"},
    {"tenant_id": "t1", "dest_host": "gemini.google.com"},
    {"tenant_id": "t1", "dest_host": "dropbox.com"},
]


@pytest.fixture
def stores(monkeypatch):
    visits = _Visits(VISITS)
    monkeypatch.setattr(database, "mongo_collection", visits, raising=False)
    monkeypatch.setattr(database, "dlp_events_collection", _Dlp(DLP), raising=False)
    return visits


@pytest.mark.asyncio
async def test_counts_apps_users_and_dlp(stores):
    now = time.time()
    data = await genai.genai_query("t1", now - 3600, now)
    per = data["per_app"]
    assert per["chatgpt.com"]["total"] == 2 and per["chatgpt.com"]["users"] == 1
    assert per["chatgpt.com"]["dlp"] == 1
    assert per["openai.com"]["block"] == 1  # chat.openai.com → openai.com
    assert per["claude.ai"]["rbi"] == 1
    assert "bing.com" not in per  # web search excluded
    assert data["total"] == 4  # notchatgpt.com, query-string mention and other tenant ignored
    assert data["dlp_only"] == {"gemini.google.com": 1}
    assert data["distinct_users"] == 2
    assert stores.match["tenant_id"] == "t1"


def test_app_for_host_longest_match():
    apps = ["openai.com", "chatgpt.com", "google.com", "gemini.google.com"]
    assert genai.app_for_host("gemini.google.com", apps) == "gemini.google.com"
    assert genai.app_for_host("cdn.chatgpt.com", apps) == "chatgpt.com"
    assert genai.app_for_host("evilchatgpt.com", apps) is None


@pytest.mark.asyncio
async def test_csv_has_app_and_user_sections(stores):
    now = time.time()
    body, ctype = await genai.generate_genai_usage(
        tenant_id="t1", from_ts=now - 3600, to_ts=now, fmt="csv", manifest_note="n"
    )
    assert ctype == "text/csv"
    rows = list(csv.reader(io.StringIO(body.decode())))
    flat = [",".join(r) for r in rows]
    assert "section,By app" in flat and any(r.startswith("section,Top users") for r in flat)
    assert any(r.startswith("chatgpt.com,2,1,2,0,0,0,1") for r in flat)


@pytest.mark.asyncio
async def test_lookup_failure_is_not_a_clean_zero(monkeypatch):
    class Boom:
        def aggregate(self, _p):
            raise RuntimeError("mongo down")

    monkeypatch.setattr(database, "mongo_collection", Boom(), raising=False)
    now = time.time()
    body, _ = await genai.generate_genai_usage(
        tenant_id="t1", from_ts=now - 60, to_ts=now, fmt="html", manifest_note="n"
    )
    assert b"FAILED" in body and b"not a clean zero" in body


def test_catalog_marks_licensed():
    assert get_report("genai_usage")["licensed_feature"] == "genai_usage_report"


@pytest.mark.asyncio
async def test_runner_refuses_without_licence(monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)

    class Ctx:
        def has_feature(self, f):
            return False

    async def ctx(**_k):
        return Ctx()

    from sidecar.app.licensing import guard

    monkeypatch.setattr(guard, "get_license_context", ctx)
    assert await runner._licensed("genai_usage_report") is False
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    assert await runner._licensed("genai_usage_report") is True
