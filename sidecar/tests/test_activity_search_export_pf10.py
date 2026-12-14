"""W2-PF10 (persona Samira, findings 20 and 21): the Activity list and its CSV export apply exactly the
filters they state, and a row the filter answered from its cache says what decided it.

Finding 20. On the proof box the site search did nothing while "Hide background noise" was ticked (the
default) and the CSV header then said ``search=example.com`` over all 496 rows. The list and the export add
each filter with ``dict.update``: the search, the channel ("web": web or no channel) and the noise filter are
each a top-level ``$or``, so the last one replaced the others. ``example.com`` was never noise.

Ruling: a search the admin typed is applied, and it shows every matching row: the noise filter does not hide
a site, person or address the admin asked for (``noise_filter`` says so in the answer and in the CSV header).

Finding 21 (sidecar half). A row the filter decided from its verdict cache says ``decided_by=l2_cache``; the
filter now also sends why that verdict was cached (``cached_from``), which the row keeps.

The fake collection here evaluates the Mongo operators the routes use; the earlier fakes ignored the query.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import classifier_io, classifier_routes, database, metrics_api
from sidecar.app.auth import Identity, set_identity_context

AUDITOR = Identity(user_id="samira", tenant_id="global", claims={}, roles=["auditor"])
NOW = datetime.now(timezone.utc)


def _match(doc: dict[str, Any], q: dict[str, Any]) -> bool:
    for key, cond in q.items():
        if key == "$or":
            if not any(_match(doc, c) for c in cond):
                return False
        elif key == "$and":
            if not all(_match(doc, c) for c in cond):
                return False
        elif key == "$nor":
            if any(_match(doc, c) for c in cond):
                return False
        elif not _field(doc.get(key), cond, key in doc):
            return False
    return True


def _field(value: Any, cond: Any, present: bool) -> bool:
    if not isinstance(cond, dict):
        return value == cond
    for op, arg in cond.items():
        if op == "$regex":
            flags = re.I if "i" in str(cond.get("$options") or "") else 0
            if value is None or not re.search(arg, str(value), flags):
                return False
        elif op == "$options":
            continue
        elif op == "$gte":
            if value is None or value < arg:
                return False
        elif op == "$lt":
            if value is None or not value < arg:
                return False
        elif op == "$exists":
            if bool(arg) != present:
                return False
        else:
            raise AssertionError(f"operator {op} not modelled")
    return True


class _Cursor:
    def __init__(self, docs):
        self._docs = docs

    def sort(self, *a, **k):
        return self

    def limit(self, n):
        self._docs = self._docs[:n]
        return self

    def __aiter__(self):
        async def _gen():
            for d in self._docs:
                yield d

        return _gen()


class _Coll:
    def __init__(self, docs):
        self.docs = docs
        self.queries: list[dict] = []

    async def count_documents(self, q):
        self.queries.append(q)
        return sum(1 for d in self.docs if _match(d, q))

    def find(self, q, *a, **k):
        self.queries.append(q)
        return _Cursor([d for d in self.docs if _match(d, q)])


def _doc(i: int, url: str, verdict: str = "allow", **extra) -> dict:
    return {"_id": f"{i:024x}", "timestamp": NOW - timedelta(minutes=i), "url": url, "verdict": verdict,
            "client_ip": "10.0.3.2", "tenant_id": "global", "channel": "web", "decided_by": "l2_cache", **extra}


def _box() -> list[dict]:
    """What the proof box held, in small: example.com visits among other traffic and background noise."""
    docs = [
        _doc(1, "http://example.com", "allow", decided_by="allow_list"),
        _doc(2, "http://example.com", "block"),
        _doc(3, "https://example.com:22", "block", decided_by="port_refused"),
        _doc(4, "https://example.com", "allow", decided_by="connect_policy", reason="inspected; whitelist"),
        _doc(5, "http://example.com/a", "allow"),
        _doc(6, "http://a.b.cdn.example.com/x.js", "allow"),       # 4 labels: noise unless searched for
        _doc(7, "http://example.com/mail", "allow", channel="email"),  # another channel
    ]
    docs += [_doc(10 + i, f"https://site{i}.example.org/", "allow") for i in range(30)]
    docs += [_doc(50, "http://localhost/health", "allow"), _doc(51, "http://x.invalid/", "allow"),
             _doc(52, "http://127.0.0.1/", "allow", client_ip="127.0.0.1")]
    return docs


@pytest.fixture
def box(monkeypatch):
    coll = _Coll(_box())
    monkeypatch.setattr(metrics_api.database, "mongo_collection", coll)
    return coll


async def _list(**kw):
    args = dict(hours=24, limit=500, verdict=None, channel="web", search=None, after_id=None, exclude_noise=True,
                all_tenants=False, principal=AUDITOR)
    args.update(kw)
    return await metrics_api.dashboard_traffic_requests(**args)


async def _export(**kw) -> tuple[str, list[str]]:
    args = dict(hours=24, verdict=None, channel="web", search=None, exclude_noise=True, all_tenants=False,
                principal=AUDITOR)
    args.update(kw)
    resp = await metrics_api.dashboard_traffic_requests_export(**args)
    text = "".join([c if isinstance(c, str) else c.decode() async for c in resp.body_iterator])
    lines = text.splitlines()
    return lines[0], [ln for ln in lines[2:] if ln and not ln.startswith("#")]


def _hosts(items) -> list[str]:
    return [it["url"] for it in items]


# ---- finding 20: the search is applied, with the default filters


@pytest.mark.asyncio
async def test_a_search_with_the_default_filters_returns_only_the_matches(box) -> None:
    out = await _list(search="example.com")
    urls = _hosts(out["items"])
    assert urls and all("example.com" in u for u in urls), urls
    assert out["total"] == len(urls) == 6, urls          # 5 web visits + the deep subdomain; not the email row
    assert out["noise_filter"] == "off_for_search"


@pytest.mark.asyncio
async def test_a_search_is_not_dropped_by_the_channel_filter(box) -> None:
    out = await _list(search="example.com", exclude_noise=False)
    assert all("example.com" in u for u in _hosts(out["items"]))
    assert "http://example.com/mail" not in _hosts(out["items"]), "the web channel still applies"
    out = await _list(search="example.com", exclude_noise=False, channel="all")
    assert "http://example.com/mail" in _hosts(out["items"])


@pytest.mark.asyncio
async def test_without_a_search_the_noise_filter_still_applies_and_never_hides_a_block(box) -> None:
    out = await _list()
    urls = _hosts(out["items"])
    assert not any(n in u for u in urls for n in ("localhost", ".invalid", "127.0.0.1", "cdn.example.com")), urls
    assert "http://example.com" in urls and "https://example.com:22" in urls
    assert out["noise_filter"] == "applied" and out["total"] == len(urls)
    out = await _list(exclude_noise=False)
    assert out["noise_filter"] == "off" and out["total"] == 39


def test_example_com_is_not_background_noise() -> None:
    noise = metrics_api._traffic_exclude_noise_filter(True)
    for url in ("http://example.com", "http://example.com/a", "https://example.com", "http://www.example.com/x"):
        assert _match({"url": url, "verdict": "allow", "client_ip": "10.0.3.2"}, noise), url
    for url in ("http://localhost/", "http://x.invalid/", "http://a.b.cdn.example.com/x"):
        assert not _match({"url": url, "verdict": "allow", "client_ip": "10.0.3.2"}, noise), url


# ---- finding 20: the CSV header says exactly what the file holds


@pytest.mark.asyncio
async def test_the_export_holds_exactly_what_its_header_says(box) -> None:
    header, rows = await _export(search="example.com")
    assert "search=example.com" in header
    assert "exclude_noise=False" in header and "noise_filter=off_for_search" in header, header
    assert len(rows) == 6 and all("example.com" in r for r in rows), rows
    listed = await _list(search="example.com")
    assert len(rows) == listed["total"], "the file and the screen agree"

    header, rows = await _export()
    assert "search=;" in header and "exclude_noise=True" in header and "noise_filter=applied" in header, header
    assert not any("localhost" in r or ".invalid" in r for r in rows)
    assert len(rows) == (await _list())["total"]


@pytest.mark.asyncio
async def test_every_filter_combination_agrees_between_list_header_and_file(box) -> None:
    for search in (None, "example.com", "10.0.3.2", "site1"):
        for noise in (True, False):
            for channel in ("web", "all", "email"):
                for verdict in (None, "block", "allow"):
                    listed = await _list(search=search, exclude_noise=noise, channel=channel, verdict=verdict)
                    header, rows = await _export(search=search, exclude_noise=noise, channel=channel, verdict=verdict)
                    assert len(rows) == listed["total"], (search, noise, channel, verdict, header)
                    if search:
                        assert all(search in r for r in rows), (search, rows)


# ---- finding 21: a cached row keeps why it was cached


def _edge(rid: str, **extra) -> dict:
    rec = {"ts_ms": 1, "client_ip": "10.0.3.2", "method": "GET", "host": "tiktok.com", "port": 443,
           "scheme": "https", "path_hash": "ab" * 32, "verdict": "block", "decided_by": "l2_cache",
           "status": 403, "response_flags": "-", "bytes_out": 0, "request_id": "", "record_id": rid}
    rec.update(extra)
    return rec


@pytest.fixture
def rows(monkeypatch):
    from sidecar.tests.coalesce_fakes import ClockRedis
    from sidecar.tests.test_activity_completeness import _MemMongo

    mongo = _MemMongo()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", ClockRedis())
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    monkeypatch.setattr(classifier_routes, "bind_classify_source", AsyncMock(return_value=("(no user)", MagicMock())))
    set_identity_context("global", "envoy-wasm")
    return mongo.docs


async def _ingest(records):
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"jwt_token": "x", "records": records})
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(
        req, tasks, Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"]))
    for task in list(tasks.tasks):
        await task()
    return out


@pytest.mark.asyncio
async def test_a_cached_row_keeps_the_reason_it_was_cached_for(rows) -> None:
    await _ingest([
        _edge("a" * 32, cached_from="block_list"),
        _edge("b" * 32, verdict="allow", status=200, host="example.com", cached_from="allow_list"),
        _edge("c" * 32),                                    # an older filter: no reason sent
        _edge("d" * 32, cached_from="<script>"),            # not a known reason: not kept
    ])
    assert [r.get("cached_from") for r in rows] == ["block_list", "allow_list", None, None]
    assert all(r["decided_by"] == "l2_cache" for r in rows), "how it was decided stays l2_cache"


def test_the_list_and_the_export_carry_the_cached_reason() -> None:
    item = metrics_api._traffic_item_from_doc(_doc(1, "https://tiktok.com", "block", cached_from="block_list"))
    assert item["cached_from"] == "block_list"
    assert metrics_api._traffic_item_from_doc(_doc(2, "https://a.example"))["cached_from"] is None


@pytest.mark.asyncio
async def test_the_export_has_a_cached_from_column(monkeypatch) -> None:
    coll = _Coll([_doc(1, "https://tiktok.com", "block", cached_from="block_list")])
    monkeypatch.setattr(metrics_api.database, "mongo_collection", coll)
    resp = await metrics_api.dashboard_traffic_requests_export(
        hours=24, verdict=None, channel="all", search=None, exclude_noise=False, all_tenants=False, principal=AUDITOR)
    lines = "".join([c if isinstance(c, str) else c.decode() async for c in resp.body_iterator]).splitlines()
    cols = lines[1].split(",")
    assert cols[-1] == "cached_from", cols
    assert lines[2].split(",")[-1] == "block_list"
    assert cols[:13] == ["timestamp", "user_id", "client_ip", "source_hostname", "os_user", "destination", "verdict",
                         "decided_by", "ai_used", "dup_count", "reason", "status", "url"], "earlier columns unchanged"
