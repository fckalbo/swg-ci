"""Plan 5 final wave (I2): AI preview and exception rows are not violations outside Data leaks either.

The correlation worker never turns them into dlp.violation cases (and busy preview rules cannot push a
real violation out of its poll window); the gen-AI usage report and the DLP report do not count them as
detections. Other AI rows (block, alert) and every other channel's rows still count.
"""

from __future__ import annotations

import csv
import io
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from sidecar.app import ai_pack, config, database
from sidecar.app.ai_pack import internal_routes
from sidecar.app.correlation import events, store, worker
from sidecar.app.reporting import generators, genai

NOW = datetime.now(UTC)


def _match(doc: dict, q: dict) -> bool:
    """The small slice of Mongo matching these readers send: equality, $in, $gte/$lt, $or, $nor."""
    for k, v in q.items():
        if k == "$or":
            if not any(_match(doc, sub) for sub in v):
                return False
        elif k == "$nor":
            if any(_match(doc, sub) for sub in v):
                return False
        elif isinstance(v, dict):
            got = doc.get(k)
            for op, want in v.items():
                if op == "$in" and got not in want:
                    return False
                if op == "$gte" and not (got is not None and got >= want):
                    return False
                if op == "$lt" and not (got is not None and got < want):
                    return False
        elif doc.get(k) != v:
            return False
    return True


class _Cursor:
    def __init__(self, docs):
        self.docs = docs

    def sort(self, key, direction):
        self.docs = sorted(self.docs, key=lambda d: d[key], reverse=direction < 0)
        return self

    def limit(self, n):
        self.docs = self.docs[:n]
        return self

    def __aiter__(self):
        async def gen():
            for d in self.docs:
                yield d

        return gen()


class _Events:
    def __init__(self, docs):
        self.docs = docs
        self.queries: list[dict] = []

    def find(self, q, _proj=None):
        self.queries.append(q)
        return _Cursor([d for d in self.docs if _match(d, q)])


def _row(i: int, *, channel: str, risk_action: str, host: str = "chatgpt.com", age_s: int = 0) -> dict:
    return {"_id": f"row-{i}", "tenant_id": "global", "channel": channel, "risk_action": risk_action,
            "correlation_id": f"corr-{i}", "dest_host": host, "timestamp": NOW - timedelta(seconds=age_s),
            "scan_path": "ai_guard", "triggered_rule": "kw_aaaaaaaa"}


def _preview_flood(n: int) -> list[dict]:
    return [_row(i, channel="ai_prompt", risk_action="preview", age_s=i) for i in range(n)]


def test_the_filter_names_exactly_what_the_guard_writes_for_a_preview_and_an_exception():
    assert ai_pack.NOT_A_VIOLATION_CHANNEL == internal_routes.EVENT_CHANNEL
    ident = {"source": "ip"}
    base = {"id": "9f1c7d0e-2b7e-4c57-9c35-0d1f0a7b9a44", "ts": time.time(), "app": "chatgpt",
            "host": "chatgpt.com", "client_ip": "10.0.0.5", "identity": ident}
    shape = internal_routes.Event.model_construct
    preview = shape(**base, decision="allow", mode="preview", exception=None)
    excepted = shape(**base, decision="allow", mode="enforce", exception="ex_aaaaaaaa")
    assert {internal_routes._risk_action(preview), internal_routes._risk_action(excepted)} == set(
        ai_pack.NOT_A_VIOLATION_ACTIONS)
    assert internal_routes._risk_action(shape(**base, decision="record")) not in ai_pack.NOT_A_VIOLATION_ACTIONS
    assert internal_routes._risk_action(shape(**base, decision="block")) not in ai_pack.NOT_A_VIOLATION_ACTIONS


@pytest.mark.asyncio
async def test_preview_and_exception_rows_open_no_case_and_cannot_hide_a_real_violation(monkeypatch):
    limit = int(config.CORRELATOR_DLP_POLL_LIMIT)
    rows = _preview_flood(limit + 5)
    rows.append(_row(900, channel="ai_prompt", risk_action="exception", age_s=1))
    real = _row(901, channel="ai_prompt", risk_action="block", age_s=limit + 60)  # older than every preview row
    tap = _row(902, channel="tap_stream", risk_action="alert", age_s=limit + 70)
    rows += [real, tap]
    coll = _Events(rows)
    monkeypatch.setattr(database, "dlp_events_collection", coll)
    monkeypatch.setattr(store, "get_by_trace", AsyncMock(return_value=None))
    emit = AsyncMock()
    monkeypatch.setattr(events, "emit_event", emit)

    assert await worker._ingest_dlp_recent() == 2
    joined = [c.kwargs["trace_id"] for c in emit.call_args_list]
    assert joined == ["corr-901", "corr-902"]
    assert all(c.kwargs["kind"] == "dlp.violation" for c in emit.call_args_list)


@pytest.mark.asyncio
async def test_a_preview_row_on_another_channel_is_not_dropped(monkeypatch):
    """The filter is scoped to the AI guard's channel: no other channel's row changes meaning."""
    coll = _Events([_row(1, channel="tap_stream", risk_action="preview")])
    monkeypatch.setattr(database, "dlp_events_collection", coll)
    monkeypatch.setattr(store, "get_by_trace", AsyncMock(return_value=None))
    monkeypatch.setattr(events, "emit_event", AsyncMock())
    assert await worker._ingest_dlp_recent() == 1


@pytest.mark.asyncio
async def test_the_genai_report_does_not_count_preview_or_exception_rows(monkeypatch):
    class _NoVisits:
        def aggregate(self, _pipeline):
            return _Cursor([])

    rows = [_row(1, channel="ai_prompt", risk_action="preview"),
            _row(2, channel="ai_prompt", risk_action="exception"),
            _row(3, channel="ai_prompt", risk_action="block"),
            _row(4, channel="ai_prompt", risk_action="alert"),
            _row(5, channel="ai_prompt", risk_action="preview", host="gemini.google.com")]
    monkeypatch.setattr(database, "mongo_collection", _NoVisits(), raising=False)
    monkeypatch.setattr(database, "dlp_events_collection", _Events(rows), raising=False)
    now = time.time()
    data = await genai.genai_query("global", now - 3600, now)
    assert data["dlp_only"] == {"chatgpt.com": 2}
    assert data["dlp_error"] is None


@pytest.mark.asyncio
async def test_the_dlp_report_does_not_count_preview_or_exception_rows(monkeypatch):
    rows = [_row(1, channel="ai_prompt", risk_action="preview"),
            _row(2, channel="ai_prompt", risk_action="exception"),
            _row(3, channel="ai_prompt", risk_action="block"),
            _row(4, channel="tap_stream", risk_action="alert")]
    monkeypatch.setattr(database, "dlp_events_collection", _Events(rows), raising=False)
    now = time.time()
    body, _ctype = await generators.generate_dlp(tenant_id="global", from_ts=now - 3600, to_ts=now, fmt="csv",
                                                 manifest_note="")
    table = {r[0]: r[1] for r in csv.reader(io.StringIO(body.decode())) if len(r) >= 2}
    assert table["total_events"] == "2"
    assert "risk_action:preview" not in table and "risk_action:exception" not in table
    assert table["risk_action:block"] == "1" and table["risk_action:alert"] == "1"
