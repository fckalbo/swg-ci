"""W3-C3 / F-054: Activity from/to date range up to retention, dates on rows, range in CSV header."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from sidecar.app import metrics_api
from sidecar.app.auth import Identity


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
        self.last_query = None

    async def count_documents(self, q):
        self.last_query = q
        return len(self.docs)

    def find(self, q, *a, **k):
        self.last_query = q
        return _Cursor(list(self.docs))


def _principal():
    return Identity(user_id="samira", tenant_id="global", claims={}, roles=["auditor"])


@pytest.mark.asyncio
async def test_traffic_requests_accepts_from_to_ten_day_window(monkeypatch):
    """Samira job 6: export/search over 10 days must not be capped at 168 hours."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=10)
    docs = [
        {
            "_id": "1",
            "timestamp": start + timedelta(days=1),
            "url": "https://example.com/a",
            "verdict": "allow",
            "client_ip": "10.213.0.9",
        },
        {
            "_id": "2",
            "timestamp": now - timedelta(hours=1),
            "url": "https://example.com/b",
            "verdict": "block",
            "client_ip": "10.213.0.10",
        },
    ]
    coll = _Coll(docs)
    monkeypatch.setattr(metrics_api.database, "mongo_collection", coll)
    monkeypatch.setattr(metrics_api, "_mongo_tenant_filter", lambda *a, **k: {})
    monkeypatch.setattr(metrics_api.config, "TRAFFIC_RETENTION_DAYS", 30)

    out = await metrics_api.dashboard_traffic_requests(
        hours=24,
        limit=50,
        verdict=None,
        channel=None,
        search="example.com",
        after_id=None,
        exclude_noise=False,
        all_tenants=False,
        from_ts=start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        to_ts=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        principal=_principal(),
    )
    assert out["total"] == 2
    assert "from" in out and "to" in out
    # Query must use the absolute window, not a rolling 168h cap.
    q = coll.last_query
    assert q is not None
    ts_clause = q["$and"][0]["timestamp"]
    assert "$gte" in ts_clause
    assert "$lte" in ts_clause or "$lt" in ts_clause
    span = (ts_clause.get("$lte") or ts_clause.get("$lt")) - ts_clause["$gte"]
    assert span >= timedelta(days=9)


@pytest.mark.asyncio
async def test_traffic_row_includes_full_timestamp(monkeypatch):
    now = datetime(2026, 12, 1, 15, 30, 0, tzinfo=timezone.utc)
    docs = [
        {
            "_id": "1",
            "timestamp": now,
            "url": "https://example.com/",
            "verdict": "allow",
            "client_ip": "10.213.0.9",
        }
    ]
    monkeypatch.setattr(metrics_api.database, "mongo_collection", _Coll(docs))
    monkeypatch.setattr(metrics_api, "_mongo_tenant_filter", lambda *a, **k: {})
    out = await metrics_api.dashboard_traffic_requests(
        hours=24,
        limit=50,
        verdict=None,
        channel=None,
        search=None,
        after_id=None,
        exclude_noise=False,
        all_tenants=False,
        from_ts=None,
        to_ts=None,
        principal=_principal(),
    )
    assert out["items"][0]["timestamp"].startswith("2026-12-01T15:30:00")


@pytest.mark.asyncio
async def test_traffic_csv_header_states_from_to_range(monkeypatch):
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=10)
    docs = [
        {
            "_id": "1",
            "timestamp": now,
            "url": "https://example.com/",
            "verdict": "allow",
            "client_ip": "10.213.0.9",
            "decided_by": "allow_list",
            "ai_used": False,
        }
    ]
    monkeypatch.setattr(metrics_api.database, "mongo_collection", _Coll(docs))
    monkeypatch.setattr(metrics_api, "_mongo_tenant_filter", lambda *a, **k: {})
    monkeypatch.setattr(metrics_api, "_appliance_display_name", lambda: "lab-appliance")
    monkeypatch.setattr(metrics_api.config, "TRAFFIC_RETENTION_DAYS", 30)

    resp = await metrics_api.dashboard_traffic_requests_export(
        hours=24,
        verdict=None,
        channel=None,
        search="example.com",
        exclude_noise=False,
        all_tenants=False,
        from_ts=start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        to_ts=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        principal=_principal(),
    )
    chunks = []
    async for chunk in resp.body_iterator:
        chunks.append(chunk if isinstance(chunk, str) else chunk.decode())
    header = "".join(chunks).split("\n", 1)[0]
    assert "from=" in header
    assert "to=" in header
    assert "timezone=UTC" in header or "exported_at_utc=" in header


@pytest.mark.asyncio
async def test_traffic_range_rejects_beyond_retention(monkeypatch):
    monkeypatch.setattr(metrics_api.database, "mongo_collection", _Coll([]))
    monkeypatch.setattr(metrics_api, "_mongo_tenant_filter", lambda *a, **k: {})
    monkeypatch.setattr(metrics_api.config, "TRAFFIC_RETENTION_DAYS", 30)
    now = datetime.now(timezone.utc)
    with pytest.raises(Exception) as ei:
        await metrics_api.dashboard_traffic_requests(
            hours=24,
            limit=50,
            verdict=None,
            channel=None,
            search=None,
            after_id=None,
            exclude_noise=False,
            all_tenants=False,
            from_ts=(now - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            to_ts=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            principal=_principal(),
        )
    # FastAPI HTTPException or ValueError — must not silently widen past retention.
    status = getattr(ei.value, "status_code", None)
    assert status in (400, 422) or "retention" in str(ei.value).lower()
