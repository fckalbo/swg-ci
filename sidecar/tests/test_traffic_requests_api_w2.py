"""W2-D: /traffic-requests total + search + CSV whole range with header."""

from __future__ import annotations

from datetime import datetime, timezone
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

    async def count_documents(self, q):
        return len(self.docs)

    def find(self, q, *a, **k):
        return _Cursor(list(self.docs))


@pytest.mark.asyncio
async def test_traffic_requests_returns_total(monkeypatch):
    now = datetime.now(timezone.utc)
    docs = [
        {"_id": "1", "timestamp": now, "url": "https://a.example/", "verdict": "allow", "client_ip": "10.0.0.1"},
        {"_id": "2", "timestamp": now, "url": "https://b.example/", "verdict": "block", "client_ip": "10.0.0.2"},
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
        principal=Identity(user_id="admin", tenant_id="global", claims={}, roles=["auditor"]),
    )
    assert out["total"] == 2
    assert len(out["items"]) == 2


@pytest.mark.asyncio
async def test_traffic_search_matches_url(monkeypatch):
    sf = metrics_api._traffic_search_filter("evil.example")
    assert sf is not None
    assert any("url" in clause for clause in sf["$or"])


def test_hide_noise_never_hides_blocks():
    filt = metrics_api._traffic_exclude_noise_filter(True)
    assert filt is not None
    assert {"verdict": {"$regex": r"^block", "$options": "i"}} in filt["$or"]


@pytest.mark.asyncio
async def test_traffic_csv_export_has_header_and_rows(monkeypatch):
    now = datetime.now(timezone.utc)
    docs = [
        {
            "_id": "1",
            "timestamp": now,
            "url": "https://a.example/",
            "verdict": "allow",
            "client_ip": "10.0.0.1",
            "decided_by": "allow_list",
            "ai_used": False,
        }
    ]
    monkeypatch.setattr(metrics_api.database, "mongo_collection", _Coll(docs))
    monkeypatch.setattr(metrics_api, "_mongo_tenant_filter", lambda *a, **k: {})
    monkeypatch.setattr(metrics_api, "_appliance_display_name", lambda: "lab-appliance")
    resp = await metrics_api.dashboard_traffic_requests_export(
        hours=24,
        verdict=None,
        channel=None,
        search=None,
        exclude_noise=False,
        all_tenants=False,
        principal=Identity(user_id="admin", tenant_id="global", claims={}, roles=["auditor"]),
    )
    chunks = []
    async for chunk in resp.body_iterator:
        chunks.append(chunk if isinstance(chunk, str) else chunk.decode())
    text = "".join(chunks)
    assert text.startswith("# exported_at_utc=")
    assert "appliance=lab-appliance" in text.split("\n", 1)[0]
    assert "timestamp,user_id,client_ip" in text
    assert "a.example" in text
