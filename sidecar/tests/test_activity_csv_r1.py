"""W2-D fix round 1: CSV formula injection escape + truncation notice."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sidecar.app import metrics_api
from sidecar.app.auth import Identity


class _Coll:
    def __init__(self, docs):
        self._docs = docs

    def find(self, q):
        return self

    def sort(self, *_a, **_k):
        return self

    def __aiter__(self):
        async def _gen():
            for d in self._docs:
                yield d

        return _gen()


@pytest.mark.asyncio
async def test_csv_escapes_formula_injection_values(monkeypatch):
    now = datetime.now(timezone.utc)
    docs = [
        {
            "_id": "1",
            "timestamp": now,
            "url": "https://=cmd|'/c calc'!A0.example/",
            "verdict": "block",
            "client_ip": "10.0.0.1",
            "user_id": "+1+1",
            "source_hostname": "-1+1",
            "reason": "@SUM(A1)",
            "decided_by": "block_list",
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
    # Reviewer values: leading = + - @ must be prefixed with a single quote.
    assert "'+1+1" in text
    assert "'-1+1" in text
    assert "'@SUM(A1)" in text
    assert "'=cmd|" in text or "'=cmd" in text


@pytest.mark.asyncio
async def test_csv_truncation_is_stated_in_file_and_header(monkeypatch):
    now = datetime.now(timezone.utc)
    # Keep the real product cap in the message; shrink only for this run so the test stays fast.
    cap = 100_000
    monkeypatch.setattr(metrics_api, "_TRAFFIC_CSV_CAP", 3)
    total = 5

    class _Many:
        def find(self, q):
            return self

        def sort(self, *_a, **_k):
            return self

        def __aiter__(self):
            async def _gen():
                for i in range(total):
                    yield {
                        "_id": str(i),
                        "timestamp": now,
                        "url": f"https://h{i}.example/",
                        "verdict": "allow",
                        "client_ip": "10.0.0.1",
                        "decided_by": "allow_list",
                        "ai_used": False,
                    }

            return _gen()

        async def count_documents(self, *_a, **_k):
            return total

    monkeypatch.setattr(metrics_api.database, "mongo_collection", _Many())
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
    # Header lines and final line name the truncation (reviewer form).
    assert "# truncated" in text.lower() or "truncated" in text.split("\n", 1)[0].lower()
    assert f"first 3 rows of {total}" in text or f"first {cap} rows of {total}" in text
    headers = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
    assert headers.get("x-swg-export-truncated") in ("1", "true", "yes") or any(
        "truncat" in f"{k}={v}".lower() for k, v in headers.items()
    )
