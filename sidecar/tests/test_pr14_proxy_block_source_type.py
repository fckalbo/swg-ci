"""PR14: proxy.block emit + source_type live|seed + person DOMAIN/user."""

from __future__ import annotations

import pytest

from sidecar.app.correlation import store
from sidecar.app.correlation.proxy_emit import _host_from_url


def test_normalize_person_domain_slash() -> None:
    assert store.normalize_person("CORP/Administrator") == r"CORP\Administrator"
    assert store.normalize_person(r"CORP\Administrator") == r"CORP\Administrator"
    assert store.normalize_person("alice") == "alice"
    assert store.normalize_person(None) is None


def test_host_from_url() -> None:
    assert _host_from_url("http://freewebcounter.com/") == "freewebcounter.com"
    assert _host_from_url("freewebcounter.com") == "freewebcounter.com"


@pytest.mark.asyncio
async def test_source_type_seed_vs_live(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.tests.test_correlation_m2 import _FakeCasesColl
    from sidecar.app import database

    coll = _FakeCasesColl()
    monkeypatch.setattr(database, "investigation_cases_collection", coll)
    tid = "trace-pr14-st"
    await store.upsert_from_event(
        {
            "trace_id": tid,
            "tenant_id": "global",
            "kind": "dns.block",
            "host": "seed.example",
            "source_type": "seed",
            "summary": "operator seed",
            "ts": 1.0,
        }
    )
    doc = await store.upsert_from_event(
        {
            "trace_id": tid,
            "tenant_id": "global",
            "kind": "proxy.block",
            "host": "evil.example",
            "verdict": "block",
            "source_type": "live",
            "summary": "proxy block",
            "ts": 2.0,
        }
    )
    ser = store.serialize_case(doc)
    assert ser is not None
    types = {e["kind"]: e.get("source_type") for e in ser["timeline"]}
    assert types["dns.block"] == "seed"
    assert types["proxy.block"] == "live"
    assert store.source_tab_for_kind("proxy.block") == "proxy"
