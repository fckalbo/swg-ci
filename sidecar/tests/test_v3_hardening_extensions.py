"""V3 hardening extensions — ReDoS guards, streaming edge cases, purge semantics."""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator

import pytest

from sidecar.app.dlp.body import read_fast_path_stream
from sidecar.app.dlp.custom_rules import validate_regex_pattern


async def _iter_bytes(chunks: list[bytes]) -> AsyncIterator[bytes]:
    for chunk in chunks:
        yield chunk


@pytest.mark.asyncio
async def test_read_fast_path_stream_exact_budget_no_remainder() -> None:
    data = b"hello"
    head, tail = await read_fast_path_stream(_iter_bytes([data]), max_sync_bytes=5)
    assert head == b"hello"
    assert tail is None


@pytest.mark.asyncio
async def test_read_fast_path_stream_splits_oversized_chunk() -> None:
    chunk = b"a" * 10
    head, tail = await read_fast_path_stream(_iter_bytes([chunk]), max_sync_bytes=4)
    assert head == b"aaaa"
    assert tail is not None
    rest = b""
    async for piece in tail:
        rest += piece
    assert rest == b"aaaaaa"


@pytest.mark.asyncio
async def test_read_fast_path_stream_skips_empty_chunks() -> None:
    head, tail = await read_fast_path_stream(_iter_bytes([b"", b"ok", b""]), max_sync_bytes=8)
    assert head == b"ok"
    assert tail is None


def test_validate_regex_pattern_rejects_redos_nested_quantifier() -> None:
    evil = r"(a+)+$"
    with pytest.raises(ValueError, match="ReDoS"):
        validate_regex_pattern(evil)


def test_validate_regex_pattern_accepts_linear_pattern() -> None:
    compiled = validate_regex_pattern(r"ACME-ID-\d{5}")
    assert compiled.search("employee ACME-ID-12345 ok")


def test_validate_regex_pattern_rejects_empty() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        validate_regex_pattern("   ")


def test_validate_regex_pattern_rejects_oversized() -> None:
    with pytest.raises(ValueError, match="2048"):
        validate_regex_pattern("a" * 2049)


@pytest.mark.asyncio
async def test_read_fast_path_stream_zero_budget_tail() -> None:
    """When max_sync_bytes=0, entire first chunk becomes remainder stream."""
    chunk = b"payload"
    head, tail = await read_fast_path_stream(_iter_bytes([chunk]), max_sync_bytes=0)
    assert head == b""
    assert tail is not None
    rest = b""
    async for piece in tail:
        rest += piece
    assert rest == b"payload"


@pytest.mark.asyncio
async def test_read_fast_path_stream_empty_input() -> None:
    """Empty body stream yields zero-length head and no remainder iterator."""
    head, tail = await read_fast_path_stream(_iter_bytes([]), max_sync_bytes=64)
    assert head == b""
    assert tail is None


def test_validate_regex_pattern_rejects_alternation_quantifier() -> None:
    with pytest.raises(ValueError, match="ReDoS"):
        validate_regex_pattern(r"(a|aa)+$")


def test_validate_regex_pattern_rejects_budget_exceeding_pattern() -> None:
    """Patterns that pass structural checks but backtrack on canary input."""
    with pytest.raises(ValueError, match="ReDoS"):
        validate_regex_pattern(r"(a|a)*b")


def test_validate_regex_pattern_rejects_none() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        validate_regex_pattern(None)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_read_fast_path_stream_rejects_negative_budget() -> None:
    with pytest.raises(ValueError, match="max_sync_bytes"):
        await read_fast_path_stream(_iter_bytes([b"x"]), max_sync_bytes=-1)


def test_listeners_template_access_log_format_nested() -> None:
    """Envoy v3 StdoutAccessLog requires log_format inside typed_config."""
    from pathlib import Path
    from jinja2 import Environment, FileSystemLoader

    tpl_dir = Path(__file__).resolve().parents[1] / "app" / "templates"
    env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=False)
    rendered = env.get_template("listeners.yaml.j2").render(edge_policy_wasm_config="{}")
    assert re.search(
        r'typed_config:\n\s+"@type": type\.googleapis\.com/envoy\.extensions\.access_loggers\.stream\.v3\.StdoutAccessLog\n\s+log_format:',
        rendered,
    )


def test_json_unterminated_boundary_handling() -> None:
    from sidecar.app.dlp.classifier_io import parse_dlp_chunk_json

    out = parse_dlp_chunk_json('{"verdict":"block","score":')
    assert out["verdict"] == "error"
    assert out["reason"] == "malformed_json"


@pytest.mark.asyncio
async def test_mongo_aggregate_authenticated_purge(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config as config_mod
    from sidecar.app import database as database_mod

    calls = {"ping": 0, "aggregate": 0}

    class FakeColl:
        def aggregate(self, pipeline):
            calls["aggregate"] += 1

            async def _gen():
                yield {"_id": "RULE_X", "count": 3}

            return _gen()

    class FakeAdmin:
        async def command(self, name: str):
            calls["ping"] += 1
            assert name == "ping"

    class FakeDB:
        def __getitem__(self, coll: str):
            assert coll == "dlp_events"
            return FakeColl()

    class FakeClient:
        admin = FakeAdmin()

        def __getitem__(self, dbname: str):
            assert dbname == "swg"
            return FakeDB()

    monkeypatch.setattr(database_mod, "mongo_client", FakeClient())
    monkeypatch.setattr(config_mod, "MONGODB_ROOT_PASSWORD", "secret")
    monkeypatch.setattr(config_mod, "MONGODB_URI", "mongodb://user:pass@host:27017/?authSource=admin")

    rows = await database_mod.authenticated_aggregate("dlp_events", [{"$match": {}}])
    assert calls["ping"] == 1
    assert calls["aggregate"] == 1
    assert rows[0]["_id"] == "RULE_X"


def test_parse_dlp_chunk_json_rejects_oversize_bytes() -> None:
    from sidecar.app.dlp.classifier_io import parse_dlp_chunk_json

    out = parse_dlp_chunk_json(b"x" * 5000)
    assert out["verdict"] == "error"
    assert out["reason"] == "payload_too_large"


def test_parse_dlp_chunk_json_rejects_oversize_text() -> None:
    from sidecar.app.dlp.classifier_io import parse_dlp_chunk_json

    out = parse_dlp_chunk_json('{"v":"' + ("a" * 5000) + '"}')
    assert out["verdict"] == "error"
    assert out["reason"] == "payload_too_large"


@pytest.mark.asyncio
async def test_authenticated_collection_rejects_blank_name(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database as database_mod

    class FakeClient:
        def __getitem__(self, _):
            return {}

    monkeypatch.setattr(database_mod, "mongo_client", FakeClient())
    assert database_mod.authenticated_collection("") is None
    assert database_mod.authenticated_collection("   ") is None


@pytest.mark.asyncio
async def test_authenticated_aggregate_rejects_non_list_pipeline(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database as database_mod

    class FakeColl:
        def aggregate(self, _):
            async def _gen():
                yield {}

            return _gen()

    class FakeDB:
        def __getitem__(self, _):
            return FakeColl()

    class FakeClient:
        def __getitem__(self, _):
            return FakeDB()

    monkeypatch.setattr(database_mod, "mongo_client", FakeClient())
    with pytest.raises(ValueError, match="pipeline must be a list"):
        await database_mod.authenticated_aggregate("dlp_events", {})


@pytest.mark.asyncio
async def test_metrics_last_good_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import datetime, timedelta, timezone

    from sidecar.app import metrics_api as metrics_mod

    stale_at = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    metrics_mod._metrics_cache.clear()
    metrics_mod._metrics_cache.update(
        {
            "tenant": "global",
            "payload": None,
            "ts": 0.0,
            "last_good": {"total_requests_24h": 999, "last_good_updated_at": stale_at},
            "last_good_updated_at": stale_at,
        }
    )

    async def _fail(_principal: object) -> dict:
        raise ConnectionError("mongo down")

    monkeypatch.setattr(metrics_mod, "_compute_dashboard_metrics", _fail)

    class Principal:
        tenant_id = "global"
        roles = ["auditor"]

    # all_tenants is the first parameter now; pass both by name.
    out = await metrics_mod.dashboard_metrics(all_tenants=False, principal=Principal())  # type: ignore[arg-type]
    assert out.get("error") is True
    assert out.get("degraded") is True
    assert out["total_requests_24h"] == 0


@pytest.mark.asyncio
async def test_cursor_cleanup_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database as database_mod

    closed = {"n": 0}

    class SlowCursor:
        def __init__(self) -> None:
            self._n = 0

        def __aiter__(self):
            return self

        async def __anext__(self):
            self._n += 1
            await asyncio.sleep(60)
            return {"_id": "x"}

        async def close(self) -> None:
            closed["n"] += 1

    class FakeColl:
        def aggregate(self, _pipeline):
            return SlowCursor()

    class FakeDB:
        def __getitem__(self, _):
            return FakeColl()

    class FakeClient:
        admin = None

        def __getitem__(self, _):
            return FakeDB()

    monkeypatch.setattr(database_mod, "mongo_client", FakeClient())
    monkeypatch.setattr(database_mod.config, "MONGODB_ROOT_PASSWORD", "")
    monkeypatch.setattr(database_mod.config, "MONGODB_URI", "mongodb://localhost:27017")

    with pytest.raises(asyncio.TimeoutError):
        await database_mod.authenticated_aggregate("dlp_events", [{"$match": {}}])
    assert closed["n"] == 1


@pytest.mark.asyncio
async def test_cancelled_error_propagation(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database as database_mod
    from sidecar.app.routes import dlp_events as dlp_mod

    class FakeColl:
        async def count_documents(self, _q):
            raise asyncio.CancelledError()

    monkeypatch.setattr(database_mod, "dlp_events_collection", FakeColl())
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)

    class Principal:
        tenant_id = "global"
        roles = ["auditor"]

    with pytest.raises(asyncio.CancelledError):
        await dlp_mod.dlp_compliance_stats(hours=24, principal=Principal(), _lic=object())  # type: ignore[arg-type]
