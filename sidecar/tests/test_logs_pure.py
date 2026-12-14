"""Pure helpers in logs_api.py: parsing, cursors, LogQL, streams."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import logs_api
from sidecar.app import main as app_main
from sidecar.app import database as database_mod
from unittest.mock import AsyncMock

from sidecar.tests.conftest import FakeRedis


def test_principal_tenant_strip() -> None:
    """Verify principal tenant strip."""
    from sidecar.app.auth import Identity

    p = Identity(tenant_id="  acme  ", user_id="u", claims={}, roles=[])
    assert logs_api._principal_tenant(p) == "acme"


@pytest.mark.parametrize(
    "service",
    ["", "bad name", "../../etc", "ok_service-1.v2"],
)
def test_validate_service_name_syntax(service: str) -> None:
    """Verify validate service name syntax."""
    if service == "ok_service-1.v2":
        assert logs_api._validate_service_name_syntax(service) == "ok_service-1.v2"
    else:
        with pytest.raises(HTTPException) as exc:
            logs_api._validate_service_name_syntax(service)
        assert exc.value.status_code == 400


@pytest.mark.parametrize(
    "raw,expect_hour",
    [
        ("2024-01-02T03:04:05Z", 3),
        ("2024-01-02T03:04:05+00:00", 3),
        ("2024-01-02T04:04:05+01:00", 3),
    ],
)
def test_parse_iso8601(raw: str, expect_hour: int) -> None:
    """Verify parse iso8601."""
    dt = logs_api._parse_iso8601(raw, field="t")
    assert dt.hour == expect_hour


def test_parse_iso8601_missing() -> None:
    """Verify parse iso8601 missing."""
    with pytest.raises(HTTPException):
        logs_api._parse_iso8601("", field="start_time")


def test_parse_iso8601_invalid() -> None:
    """Verify parse iso8601 invalid."""
    with pytest.raises(HTTPException):
        logs_api._parse_iso8601("not-a-date", field="end_time")


def test_to_ns_epoch_roundtrip() -> None:
    """Verify to ns epoch roundtrip."""
    dt = datetime(2024, 6, 1, 12, 0, tzinfo=timezone.utc)
    ns = logs_api._to_ns_epoch(dt)
    assert int(ns) == int(dt.timestamp() * 1_000_000_000)


def test_ns_to_iso() -> None:
    """Verify ns to iso."""
    s = logs_api._ns_to_iso("1730000000000000000")
    assert s.endswith("Z") or "+" in s


def test_iso_to_ns() -> None:
    """Verify iso to ns."""
    n = logs_api._iso_to_ns("2024-01-01T00:00:00Z")
    assert n > 0


def test_encode_decode_log_cursor_roundtrip() -> None:
    """Verify encode decode log cursor roundtrip."""
    cur = logs_api._encode_log_cursor("100", "200")
    s, e = logs_api._decode_log_cursor(cur)
    assert s == "100" and e == "200"


def test_decode_log_cursor_invalid() -> None:
    """Verify decode log cursor invalid."""
    with pytest.raises(HTTPException):
        logs_api._decode_log_cursor("not-base64")


def test_build_logql_without_search() -> None:
    """Verify build logql without search."""
    assert logs_api._build_logql("svc", None) == '{container="svc"}'
    assert logs_api._build_logql("svc", "   ") == '{container="svc"}'


def test_build_logql_escapes() -> None:
    """Verify build logql escapes."""
    q = logs_api._build_logql("svc", 'say "hi"\\')
    assert "svc" in q
    assert "\\" in q or '"' in q


def test_streams_to_lines_non_success() -> None:
    """Verify streams to lines non success."""
    assert logs_api._streams_to_lines({"status": "fail"}) == []


def test_streams_to_lines_success() -> None:
    """Verify streams to lines success."""
    data = {
        "status": "success",
        "data": {
            "result": [
                {
                    "stream": {"container": "c1"},
                    "values": [["1730000000000000000", "line-a"]],
                }
            ]
        },
    }
    lines = logs_api._streams_to_lines(data)
    assert len(lines) == 1
    assert lines[0]["line"] == "line-a"
    assert lines[0]["container"] == "c1"


def test_streams_enrichment_preserves_raw_line() -> None:
    from sidecar.app.error_codes.enrich import enrich_log_rows

    raw = '{"msg":"operator_error","ams_code":"AMS-1001","detail":"ldap","severity":"warning"}'
    rows = enrich_log_rows([{"ts": "t", "line": raw, "container": "c"}])
    assert rows[0]["line"] == raw
    assert rows[0]["operator"]["code"] == "AMS-1001"


def test_query_fingerprint_stable() -> None:
    """Verify query fingerprint stable."""
    t0 = datetime(2024, 1, 1, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=5)
    a = logs_api._query_fingerprint("svc", t0, t1, {"m": 1})
    b = logs_api._query_fingerprint("svc", t0, t1, {"m": 1})
    assert a == b and len(a) == 64


def test_normalize_direction() -> None:
    """Verify normalize direction."""
    assert logs_api._normalize_direction("BACKWARD") == "backward"
    with pytest.raises(HTTPException):
        logs_api._normalize_direction("sideways")


def test_loki_upstream_unavailable_messages() -> None:
    """Verify loki upstream unavailable messages."""
    import httpx

    exc = logs_api._loki_upstream_unavailable(httpx.ConnectError("boom"))
    assert exc.status_code == 503
    exc2 = logs_api._loki_upstream_unavailable(None, http_status=500)
    assert exc2.status_code == 503


def _patch_lifespan_deps_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.tests.conftest import patch_local_policy_lifespan

    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "ensure_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(config_mod, "ADMIN_ALLOW_BASIC_AUTH", False)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")


def test_logs_services_static_allowlist(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify logs services static allowlist."""
    from sidecar.app import auth as auth_mod
    from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH, mint_rs256_token

    _patch_lifespan_deps_logs(monkeypatch)
    monkeypatch.setattr(config_mod, "LOG_DISCOVERY_ENABLED", False)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    pub = tmp_path / "p.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(pub))
    auth_mod._read_jwt_public_pem.cache_clear()
    token = mint_rs256_token(pub_path=pub, roles=["auditor"], tenant_id="t", sub="a")
    with TestClient(app_main.app) as client:
        r = client.get("/api/logs/services", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert isinstance(r.json().get("services"), list)


def test_build_logql_errors_only_is_a_fixed_filter() -> None:
    """errors_only adds one fixed regex line filter; search text is still escaped after it."""
    q = logs_api._build_logql("svc", 'a"b', errors_only=True)
    assert q.startswith('{container="svc"} |~ "(?i)(error|exception|traceback|critical|fatal)"')
    assert q.endswith('|= "a\\"b"')
