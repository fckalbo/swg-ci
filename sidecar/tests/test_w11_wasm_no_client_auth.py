"""W11 (CTO ruling W11 S5): a filter call that carries a client credential writes nothing of it.

The Wasm filter's only credential is its own ``classify_jwt`` (the body ``jwt_token``; ``Authorization: Bearer`` on
its root calls). Each filter route gets the service token in the body *and* the client's ``Authorization``,
``Proxy-Authorization`` and ``Cookie`` headers (the filter never forwards them: this is the worst case), and then the
parent-era case: the client's ``Authorization`` value as the body ``jwt_token`` (what the filter sent while its
``classify_jwt`` was empty). No log record, no Activity or DLP writer argument and no Redis value holds any of them,
nor the service token. Guard tests: the sidecar wrote none of these before this change either (see the W11 report).
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import classifier_io, config, dlp_tap_routes
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import mint_rs256_token
from sidecar.tests.test_classify_branches import _mock_policy_batch, _patch_lifespan

# Made-up client values; ``zq9x`` is in no hex id, JSON key or log word.
CLIENT_BEARER = "eyJjbGllbnQi.zq9xClientClaims.zq9xClientSig"
CLIENT_HEADERS = {
    "Authorization": f"Bearer {CLIENT_BEARER}",
    "Proxy-Authorization": "Basic zq9xProxyCreds",
    "Cookie": "session=zq9xCookie; s=1",
}
MARK = "zq9x"
RECORD_ID = "0123456789abcdef0123456789abcdef"


@pytest.fixture
def wired(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture):
    """The app with test keys, Fake Redis and no ML; every Activity / DLP writer records its arguments."""
    _patch_lifespan(monkeypatch)
    _mock_policy_batch(monkeypatch)
    monkeypatch.setattr(config, "DLP_ENABLED", True)
    monkeypatch.setattr(config, "DLP_TAP_REDIS_STREAM", True)
    monkeypatch.setattr(config, "DEV_MODE", False)
    writes: list[tuple[str, Any]] = []

    async def log_request(*args: Any, **kwargs: Any) -> None:
        writes.append(("log_request", (args, kwargs)))

    async def enqueue_tap_chunk(**kwargs: Any) -> str:
        writes.append(("enqueue_tap_chunk", kwargs))
        return "1-0"

    async def scan_tap_chunk(**kwargs: Any) -> dict[str, Any]:
        writes.append(("scan_tap_chunk", {k: v for k, v in kwargs.items() if k != "request"}))
        return {"verdict": "allow", "channel": "web"}

    # Every Activity row (classify, tunnel audit, edge decisions) ends in classifier_io.log_request.
    monkeypatch.setattr(classifier_io, "log_request", log_request)
    monkeypatch.setattr(dlp_tap_routes, "enqueue_tap_chunk", enqueue_tap_chunk)
    monkeypatch.setattr(dlp_tap_routes, "scan_tap_chunk", scan_tap_chunk)
    caplog.set_level(logging.DEBUG)
    svc = mint_rs256_token(roles=["service"], tenant_id="global", sub="envoy-wasm", audience=config.JWT_AUDIENCE_CLASSIFY)
    yield {"svc": svc, "writes": writes, "caplog": caplog}


def _cases(jwt: str) -> dict[str, tuple[str, dict[str, Any]]]:
    """Each filter call (id -> route, body), as the filter sends it."""
    return {
        "classify": ("/classify", {"url": "https://unlisted.example/page", "method": "GET", "jwt_token": jwt,
                                   "client_ip": "10.1.1.1"}),
        # The large-upload metadata classify (the filter's other /classify/fast caller).
        "classify-fast-upload": ("/classify/fast", {"url": "https://unlisted.example/upload", "method": "POST",
                                                    "jwt_token": jwt, "client_ip": "10.1.1.1"}),
        # An allowed CONNECT: its one Activity row is the classify route's or the audit's, by the CONNECT policy.
        "classify-fast-connect": ("/classify/fast", {"url": "https://unlisted.example:443", "method": "CONNECT",
                                                     "jwt_token": jwt, "client_ip": "10.1.1.1"}),
        # A blocked tunnel (an L1 block at the edge): the audit writes the Activity row.
        "audit-tunnel": ("/audit/tunnel", {"url": "https://unlisted.example:443", "method": "CONNECT",
                                           "jwt_token": jwt, "client_ip": "10.1.1.1", "verdict": "block",
                                           "record_id": RECORD_ID}),
        "audit-edge-decisions": ("/audit/edge-decisions", {"jwt_token": jwt, "records": [{
            "ts_ms": 1, "client_ip": "10.1.1.1", "method": "GET", "host": "blocked.example", "port": 80,
            "path_hash": "ab" * 32, "verdict": "block", "decided_by": "block_list", "status": 403,
            "response_flags": "-", "bytes_out": 0, "request_id": "", "record_id": RECORD_ID}]}),
        "dlp-tap-enqueue": ("/dlp/tap/enqueue", {"url": "https://upload.example/u", "method": "POST",
                                                 "chunk_b64": "aGVsbG8=", "offset": 0, "eof": True, "jwt_token": jwt}),
        "dlp-tap-chunk": ("/dlp/tap/chunk", {"url": "https://upload.example/u", "method": "POST",
                                             "chunk_b64": "aGVsbG8=", "offset": 0, "eof": True, "jwt_token": jwt}),
        "block-page": ("/block-page", {"url": "http://blocked.example/", "method": "GET", "jwt_token": jwt,
                                       "client_ip": "10.1.1.1", "decided_by": "block_list", "record_id": RECORD_ID}),
    }


CASES = list(_cases(""))
# Calls whose answer writes an Activity row or a DLP chunk (the writer must be reached, or the test checks nothing).
WRITES = {
    "classify": "log_request",
    "classify-fast-upload": "log_request",
    "audit-tunnel": "log_request",
    "audit-edge-decisions": "log_request",
    "dlp-tap-enqueue": "enqueue_tap_chunk",
    "dlp-tap-chunk": "scan_tap_chunk",
}


def _everything_written(wired: dict[str, Any]) -> list[str]:
    """Every log line (with any traceback), every writer argument and every Redis value, as text."""
    out = []
    for rec in wired["caplog"].records:
        out.append(rec.getMessage())
        if rec.exc_info:
            out.append(logging.Formatter().formatException(rec.exc_info))
        if rec.exc_text:
            out.append(rec.exc_text)
    out.extend(repr(w) for w in wired["writes"])
    rds = database_mod.redis_client
    assert rds is not None and hasattr(rds, "kv"), "the scan reads the test's Fake Redis"
    for attr in ("kv", "sets", "hashes", "streams", "lists"):
        out.append(repr(getattr(rds, attr, None)))
    return out


def _assert_nothing_of(wired: dict[str, Any], needles: list[str], what: str) -> None:
    for text in _everything_written(wired):
        for n in needles:
            assert n not in text, f"{what}: {n[:6]}... written: {text[:200]}"


@pytest.mark.parametrize("case", CASES)
def test_a_filter_call_with_client_credentials_writes_none_of_them(wired, case: str) -> None:
    svc = wired["svc"]
    route, body = _cases(svc)[case]
    with TestClient(app_main.app) as client:
        r = client.post(route, json=body, headers=CLIENT_HEADERS)
        assert r.status_code == 200, (case, r.status_code, r.text[:300])
        if case in WRITES:
            assert any(name == WRITES[case] for name, _ in wired["writes"]), f"{case}: {WRITES[case]} ran"
        # Inside the client: the app's Redis is still the test's Fake Redis.
        _assert_nothing_of(wired, [MARK, CLIENT_BEARER, svc], case)


@pytest.mark.parametrize("dev_mode", [False, True])
@pytest.mark.parametrize("case", CASES)
def test_a_client_token_as_the_body_jwt_token_is_refused_and_never_written(
    wired, monkeypatch: pytest.MonkeyPatch, case: str, dev_mode: bool
) -> None:
    """The parent filter, with no classify_jwt, put the client's ``Authorization`` in the body: never written."""
    monkeypatch.setattr(config, "DEV_MODE", dev_mode)
    monkeypatch.setattr(config, "ENVIRONMENT", "development")
    route, body = _cases(f"Bearer {CLIENT_BEARER}")[case]
    with TestClient(app_main.app) as client:
        r = client.post(route, json=body, headers=CLIENT_HEADERS)
        if route in ("/classify", "/classify/fast") and dev_mode:
            # The lab-only DEV fallback answers as anonymous (and logs that it did, without the token).
            assert r.status_code == 200, r.text[:300]
        else:
            assert r.status_code in (401, 403), (case, r.status_code, r.text[:300])
        assert MARK not in r.text
        _assert_nothing_of(wired, [MARK, CLIENT_BEARER], f"{case} dev_mode={dev_mode}")


@pytest.mark.parametrize("where", ["log", "writer", "redis"])
def test_the_scan_sees_a_planted_write(wired, where: str) -> None:
    """The guard is not vacuous: a client value written to a log, a writer or Redis is seen."""
    with TestClient(app_main.app):
        if where == "log":
            logging.getLogger("sidecar.app.classifier_routes").debug("auth=%s", CLIENT_HEADERS["Authorization"])
        elif where == "writer":
            wired["writes"].append(("log_request", {"cookie": CLIENT_HEADERS["Cookie"]}))
        else:
            database_mod.redis_client.kv["planted"] = CLIENT_BEARER
        with pytest.raises(AssertionError):
            _assert_nothing_of(wired, [MARK], where)
