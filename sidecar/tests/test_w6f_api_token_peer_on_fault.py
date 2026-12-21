"""W6F-P4 round 2 (P3): an API-token request whose client address lookup fails is judged on the TCP peer.

``resolve_api_token`` takes the client address from ``console_client_ip``. When that raised (a runtime fault: an
``ADMIN_UI_PROXY_HOSTS`` name the IDNA codec refuses raises ``UnicodeEncodeError`` from ``getaddrinfo``), it used the
right-most ``X-Forwarded-For`` entry from any peer. That address is what the failed-guess throttle counts (429), and
what the refused-use audit, the new-address audit and ``last_used_ip`` record, so a caller could pick it. Now the
fallback is the TCP peer, never a header, and the fault is logged once, without the token or the header.
"""

from __future__ import annotations

import hashlib
import logging
import time

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from sidecar.app import api_tokens, database, login_throttle
from sidecar.app import config as config_mod
from sidecar.app import http_client_ip

PEER = "10.0.0.8"  # the TCP peer (no proxy in front)
SPOOF = "6.6.6.6"  # what the caller writes in X-Forwarded-For
TOKEN = "amst_" + "a" * 40
UNKNOWN = "amst_" + "b" * 40


class _Tokens:
    def __init__(self) -> None:
        self.doc = {
            "_id": 1,
            "token_id": "t1",
            "name": "automation",
            "token_hash": hashlib.sha256(TOKEN.encode()).hexdigest(),
            "revoked_at": None,
            "expires_at": time.time() + 3600,
            "username": "root",
            "role": "auditor",
            "last_used_ip": "10.9.9.9",
        }

    async def find_one(self, query: dict, *_a, **_k):
        return dict(self.doc) if query.get("token_hash") == self.doc["token_hash"] else None

    async def update_one(self, _filt, update, **_k):
        self.doc.update(update.get("$set") or {})


class _Users:
    async def find_one(self, query: dict, *_a, **_k):
        return {"username": "root", "roles": ["superadmin"]} if query.get("username") == "root" else None


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch):
    seen: dict[str, list] = {"throttle": [], "refused": [], "audit": []}
    tokens = _Tokens()
    throttled: set[str] = set()

    async def before_attempt(*, client_ip: str, username: str | None) -> None:
        seen["throttle"].append(client_ip)
        if client_ip in throttled:
            raise login_throttle.AddressThrottled(retry_after=60)

    async def record_failure(*, client_ip: str, username: str | None) -> None:
        seen["throttle"].append(client_ip)

    async def refused(token, client_ip, **kw):
        seen["refused"].append((client_ip, kw.get("reason")))

    async def write_audit(_principal, event, payload):
        seen["audit"].append((event, payload.get("client_ip")))

    monkeypatch.setattr(login_throttle, "before_attempt", before_attempt)
    monkeypatch.setattr(login_throttle, "record_failure", record_failure)
    monkeypatch.setattr(api_tokens, "_tokens_coll", lambda: tokens)
    monkeypatch.setattr(api_tokens, "_audit_refused_use", refused)
    monkeypatch.setattr(api_tokens, "_write_audit", write_audit)
    monkeypatch.setattr(database, "admin_users_collection", _Users(), raising=False)
    monkeypatch.setattr(api_tokens, "_console_ip_fault_logged", False, raising=False)
    seen["tokens"] = tokens
    seen["throttled"] = throttled
    return seen


def _request(peer: str | None = PEER) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/admin/auth-check",
        "raw_path": b"/admin/auth-check",
        "headers": [(b"x-forwarded-for", f"1.1.1.1, {SPOOF}".encode()), (b"x-envoy-external-address", b"6.6.6.7")],
        "scheme": "http",
        "query_string": b"",
        "root_path": "",
        "server": ("172.18.0.10", 8000),
    }
    if peer is not None:
        scope["client"] = (peer, 40000)
    return Request(scope)


@pytest.fixture(params=["raises", "misconfigured_proxy_hosts"])
def fault(request, monkeypatch: pytest.MonkeyPatch) -> str:
    """Two ways console_client_ip raises: any exception, and the real one (an over-long label in
    ADMIN_UI_PROXY_HOSTS: getaddrinfo raises UnicodeEncodeError, not OSError, before any DNS query)."""
    if request.param == "raises":
        async def boom(_request):
            raise RuntimeError("client address lookup failed")

        monkeypatch.setattr(api_tokens, "console_client_ip", boom)
    else:
        monkeypatch.setattr(config_mod, "ADMIN_UI_PROXY_HOSTS", "a" * 64 + ".example")
        monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
        monkeypatch.setattr(http_client_ip, "_console_proxy_cache", {})
        monkeypatch.setattr(http_client_ip, "_PEER_DNS_CACHE", {})
    return request.param


async def test_console_client_ip_raises_in_each_fault_setup(box, fault) -> None:
    with pytest.raises(Exception) as exc:
        await api_tokens.console_client_ip(_request())
    assert not isinstance(exc.value, OSError), exc.value


async def test_a_throttled_peer_stays_throttled_whatever_the_header_says(box, fault) -> None:
    box["throttled"].add(PEER)
    with pytest.raises(HTTPException) as exc:
        await api_tokens.resolve_api_token(_request(), UNKNOWN)
    assert exc.value.status_code == 429
    assert box["throttle"] == [PEER]


async def test_a_failed_guess_is_counted_and_audited_on_the_peer(box, fault) -> None:
    assert await api_tokens.resolve_api_token(_request(), UNKNOWN) is None
    assert box["throttle"] == [PEER, PEER]
    assert box["refused"] == [(PEER, "unknown_or_revoked")]


async def test_a_valid_token_records_the_peer_as_its_address(box, fault) -> None:
    identity = await api_tokens.resolve_api_token(_request(), TOKEN)
    assert identity is not None and identity.claims["api_token_id"] == "t1"
    assert box["tokens"].doc["last_used_ip"] == PEER
    assert box["audit"] == [("api_token_used_new_address", PEER)]


async def test_no_peer_means_unknown_never_the_header(box, fault) -> None:
    """No TCP peer: "unknown", as client_ip_for_rate_limit says for one, not an address from a header."""
    assert await api_tokens.resolve_api_token(_request(peer=None), UNKNOWN) is None
    assert box["throttle"] == ["unknown", "unknown"]
    assert box["refused"] == [("unknown", "unknown_or_revoked")]


async def test_the_fault_is_logged_once_without_the_token_or_the_header(box, fault, caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="sidecar.app.api_tokens")
    for _ in range(3):
        await api_tokens.resolve_api_token(_request(), UNKNOWN)
    warnings = [r for r in caplog.records if r.name == "sidecar.app.api_tokens" and r.levelno >= logging.WARNING]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    assert "TCP peer" in warnings[0].getMessage()
    for r in caplog.records:
        text = r.getMessage() + str(r.exc_text or "")
        for secret in (TOKEN, UNKNOWN, SPOOF, "1.1.1.1", "6.6.6.7"):
            assert secret not in text, r.getMessage()
