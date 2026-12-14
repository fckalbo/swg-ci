from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from sidecar.app.rbi import goblin_hop as hop

SID = "gbl_0123456789abcdef"
SID_REUSE = "gbl_aabbccddeeff0011"
SID_NEW = "gbl_feedfacecafebeef"
TOKEN = "test-hop-token-32charactersx"

_MGMT = "192.168.122.78"
_DATA = "192.168.122.79"


def _seed_plane_ips(monkeypatch: pytest.MonkeyPatch) -> frozenset[str]:
    monkeypatch.setenv("SWG_MGMT_IP", _MGMT)
    monkeypatch.setenv("SWG_DATA_IP", _DATA)
    return hop._appliance_forbidden_hosts()


def _transport(handler):
    return httpx.MockTransport(handler)


def _client(
    monkeypatch: pytest.MonkeyPatch,
    handler,
    *,
    base: str = "https://192.168.122.80:8088",
    allow_http: bool = False,
    forbidden_hosts: frozenset[str] | None = None,
) -> hop.GoblinHop:
    monkeypatch.setenv("GOBLIN_HOP_URL", base)
    monkeypatch.setenv("GOBLIN_HOP_TOKEN", TOKEN)
    if allow_http:
        monkeypatch.setenv("GOBLIN_HOP_ALLOW_HTTP", "1")
    else:
        monkeypatch.delenv("GOBLIN_HOP_ALLOW_HTTP", raising=False)
    hosts = forbidden_hosts or frozenset({"0.0.0.0", "::", "192.168.122.78", "192.168.122.79"})
    return hop.GoblinHop(
        base,
        TOKEN,
        allow_http=allow_http or base.startswith("http://"),
        transport=_transport(handler),
        forbidden_hosts=hosts,
    )


def _future_expires() -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture()
def hop_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RBI_ENGINE", "goblin")
    monkeypatch.setenv("GOBLIN_HOP_URL", "http://192.168.122.80:8088")
    monkeypatch.setenv("GOBLIN_HOP_ALLOW_HTTP", "1")
    monkeypatch.setenv("GOBLIN_HOP_TOKEN", TOKEN)


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, "amastan_hop"),
        ("", "amastan_hop"),
        ("alice", "amastan:alice"),
        ("amastan:alice", "amastan:alice"),
        ("bad chars!@#", "amastan:badchars@"),
    ],
)
def test_normalize_user_key(raw: str | None, expected: str) -> None:
    assert hop.normalize_user_key(raw) == expected


# --- P1 host validation bypasses ---


@pytest.mark.parametrize(
    "url",
    [
        "https://192.168.122.78.:8088",
        "https://[::ffff:192.168.122.79]:8088",
        "https://[0::0]:8088",
        "https://0:8088",
        "https://3232266830:8088",
    ],
)
def test_host_bypass_forms_rejected(url: str) -> None:
    with pytest.raises(ValueError, match="not allowed"):
        hop.validate_base_url(
            url,
            allow_http=False,
            forbidden_hosts=frozenset({"192.168.122.78", "192.168.122.79"}),
        )


@pytest.mark.parametrize(
    "url",
    [
        "https://0x7f.1:8088",
        "https://127.1:8088",
        "https://0177.0.0.1:8088",
        "https://0xc0a87a4e:8088",
        "https://192.168.122.0x4e:8088",
        "https://localhost:8088",
        "https://goblin.localhost:8088",
    ],
)
def test_inet_aton_and_localhost_forms_rejected(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    hosts = _seed_plane_ips(monkeypatch)
    with pytest.raises(ValueError, match="not allowed"):
        hop.validate_base_url(url, allow_http=False, forbidden_hosts=hosts)


def test_malformed_inet_aton_form_rejected() -> None:
    with pytest.raises(ValueError, match="not allowed"):
        hop.validate_base_url(
            "https://1.2.3.999:8088",
            allow_http=False,
            forbidden_hosts=frozenset(),
        )


def test_allow_local_permits_loopback_and_lab_host(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    hosts = _seed_plane_ips(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="goblin.hop"):
        client = hop.GoblinHop(
            "https://127.0.0.1:8088",
            TOKEN,
            allow_local=True,
            forbidden_hosts=hosts,
        )
    assert client.base_url == "https://127.0.0.1:8088"
    hop.GoblinHop(
        "https://192.168.122.78:8088",
        TOKEN,
        allow_local=True,
        forbidden_hosts=hosts,
    )
    assert "allow_local enabled" in caplog.text


def test_allow_local_still_blocks_unspecified_and_link_local() -> None:
    with pytest.raises(ValueError, match="not allowed"):
        hop.GoblinHop(
            "https://0.0.0.0:8088",
            TOKEN,
            allow_local=True,
            forbidden_hosts=frozenset(),
        )
    with pytest.raises(ValueError, match="not allowed"):
        hop.validate_base_url(
            "https://[fe80::1]:8443",
            allow_http=False,
            forbidden_hosts=frozenset(),
            allow_local=True,
        )


def test_unspecified_rejected_even_without_forbidden_entry() -> None:
    with pytest.raises(ValueError, match="not allowed"):
        hop.GoblinHop("https://0.0.0.0:8088", TOKEN, forbidden_hosts=frozenset({"10.0.0.1"}))


def test_ipv6_base_url_preserves_brackets() -> None:
    url = hop.validate_base_url(
        "https://[2001:db8::1]:8443",
        allow_http=False,
        forbidden_hosts=frozenset(),
    )
    assert url == "https://[2001:db8::1]:8443"


def test_repr_hides_ticket() -> None:
    session = hop.Session(
        id=SID,
        connect_url="https://x/s/?t=super-secret",
        image_id="firefox",
        expires_at="2099-01-01T00:00:00Z",
    )
    text = repr(session)
    assert "super-secret" not in text
    assert "?t=" not in text
    ticket = hop.TicketResult(session_id=SID, connect_url="https://x/?t=also-secret", expires_at=None)
    assert "also-secret" not in repr(ticket)
    assert "?t=" not in repr(ticket)


@pytest.mark.parametrize("bad_id", ["gbl_abc", "../evil", "gbl_SHORT"])
def test_session_id_validation(bad_id: str, monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, lambda r: httpx.Response(500))  # noqa: ARG005
    with pytest.raises(ValueError, match="invalid session"):
        asyncio.run(client.ticket(bad_id))
    with pytest.raises(ValueError, match="invalid session"):
        asyncio.run(client.destroy(bad_id))


def test_destroy_empty_id_is_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, lambda r: pytest.fail("no network"))  # noqa: ARG005
    assert asyncio.run(client.destroy("")) is False


def test_https_required_by_default() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        hop.GoblinHop("http://192.168.122.80:8088", "tok", forbidden_hosts=frozenset({"192.168.122.80"}))


# --- error mapping ---


@pytest.mark.parametrize(
    "status,detail,exc_type,exc_reason",
    [
        (429, {"detail": {"reason": "ram"}}, hop.CapacityFull, "ram"),
        (429, {"detail": {"reason": "max_sessions"}}, hop.CapacityFull, "max_sessions"),
        (429, {"detail": {"reason": "cpu"}}, hop.CapacityFull, "cpu"),
        (429, {"detail": {"reason": "ports"}}, hop.CapacityFull, "ports"),
        (422, {"detail": "image is not pinned"}, hop.NotPinned, "not_pinned"),
        (409, {"detail": "image not pulled"}, hop.ImageNotPulled, "image_not_pulled"),
        (503, {"detail": "session firewall not installed"}, hop.FirewallMissing, "firewall_missing"),
        (503, {"detail": "session network needs migration"}, hop.NetworkNeedsMigration, "network_needs_migration"),
        (503, {"detail": "failed to configure front proxy route"}, hop.ProxyRouteFailed, "proxy_route_failed"),
        (503, {"detail": "proxy control lane unavailable"}, hop.Unavailable, "unavailable"),
        (401, {"detail": "token required"}, hop.Unauthorized, "unauthorized"),
        (418, {"detail": "teapot"}, hop.Unavailable, "unavailable"),
    ],
)
def test_map_http_error(status, detail, exc_type, exc_reason) -> None:
    exc = hop.map_http_error(status, detail)
    assert isinstance(exc, exc_type)
    assert exc.reason == exc_reason


# --- per-method API tests ---


def _session_json(**overrides) -> dict:
    base = {
        "id": SID,
        "connect_url": f"https://x/s/{SID}/?t=tok",
        "status": "running",
        "image_id": "firefox",
        "expires_at": _future_expires(),
        "created_by": "amastan:lab",
    }
    base.update(overrides)
    return base


def test_create_method_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    cases: list[tuple[int, dict, type]] = [
        (401, {"detail": "token required"}, hop.Unauthorized),
        (422, {"detail": "image is not pinned"}, hop.NotPinned),
        (409, {"detail": "image not pulled"}, hop.ImageNotPulled),
        (429, {"detail": {"reason": "ports"}}, hop.CapacityFull),
        (503, {"detail": "session firewall not installed"}, hop.FirewallMissing),
        (503, {"detail": "session network needs migration"}, hop.NetworkNeedsMigration),
        (503, {"detail": "failed to configure front proxy route"}, hop.ProxyRouteFailed),
        (500, {"detail": "boom"}, hop.Unavailable),
    ]

    for status, body, exc_type in cases:
        def handler(request: httpx.Request, status=status, body=body) -> httpx.Response:  # noqa: ARG001
            return httpx.Response(status, json=body)

        client = _client(monkeypatch, handler)
        with pytest.raises(exc_type):
            asyncio.run(client.create("https://example.com", "firefox", "lab"))


def test_create_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class BrokenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:  # noqa: ARG002
            raise httpx.ConnectError("down")

    client = hop.GoblinHop(
        "https://192.168.122.80:8088",
        TOKEN,
        transport=BrokenTransport(),
        forbidden_hosts=frozenset(),
    )
    with pytest.raises(hop.Unavailable, match="transport"):
        asyncio.run(client.create("https://example.com", "firefox", "lab"))
_MAPPED_HTTP_ERRORS: list[tuple[int, dict, type[hop.GoblinHopError]]] = [
    (401, {"detail": "token required"}, hop.Unauthorized),
    (404, {"detail": "unknown session"}, hop.Unavailable),
    (409, {"detail": "image not pulled"}, hop.ImageNotPulled),
    (422, {"detail": "image is not pinned"}, hop.NotPinned),
    (429, {"detail": {"reason": "max_sessions", "active": 1, "max_sessions": 10}}, hop.CapacityFull),
    (503, {"detail": "session firewall not installed"}, hop.FirewallMissing),
]


@pytest.mark.parametrize("status,body,exc_type", _MAPPED_HTTP_ERRORS)
def test_ticket_mapped_http_errors(monkeypatch: pytest.MonkeyPatch, status, body, exc_type) -> None:
    client = _client(monkeypatch, lambda r: httpx.Response(status, json=body))
    with pytest.raises(exc_type):
        asyncio.run(client.ticket(SID))


def test_ticket_transport_error() -> None:
    class BrokenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:  # noqa: ARG002
            raise httpx.ConnectError("down")

    client = hop.GoblinHop(
        "https://192.168.122.80:8088",
        TOKEN,
        transport=BrokenTransport(),
        forbidden_hosts=frozenset(),
    )
    with pytest.raises(hop.Unavailable, match="transport"):
        asyncio.run(client.ticket(SID))


@pytest.mark.parametrize(
    "status,body,exc_type",
    [c for c in _MAPPED_HTTP_ERRORS if c[0] != 404],
)
def test_destroy_mapped_http_errors(monkeypatch: pytest.MonkeyPatch, status, body, exc_type) -> None:
    client = _client(monkeypatch, lambda r: httpx.Response(status, json=body))
    with pytest.raises(exc_type):
        asyncio.run(client.destroy(SID))


def test_destroy_transport_error() -> None:
    class BrokenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:  # noqa: ARG002
            raise httpx.ConnectError("down")

    client = hop.GoblinHop(
        "https://192.168.122.80:8088",
        TOKEN,
        transport=BrokenTransport(),
        forbidden_hosts=frozenset(),
    )
    with pytest.raises(hop.Unavailable, match="transport"):
        asyncio.run(client.destroy(SID))


def test_destroy_ok_on_404(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "unknown session"})

    client = _client(monkeypatch, handler)
    assert asyncio.run(client.destroy(SID)) is True


@pytest.mark.parametrize("status,body,exc_type", _MAPPED_HTTP_ERRORS)
def test_list_sessions_mapped_http_errors(monkeypatch: pytest.MonkeyPatch, status, body, exc_type) -> None:
    client = _client(monkeypatch, lambda r: httpx.Response(status, json=body))
    with pytest.raises(exc_type):
        asyncio.run(client.list_sessions())


def test_list_sessions_transport_error() -> None:
    class BrokenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:  # noqa: ARG002
            raise httpx.ConnectError("down")

    client = hop.GoblinHop(
        "https://192.168.122.80:8088",
        TOKEN,
        transport=BrokenTransport(),
        forbidden_hosts=frozenset(),
    )
    with pytest.raises(hop.Unavailable, match="transport"):
        asyncio.run(client.list_sessions())


def test_list_sessions_omits_connect_url(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "sessions": [
                    {
                        "id": SID,
                        "connect_url": "https://leak/?t=secret",
                        "status": "running",
                        "image_id": "firefox",
                    }
                ]
            },
        )

    client = _client(monkeypatch, handler)
    rows = asyncio.run(client.list_sessions())
    assert len(rows) == 1
    assert rows[0].connect_url == ""
    assert "secret" not in repr(rows[0])


@pytest.mark.parametrize("status,body,exc_type", _MAPPED_HTTP_ERRORS)
def test_overview_mapped_http_errors(monkeypatch: pytest.MonkeyPatch, status, body, exc_type) -> None:
    client = _client(monkeypatch, lambda r: httpx.Response(status, json=body))
    with pytest.raises(exc_type):
        asyncio.run(client.overview())


def test_overview_transport_error() -> None:
    class BrokenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:  # noqa: ARG002
            raise httpx.ConnectError("down")

    client = hop.GoblinHop(
        "https://192.168.122.80:8088",
        TOKEN,
        transport=BrokenTransport(),
        forbidden_hosts=frozenset(),
    )
    with pytest.raises(hop.Unavailable, match="transport"):
        asyncio.run(client.overview())


def test_available_false_on_transport(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    class BrokenTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:  # noqa: ARG002
            raise httpx.ConnectError("down")

    client = hop.GoblinHop(
        "https://192.168.122.80:8088",
        TOKEN,
        transport=BrokenTransport(),
        forbidden_hosts=frozenset(),
    )
    with caplog.at_level(logging.DEBUG, logger="goblin.hop"):
        assert asyncio.run(client.available()) is False


def test_available_true_on_200(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, lambda r: httpx.Response(200, json={"images": []}))
    assert asyncio.run(client.available()) is True


def test_create_success_and_log_redaction(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json=_session_json(connect_url=f"https://x/s/{SID}/?t=one-time-secret"))

    client = _client(monkeypatch, handler)
    with caplog.at_level(logging.INFO, logger="goblin.hop"):
        session = asyncio.run(client.create("https://example.com", "firefox", "lab"))
    assert session.id == SID
    assert session.connect_url.endswith("t=one-time-secret")
    assert "one-time-secret" not in caplog.text


def test_open_for_user_reuses_running_future_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    expires_at = _future_expires()

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        if request.method == "GET" and request.url.path == "/v1/sessions":
            return httpx.Response(
                200,
                json={
                    "sessions": [
                        {
                            "id": SID_REUSE,
                            "image_id": "firefox",
                            "status": "running",
                            "created_by": "amastan:alice",
                            "target_url": "https://example.com/page",
                            "connect_url": "https://old/?t=old",
                            "expires_at": expires_at,
                        },
                        {
                            "id": "gbl_deadbeefdeadbeef",
                            "status": "pending",
                            "created_by": "amastan:alice",
                            "target_url": "https://example.com/",
                            "expires_at": expires_at,
                        },
                    ]
                },
            )
        if request.method == "POST" and request.url.path == f"/v1/sessions/{SID_REUSE}/ticket":
            return httpx.Response(
                201,
                json={
                    "session_id": SID_REUSE,
                    "connect_url": f"https://x/s/{SID_REUSE}/?t=new",
                    "expires_at": "2099-06-01T00:10:00Z",
                },
            )
        raise AssertionError(f"unexpected {request.method} {request.url.path}")

    client = _client(monkeypatch, handler)
    session = asyncio.run(client.open_for_user("alice", "https://example.com/other", "firefox"))
    assert session.id == SID_REUSE
    assert session.connect_url.endswith("t=new")
    assert session.expires_at == expires_at
    assert session.ticket_expires_at == "2099-06-01T00:10:00Z"
    assert "POST /v1/sessions" not in calls


def test_open_for_user_ticket_404_falls_through_create(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/v1/sessions":
            return httpx.Response(
                200,
                json={
                    "sessions": [
                        {
                            "id": SID_REUSE,
                            "status": "running",
                            "created_by": "amastan:bob",
                            "target_url": "https://other.test/",
                            "expires_at": _future_expires(),
                            "image_id": "firefox",
                        }
                    ]
                },
            )
        if request.method == "POST" and request.url.path == f"/v1/sessions/{SID_REUSE}/ticket":
            return httpx.Response(404, json={"detail": "unknown session"})
        if request.method == "POST" and request.url.path == "/v1/sessions":
            return httpx.Response(201, json=_session_json(id=SID_NEW, created_by="amastan:bob"))
        raise AssertionError(request.url.path)

    client = _client(monkeypatch, handler)
    session = asyncio.run(client.open_for_user("bob", "https://other.test/", "firefox"))
    assert session.id == SID_NEW


def test_from_env_warns_on_bad_url(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setenv("RBI_ENGINE", "goblin")
    monkeypatch.setenv("GOBLIN_HOP_TOKEN", TOKEN)
    monkeypatch.setenv("GOBLIN_HOP_URL", "http://192.168.122.80:8088")
    monkeypatch.delenv("GOBLIN_HOP_ALLOW_HTTP", raising=False)
    with caplog.at_level(logging.WARNING, logger="goblin.hop"):
        assert hop.GoblinHop.from_env() is None
    assert "not configured" in caplog.text
    assert "HTTPS" in caplog.text


def test_hop_rejects_amastan_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_plane_ips(monkeypatch)
    monkeypatch.setenv("RBI_ENGINE", "goblin")
    monkeypatch.setenv("GOBLIN_HOP_TOKEN", TOKEN)
    monkeypatch.setenv("GOBLIN_HOP_ALLOW_HTTP", "1")
    monkeypatch.setenv("GOBLIN_HOP_URL", "http://192.168.122.79:8088")
    assert hop.hop_enabled() is False
    monkeypatch.setenv("GOBLIN_HOP_URL", "http://0.0.0.0:8088")
    assert hop.hop_enabled() is False


def test_hop_disabled_appliance_mode_without_plane_ips(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("SWG_APPLIANCE_MODE", "1")
    monkeypatch.delenv("SWG_MGMT_IP", raising=False)
    monkeypatch.delenv("SWG_DATA_IP", raising=False)
    monkeypatch.setenv("RBI_ENGINE", "goblin")
    monkeypatch.setenv("GOBLIN_HOP_TOKEN", TOKEN)
    monkeypatch.setenv("GOBLIN_HOP_ALLOW_HTTP", "1")
    monkeypatch.setenv("GOBLIN_HOP_URL", "http://10.0.0.5:8088")
    with caplog.at_level(logging.WARNING, logger="goblin.hop"):
        assert hop.hop_enabled() is False
    assert "SWG_APPLIANCE_MODE" in caplog.text


def test_create_refuses_tor_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, lambda r: pytest.fail("no network"))  # noqa: ARG005
    with pytest.raises(ValueError, match="tor-browser"):
        asyncio.run(client.create("https://example.com", "tor-browser", "alice"))


def test_deprecated_create_session_maps_kasm_shape(hop_env, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = _seed_plane_ips(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json=_session_json(connect_url="http://192.168.122.80:9000/"))

    monkeypatch.setattr(
        hop.GoblinHop,
        "from_env",
        classmethod(
            lambda cls, **_: hop.GoblinHop(
                hop.hop_url(),
                hop.hop_token(),
                allow_http=True,
                transport=_transport(handler),
                forbidden_hosts=hosts,
            )
        ),
    )
    created = asyncio.run(hop.create_session("https://example.com", image_id="firefox", created_by="lab"))
    assert created is not None
    assert created["kasm_id"] == SID


def test_deprecated_create_session_maps_429(hop_env, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = _seed_plane_ips(monkeypatch)
    monkeypatch.setattr(
        hop.GoblinHop,
        "from_env",
        classmethod(
            lambda cls, **_: hop.GoblinHop(
                hop.hop_url(),
                hop.hop_token(),
                allow_http=True,
                transport=_transport(
                    lambda r: httpx.Response(429, json={"detail": {"reason": "ram", "active": 3, "max_sessions": 10}})
                ),
                forbidden_hosts=hosts,
            )
        ),
    )
    denied = asyncio.run(hop.create_session("https://example.com", image_id="firefox"))
    assert denied is not None
    assert denied["denied"] is True
    assert denied["reason"] == "ram"