"""W9-5 (CTO Q4, Q5, Q10, ruling EGRESS-PIN): a channel host never reaches an internal address.

The address check (the SIEM one) runs at save and before each post; then Apprise connects (requests /
urllib3), and a name may answer differently by then (DNS rebinding). Ruling Q10: the sender connects
to the exact address it checked. During a chat send the mail engine resolves the host once, checks
every address and dials only those (SNI and Host stay the name). Outside a chat send urllib3 is
untouched.

The network half (W9-1 merged, design §1.5): the mail engine is a member of W9-1's management egress
overlay, so on a box with the host firewall it leaves by ``amastan-mgmt0``, whose rules drop
loopback, link-local, the box's own addresses and the container ranges.

Nothing here opens a socket: the resolver and the socket are fakes, every dial is recorded.
"""

from __future__ import annotations

import asyncio
import io
import json
import socket
import ssl
from pathlib import Path

import pytest
import yaml

from sidecar.app import database as database_mod
from sidecar.tests import w9_5_chat_harness as h

pytest.importorskip("apprise")

ROOT = Path(__file__).resolve().parents[2]
PUBLIC = h.PUBLIC_DNS[h.WEBHOOK_HOST][0]


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.mail_engine import chat, outbound
    from sidecar.app.mail_engine import settings as ms
    from sidecar.app.workers import siem_forwarder

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    # The box's own plane addresses (GATE-PLANE-PLACEHOLDER): refused as destinations (CTO Q13).
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    store = h.FakeChatColl()
    monkeypatch.setattr(chat, "_coll", lambda: store)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    # At the check: the webhook host answers a public address.
    monkeypatch.setattr(siem_forwarder, "_resolve_all", h.fake_resolver())
    store.docs["chat_channels"] = {"_id": "chat_channels", "urls_enc": ms.encrypt(json.dumps([h.WEBHOOK_URL]))}
    return store


def _resolver(monkeypatch: pytest.MonkeyPatch, table: dict[str, list[str]]) -> None:
    """What the name answers at the connect (``socket.getaddrinfo``, the resolver urllib3 uses)."""

    def _getaddrinfo(host, port, *_a, **_k):
        if host not in table:
            raise socket.gaierror(f"fixture resolver: no answer for {host}")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (a, int(port or 443))) for a in table[host]]

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo)


def _dials(monkeypatch: pytest.MonkeyPatch, *, accept: bool = False) -> list[tuple]:
    dials: list[tuple] = []

    def _connect(_sock, address):
        dials.append(tuple(address)[:2])
        if not accept:
            raise ConnectionRefusedError("fixture: no network in tests")

    monkeypatch.setattr(socket.socket, "connect", _connect)
    return dials


@pytest.mark.parametrize(
    "host,url,inside",
    [
        pytest.param(h.WEBHOOK_HOST, h.WEBHOOK_URL, "127.0.0.1", id="webhook-loopback"),
        pytest.param(h.WEBHOOK_HOST, h.WEBHOOK_URL, "169.254.169.254", id="webhook-link-local-metadata"),
        pytest.param(h.WEBHOOK_HOST, h.WEBHOOK_URL, "::1", id="webhook-loopback-v6"),
        pytest.param("hooks.slack.com", h.SLACK_URL, "127.0.0.1", id="slack-fixed-host-loopback"),
        pytest.param(h.WEBHOOK_HOST, h.WEBHOOK_URL, "192.0.2.11", id="webhook-own-data-address"),
        pytest.param("hooks.slack.com", h.SLACK_URL, "192.0.2.10", id="slack-own-management-address"),
    ],
)
def test_a_host_that_re_resolves_inside_after_the_check_is_never_reached(engine, monkeypatch, host, url,
                                                                         inside: str) -> None:
    from sidecar.app.mail_engine import chat
    from sidecar.app.mail_engine import settings as ms

    engine.docs["chat_channels"]["urls_enc"] = ms.encrypt(json.dumps([url]))
    _resolver(monkeypatch, {host: [inside]})
    dials = _dials(monkeypatch)
    out = asyncio.run(chat.notify(title="[Amastan · System] Disk almost full", body="b", severity="warning"))
    assert out["status"] == "failed", out
    assert dials == [], f"the rebound address {inside} was dialled: {dials}"


def test_one_internal_answer_among_public_ones_refuses_the_name(engine, monkeypatch) -> None:
    """Every address must pass, as for SIEM: a mixed answer is not dialled at all."""
    from sidecar.app.mail_engine import chat

    _resolver(monkeypatch, {h.WEBHOOK_HOST: [PUBLIC, "127.0.0.1"]})
    dials = _dials(monkeypatch)
    out = asyncio.run(chat.notify(title="t", body="b", severity="warning"))
    assert out["status"] == "failed" and dials == [], dials


def test_the_post_dials_the_checked_address_and_keeps_the_name_for_sni(engine, monkeypatch) -> None:
    import urllib3.connection

    from sidecar.app.mail_engine import chat

    _resolver(monkeypatch, {h.WEBHOOK_HOST: [PUBLIC]})
    dials = _dials(monkeypatch, accept=True)
    sni: list[str | None] = []

    def _wrap(*_a, **k):
        sni.append(k.get("server_hostname"))
        raise ssl.SSLError("fixture: no TLS in tests")

    monkeypatch.setattr(urllib3.connection, "ssl_wrap_socket", _wrap)
    asyncio.run(chat.notify(title="t", body="b", severity="warning"))
    assert dials and set(dials) == {(PUBLIC, 443)}, dials
    assert sni and set(sni) == {h.WEBHOOK_HOST}, sni


class _FakeSocket:
    """Enough of a TCP socket for urllib3 / http.client over plain http: records what is sent."""

    def __init__(self, *_a, **_k) -> None:
        self.peer: tuple | None = None
        self.sent = b""

    def connect(self, address) -> None:
        self.peer = tuple(address)[:2]
        _FakeSocket.made.append(self)

    def sendall(self, data) -> None:
        self.sent += bytes(data)

    def makefile(self, *_a, **_k):
        return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

    def settimeout(self, *_a) -> None:
        pass

    def setsockopt(self, *_a) -> None:
        pass

    def close(self) -> None:
        pass

    made: list = []


def test_the_host_header_stays_the_name(monkeypatch) -> None:
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")
    import urllib3

    from sidecar.app.mail_engine import chat

    _resolver(monkeypatch, {h.WEBHOOK_HOST: [PUBLIC]})
    _FakeSocket.made = []
    monkeypatch.setattr(socket, "socket", _FakeSocket)
    with chat._send_guard():
        r = urllib3.HTTPConnectionPool(h.WEBHOOK_HOST, 80, retries=False).request("POST", "/hook", body=b"{}")
    assert r.status == 200
    (sock,) = _FakeSocket.made
    assert sock.peer == (PUBLIC, 80)
    assert f"Host: {h.WEBHOOK_HOST}".encode() in sock.sent, sock.sent[:200]


def test_outside_a_chat_send_urllib3_is_untouched(monkeypatch) -> None:
    """The guard is per send (the sidecar process imports this module too): no global change."""
    import urllib3.util.connection as u3

    from sidecar.app.mail_engine import chat

    chat._install_connect_guard()
    _resolver(monkeypatch, {"internal.example.test": ["127.0.0.1"]})
    dials = _dials(monkeypatch)
    with pytest.raises(ConnectionRefusedError):
        u3.create_connection(("internal.example.test", 80), timeout=1)
    assert dials == [("127.0.0.1", 80)]


def test_the_mail_engine_sends_from_the_management_egress() -> None:
    """Container and data-plane destinations are refused by the egress rules, not in the process:
    the mail engine is a member of W9-1's management egress overlay (its default route), networks
    only, as Keycloak: only the exporter reads the egress state (W9-1). The renders on every layout:
    tests/scripts/test_w9_5_pagerduty_compose.py and test_w9_1e_export_egress_layouts.py."""
    overlay = ROOT / "compose/overlays/mgmt-egress.yml"
    assert overlay.is_file(), "W9-1's compose/overlays/mgmt-egress.yml is not on this branch"
    doc = yaml.safe_load(overlay.read_text(encoding="utf-8")) or {}
    svc = (doc.get("services") or {}).get("mail-engine") or {}
    nets = svc.get("networks") or {}
    assert "mgmt-egress" in nets and int((nets["mgmt-egress"] or {}).get("gw_priority") or 0) == 100
    assert set(svc) == {"networks"}, f"the overlay gives the mail engine its network only: {sorted(svc)}"


# --- ruling W9-5 P3-FOLD -------------------------------------------------------------------------------
PROXY_HOST, PROXY_ADDR, PROXY_PORT = "proxy.corp.test", "10.9.9.9", 3128
PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")


@pytest.fixture
def decoy(monkeypatch: pytest.MonkeyPatch):
    """A listening decoy proxy (loopback, real socket) behind an allowed private address: a dial to
    proxy.corp.test:3128 (10.9.9.9) is carried to it, so honouring the proxy env reaches it."""
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.1)
    hits: list[int] = []
    stop = threading.Event()

    def _serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            hits.append(1)
            conn.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    for var in PROXY_VARS:
        monkeypatch.setenv(var, f"http://{PROXY_HOST}:{PROXY_PORT}")
        monkeypatch.delenv(var.lower(), raising=False)
    for var in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    real_connect = socket.socket.connect
    dials: list[tuple] = []

    def _connect(sock, address):
        dials.append(tuple(address)[:2])
        if tuple(address)[:2] == (PROXY_ADDR, PROXY_PORT):
            return real_connect(sock, srv.getsockname())
        raise ConnectionRefusedError("fixture: no network in tests")

    monkeypatch.setattr(socket.socket, "connect", _connect)
    try:
        yield hits, dials
    finally:
        stop.set()
        t.join(2)
        srv.close()


@pytest.mark.parametrize("host,url", [pytest.param(h.WEBHOOK_HOST, h.WEBHOOK_URL, id="webhook"),
                                      pytest.param("hooks.slack.com", h.SLACK_URL, id="slack")])
def test_a_chat_send_ignores_the_proxy_environment(engine, monkeypatch, decoy, host: str, url: str) -> None:
    """Same rule as W9-1's exporter: no proxy from the environment, only the checked address dialled."""
    from sidecar.app.mail_engine import chat
    from sidecar.app.mail_engine import settings as ms

    hits, dials = decoy
    engine.docs["chat_channels"]["urls_enc"] = ms.encrypt(json.dumps([url]))
    _resolver(monkeypatch, {host: [PUBLIC], PROXY_HOST: [PROXY_ADDR]})
    asyncio.run(chat.notify(title="t", body="b", severity="warning"))
    assert (PROXY_ADDR, PROXY_PORT) not in dials and hits == [], f"the proxy was used: {dials}"
    assert dials and set(dials) == {(PUBLIC, 443)}, dials


def test_outside_a_chat_send_requests_keeps_its_proxy_environment(monkeypatch, decoy) -> None:
    """The proxy rule is per send, like the pin: the sidecar process's own requests are unchanged."""
    import requests

    from sidecar.app.mail_engine import chat

    hits, dials = decoy
    chat._install_connect_guard()
    _resolver(monkeypatch, {h.WEBHOOK_HOST: [PUBLIC], PROXY_HOST: [PROXY_ADDR]})
    with pytest.raises(requests.RequestException):
        requests.get(f"http://{h.WEBHOOK_HOST}/x", timeout=2)
    assert (PROXY_ADDR, PROXY_PORT) in dials


@pytest.mark.parametrize("inside,code", [("127.0.0.1", "address_refused"), ("192.0.2.10", "address_refused")])
def test_a_connect_refusal_says_address_refused_with_the_fixed_phrase(engine, monkeypatch, caplog, inside: str,
                                                                      code: str) -> None:
    """The pin's refusal is the channel's reason (not channel_refused / unreachable), with a fixed
    phrase that never names the address."""
    from sidecar.app.mail_engine import chat, egress_pin

    _resolver(monkeypatch, {h.WEBHOOK_HOST: [inside]})
    dials = _dials(monkeypatch)
    with caplog.at_level("DEBUG"):
        out = asyncio.run(chat.test_channel(0))
        sent = asyncio.run(chat.notify(title="t", body="b", severity="warning"))
    assert dials == []
    assert out["status"] == "failed" and out["reason"] == code, out
    assert out["detail"] == egress_pin.PHRASES[code]
    assert sent["status"] == "failed" and sent["reason"] == code, sent
    (st,) = engine.docs["chat_channels"]["status"].values()
    assert st["last_error"] == code
    seen = json.dumps(out) + json.dumps(sent, default=str) + json.dumps(st) + caplog.text
    assert inside not in seen and h.WEBHOOK_HOST not in out["detail"], "the refused destination was shown"
