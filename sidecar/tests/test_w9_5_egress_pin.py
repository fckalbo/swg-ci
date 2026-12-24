"""W9-5 (CTO Q13): the SMTP relay gets the chat sender's address check and pinned connect.

- One check for chat and mail (``mail_engine/egress_pin.py``): the SIEM rule (imported: loopback,
  link-local, metadata, unspecified, multicast refused; private ranges allowed) plus the box's own
  ``SWG_MGMT_IP`` and ``SWG_DATA_IP``. When the mail engine does not know them, nothing is sent (a check
  that cannot verify fails).
- The relay host is resolved once, every address checked, only those dialled; STARTTLS and implicit
  TLS keep the certificate check on the name (``server_hostname`` = the relay name).
- Every pinned lookup (chat and mail) is bounded: 5 s, then the send is refused (``cannot_resolve``).

Nothing here opens a socket: the resolver and the socket are fakes, every dial is recorded.
"""

from __future__ import annotations

import io
import socket
import ssl
import threading
import time
from email.message import EmailMessage
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RELAY = "relay.example.test"
MGMT, DATA = "192.0.2.10", "192.0.2.11"


@pytest.fixture(autouse=True)
def _planes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_MGMT_IP", MGMT)
    monkeypatch.setenv("SWG_DATA_IP", DATA)


def _resolver(monkeypatch, table: dict[str, list[str]]) -> list[str]:
    asked: list[str] = []

    def _getaddrinfo(host, port, *_a, **_k):
        asked.append(host)
        if host not in table:
            raise socket.gaierror(f"fixture resolver: no answer for {host}")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, int(port)))
                for a in table[host]]

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo)
    return asked


class FakeSmtpSocket:
    """A TCP socket to a scripted relay: greeting, EHLO (STARTTLS offered), STARTTLS go-ahead."""

    made: list["FakeSmtpSocket"] = []
    script = (b"220 relay.example.test ESMTP\r\n"
              b"250-relay.example.test\r\n250 STARTTLS\r\n"
              b"220 go ahead\r\n")

    def __init__(self, *_a, **_k) -> None:
        self.peer: tuple | None = None
        self.sent = b""

    def connect(self, address) -> None:
        self.peer = tuple(address)[:2]
        FakeSmtpSocket.made.append(self)

    def makefile(self, *_a, **_k):
        return io.BytesIO(self.script)

    def sendall(self, data) -> None:
        self.sent += bytes(data)

    def settimeout(self, *_a) -> None:
        pass

    def setsockopt(self, *_a) -> None:
        pass

    def close(self) -> None:
        pass


@pytest.fixture
def relay_socket(monkeypatch):
    FakeSmtpSocket.made = []
    monkeypatch.setattr(socket, "socket", FakeSmtpSocket)
    return FakeSmtpSocket.made


@pytest.fixture
def tls_names(monkeypatch):
    """Record the name every TLS wrap checks the certificate against, then stop (no TLS in tests)."""
    from sidecar.app.mail_engine import outbound

    names: list[tuple[str | None, bool, int]] = []
    real = ssl.create_default_context

    def _ctx(*a, **k):
        ctx = real(*a, **k)

        def _wrap(_sock, *_a, server_hostname=None, **_k):
            names.append((server_hostname, ctx.check_hostname, ctx.verify_mode))
            raise ssl.SSLError("fixture: no TLS in tests")

        ctx.wrap_socket = _wrap
        return ctx

    monkeypatch.setattr(outbound.ssl, "create_default_context", _ctx)
    return names


def _settings(security: str = "starttls", host: str = RELAY, port: int = 587) -> dict:
    return {"host": host, "port": port, "security": security, "username": "", "password": "",
            "from_addr": "alerts@example.test"}


def _msg() -> EmailMessage:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "alerts@example.test", "soc@example.test", "t"
    m.set_content("b")
    return m


@pytest.mark.parametrize("inside", ["127.0.0.1", "169.254.169.254", "::1", MGMT, DATA],
                         ids=["loopback", "link-local-metadata", "loopback-v6", "own-management", "own-data"])
def test_a_relay_name_that_answers_inside_is_never_dialled(monkeypatch, relay_socket, inside: str) -> None:
    from sidecar.app.mail_engine import egress_pin, outbound

    _resolver(monkeypatch, {RELAY: [inside]})
    with pytest.raises(egress_pin.AddressRefused) as exc:
        outbound._submit(_settings(), _msg())
    assert exc.value.code == "address_refused", exc.value
    assert relay_socket == [], "a refused address was dialled"
    assert outbound._reason(exc.value) == "address_refused"


@pytest.mark.parametrize("literal", ["127.0.0.1", MGMT, DATA])
def test_an_address_typed_as_the_relay_is_checked_too(monkeypatch, relay_socket, literal: str) -> None:
    from sidecar.app.mail_engine import egress_pin, outbound

    _resolver(monkeypatch, {literal: [literal]})
    with pytest.raises(egress_pin.AddressRefused):
        outbound._submit(_settings(host=literal), _msg())
    assert relay_socket == []


def test_a_private_relay_is_allowed_and_starttls_checks_the_certificate_on_the_name(
        monkeypatch, relay_socket, tls_names) -> None:
    from sidecar.app.mail_engine import outbound

    asked = _resolver(monkeypatch, {RELAY: ["10.20.0.25"]})
    with pytest.raises(ssl.SSLError):
        outbound._submit(_settings("starttls"), _msg())
    (sock,) = relay_socket
    assert sock.peer == ("10.20.0.25", 587), "the checked address is the one dialled"
    assert asked == [RELAY], "one lookup: the address checked is the address used"
    assert b"STARTTLS" in sock.sent
    assert tls_names == [(RELAY, True, ssl.CERT_REQUIRED)]


def test_implicit_tls_checks_the_certificate_on_the_name(monkeypatch, relay_socket, tls_names) -> None:
    from sidecar.app.mail_engine import outbound

    _resolver(monkeypatch, {RELAY: ["10.20.0.25"]})
    with pytest.raises(ssl.SSLError):
        outbound._submit(_settings("ssl", port=465), _msg())
    assert [s.peer for s in relay_socket] == [("10.20.0.25", 465)]
    assert tls_names == [(RELAY, True, ssl.CERT_REQUIRED)]


def test_one_internal_answer_refuses_the_relay_name(monkeypatch, relay_socket) -> None:
    from sidecar.app.mail_engine import egress_pin, outbound

    _resolver(monkeypatch, {RELAY: ["10.20.0.25", "127.0.0.1"]})
    with pytest.raises(egress_pin.AddressRefused):
        outbound._submit(_settings(), _msg())
    assert relay_socket == []


@pytest.mark.parametrize("unset", ["SWG_MGMT_IP", "SWG_DATA_IP"])
def test_unknown_own_addresses_mean_nothing_is_sent(monkeypatch, relay_socket, unset: str) -> None:
    """The check cannot verify the destination is not this box: it fails, it does not pass."""
    from sidecar.app.mail_engine import egress_pin, outbound

    monkeypatch.delenv(unset)
    _resolver(monkeypatch, {RELAY: ["10.20.0.25"]})
    with pytest.raises(egress_pin.AddressRefused) as exc:
        outbound._submit(_settings(), _msg())
    assert exc.value.code == "own_addresses_unknown"
    assert relay_socket == []


def test_the_lookup_is_bounded_for_mail(monkeypatch, relay_socket) -> None:
    from sidecar.app.mail_engine import egress_pin, outbound

    release = threading.Event()

    def _stuck(*_a, **_k):
        release.wait(30)
        raise socket.gaierror("released")

    monkeypatch.setattr(socket, "getaddrinfo", _stuck)
    monkeypatch.setattr(egress_pin, "LOOKUP_TIMEOUT_S", 0.3)
    started = time.monotonic()
    try:
        with pytest.raises(egress_pin.AddressRefused) as exc:
            outbound._submit(_settings(), _msg())
    finally:
        release.set()
    assert time.monotonic() - started < 3
    assert exc.value.code == "cannot_resolve" and "lookup" in str(exc.value)
    assert relay_socket == []


def test_the_lookup_is_bounded_for_chat(monkeypatch) -> None:
    import urllib3.util.connection as u3

    from sidecar.app.mail_engine import chat, egress_pin

    release = threading.Event()

    def _stuck(*_a, **_k):
        release.wait(30)
        raise socket.gaierror("released")

    monkeypatch.setattr(socket, "getaddrinfo", _stuck)
    monkeypatch.setattr(egress_pin, "LOOKUP_TIMEOUT_S", 0.3)
    started = time.monotonic()
    try:
        with chat._send_guard(), pytest.raises(egress_pin.AddressRefused) as exc:
            u3.create_connection(("hooks.example.test", 443), timeout=10)
    finally:
        release.set()
    assert time.monotonic() - started < 3 and exc.value.code == "cannot_resolve"


def test_the_lookup_bound_is_5_seconds_and_the_check_is_imported_not_copied() -> None:
    from sidecar.app.mail_engine import egress_pin

    assert egress_pin.LOOKUP_TIMEOUT_S == 5.0
    src = (ROOT / "sidecar/app/mail_engine/egress_pin.py").read_text(encoding="utf-8")
    assert "siem_forwarder" in src and "_refused_reason" in src
    assert "_METADATA_ADDRS" not in src and "is_link_local" not in src, "copy of the SIEM check"
    out = (ROOT / "sidecar/app/mail_engine/outbound.py").read_text(encoding="utf-8")
    assert "egress_pin" in out and "smtplib.SMTP(s[" not in out and "SMTP_SSL(s[" not in out


# --- ruling W9-5 P3-FOLD -------------------------------------------------------------------------------
def test_the_relay_ignores_the_proxy_environment(monkeypatch, relay_socket, tls_names) -> None:
    """smtplib through the pin: proxy variables change nothing, only the checked relay address is dialled."""
    from sidecar.app.mail_engine import outbound

    for var in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(var, "http://proxy.corp.test:3128")
    asked = _resolver(monkeypatch, {RELAY: ["10.20.0.25"], "proxy.corp.test": ["10.9.9.9"]})
    with pytest.raises(ssl.SSLError):
        outbound._submit(_settings("starttls"), _msg())
    assert [s.peer for s in relay_socket] == [("10.20.0.25", 587)]
    assert asked == [RELAY]


@pytest.mark.parametrize("answer,code", [("127.0.0.1", "address_refused"), (DATA, "address_refused")])
def test_a_relay_refusal_is_recorded_as_address_refused_with_the_fixed_phrase(monkeypatch, caplog,
                                                                               answer: str, code: str) -> None:
    """Through outbound.send (asyncio): dials are recorded on connect, socket.socket itself stays real."""
    import asyncio

    from sidecar.app.mail_engine import egress_pin, outbound
    from sidecar.app.mail_engine import settings as ms

    async def _load():
        return _settings()

    async def _no_wait(_s):
        return None

    monkeypatch.setattr(ms, "load", _load)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    monkeypatch.setattr(outbound, "_backoff", _no_wait)
    _resolver(monkeypatch, {RELAY: [answer]})
    dials: list[tuple] = []
    monkeypatch.setattr(socket.socket, "connect", lambda _s, a: dials.append(tuple(a)[:2]))
    with caplog.at_level("DEBUG"):
        out = asyncio.run(outbound.send(to=["soc@example.test"], subject="s", text="t"))
    assert dials == []
    assert out["status"] == "failed" and out["reason"] == code, out
    assert out["detail"] == f"refused ({code}): {egress_pin.PHRASES[code]}"
    assert answer not in str(out) + caplog.text and RELAY not in out["detail"]


def test_every_pin_refusal_has_a_fixed_phrase_without_a_destination() -> None:
    from sidecar.app.mail_engine import egress_pin

    assert set(egress_pin.PHRASES) == {"address_refused", "own_addresses_unknown", "cannot_resolve"}
    for code, phrase in egress_pin.PHRASES.items():
        assert str(egress_pin.AddressRefused(code)) == f"refused ({code}): {phrase}"
        assert "{" not in phrase and not any(ch.isdigit() for ch in phrase.replace("5 s", ""))
