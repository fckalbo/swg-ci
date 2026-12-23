"""Ruling W9-1 EGRESS-PIN (a): the exporter connects to the exact address it checked.

The W9-5 finding: a host that answers a public address for the check and an internal one
afterwards (127.0.0.1, 169.254.169.254, the box's own data address) must never be dialled there.
Each sender resolves once, checks every answer and connects to the checked address, keeping the
name for TLS (SNI and the certificate check) and for HTTP (Host):

- webhook: ``siem_forwarder._pin_destination`` / ``_webhook_post`` (the real httpx stack, its
  network backend replaced: no socket is opened);
- syslog TLS: ``siem_forwarder.send_syslog_lines`` -> ``siem_tls.send_frames`` -> ``siem_tls._open``
  (``asyncio.open_connection`` replaced);
- syslog UDP: the same sender, ``create_datagram_endpoint`` replaced.

The pinning predates this ruling (hunt P2 round 4/5); these cases are guards that pass before by
design, for the three internal answers the ruling names.
"""

from __future__ import annotations

import asyncio
import socket

import httpx
import pytest

from sidecar.app.integrations import siem_tls
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.test_siem_hunt_p2_round4 import _RecordingBackend
from sidecar.tests.test_siem_hunt_p2_round5 import _Datagrams

PUBLIC_IP = "203.0.113.10"
DATA_IP = "10.0.2.16"
INTERNAL = ["127.0.0.1", "169.254.169.254", DATA_IP]


class _Rebinding:
    """getaddrinfo stand-in: the first lookup answers the public address, every later one ``later``."""

    def __init__(self, later: str) -> None:
        self.later = later
        self.calls: list[str] = []

    def __call__(self, host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
        self.calls.append(str(host))
        addr = PUBLIC_IP if len(self.calls) == 1 else self.later
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, int(port or 0)))]


@pytest.fixture(autouse=True)
def _box_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_DATA_IP", DATA_IP)
    # The egress gate (a management address needs the host's ready state) is tested elsewhere;
    # here the process may send, so what is dialled is what the test sees.
    monkeypatch.delenv("SWG_MGMT_IP", raising=False)
    monkeypatch.setattr(siem, "_export_gate", lambda: None)
    siem_tls.drop_connection()
    yield
    siem_tls.drop_connection()


@pytest.mark.parametrize("later", INTERNAL)
@pytest.mark.asyncio
async def test_webhook_connects_to_the_checked_address_only(monkeypatch, later: str) -> None:
    resolver = _Rebinding(later)
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    transport = httpx.AsyncHTTPTransport(retries=0)
    backend = _RecordingBackend()
    transport._pool._network_backend = backend  # test-only: no socket is opened
    async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
        ok, _s, _e = await siem._webhook_post(
            client, "https://siem.example/hook", [{"event_type": "block"}], max_attempts=2
        )
    assert ok is False  # the backend never connects
    assert backend.tcp and all(h == PUBLIC_IP for h, _p in backend.tcp), backend.tcp
    assert later not in [h for h, _p in backend.tcp]
    assert set(backend.tls_names) == {"siem.example"}, "SNI and the certificate check keep the name"
    assert resolver.calls == ["siem.example"], "resolved once: no second lookup to rebind"


@pytest.mark.parametrize("later", INTERNAL)
@pytest.mark.asyncio
async def test_syslog_tls_connects_to_the_checked_address_only(monkeypatch, later: str) -> None:
    resolver = _Rebinding(later)
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    dialled: list[tuple[str, int, str | None]] = []

    async def _open_connection(host=None, port=None, *, ssl=None, server_hostname=None, **_kw):
        dialled.append((str(host), int(port), server_hostname))
        raise OSError("test: no connection")

    monkeypatch.setattr(siem_tls.asyncio, "open_connection", _open_connection)
    tls = siem_tls.SyslogTls(ca_pem=None, client_cert_pem=None, client_key_pem=None, hostname="amastan", epoch=1)
    for _ in range(2):  # a retry resolves again: the first answer is checked each time
        resolver.calls.clear()
        ok = await siem.send_syslog_lines(["a"], host="siem.example", port=6514, tls=tls)
        assert ok is False
        assert resolver.calls == ["siem.example"], "resolved once per send"
    assert dialled == [(PUBLIC_IP, 6514, "siem.example")] * 2, dialled


@pytest.mark.parametrize("later", INTERNAL)
@pytest.mark.asyncio
async def test_syslog_udp_sends_to_the_checked_address_only(monkeypatch, later: str) -> None:
    resolver = _Rebinding(later)
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a", "b"], host="siem.example", port=514) is True
    assert dg.endpoints == [(PUBLIC_IP, 514)]
    assert resolver.calls == ["siem.example"]


def test_every_sender_connects_to_the_pinned_address() -> None:
    """Static: the connect calls take the checked address, never the configured host name."""
    import inspect

    src = inspect.getsource(siem.send_syslog_lines)
    assert "send_frames(checked_ip," in src and "remote_addr=(checked_ip," in src
    assert "await client.post(pinned.url," in inspect.getsource(siem._webhook_post)
    assert "host=ip," in inspect.getsource(siem_tls._open)
