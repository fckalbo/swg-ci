"""Ruling W9-1 OWN-ADDR: the box's own addresses are never a SIEM destination.

A webhook or syslog host whose resolved addresses (any answer, IPv4-mapped included) hold the
box's own SWG_MGMT_IP or SWG_DATA_IP is refused in the address check that runs before the pinned
connect (``siem_forwarder._refused_reason`` via ``_pin_destination`` / ``send_syslog_lines``), the
same check for in-process and exporter sends. Nothing is dialled. The refusal is a fixed phrase in
the style of W9-2's metrics_custody ("data-plane address") and never repeats the address. Other
private addresses (an on-site SIEM) stay allowed.
"""

from __future__ import annotations

import json
import logging
import socket
from pathlib import Path

import httpx
import pytest

from sidecar.app.integrations import siem_tls
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.test_siem_hunt_p2_round4 import _RecordingBackend
from sidecar.tests.test_siem_hunt_p2_round5 import _Datagrams

MGMT = "10.0.2.15"
DATA = "10.0.3.15"
ON_SITE = "10.0.5.5"
PUBLIC = "203.0.113.10"
SUBNET = "172.31.4.0/28"
NAME = "siem.example"

OWN = [
    pytest.param(MGMT, "management-plane", id="management"),
    pytest.param(DATA, "data-plane", id="data"),
    pytest.param("::ffff:" + MGMT, "management-plane", id="management-v4-mapped"),
    pytest.param("::ffff:" + DATA, "data-plane", id="data-v4-mapped"),
]


class _Answers:
    """getaddrinfo stand-in: every lookup answers ``addrs`` (a public address first, so only the
    "any answer" rule can refuse)."""

    def __init__(self, *addrs: str) -> None:
        self.addrs = addrs
        self.calls: list[str] = []

    def __call__(self, host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
        self.calls.append(str(host))
        out = []
        for a in self.addrs:
            fam = socket.AF_INET6 if ":" in a else socket.AF_INET
            sa = (a, int(port or 0), 0, 0) if fam == socket.AF_INET6 else (a, int(port or 0))
            out.append((fam, socket.SOCK_STREAM, 6, "", sa))
        return out


@pytest.fixture(params=["in_process", "exporter"])
def sender(request, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    """The two processes that may send, each with the real export gate open: the sidecar opted in
    (SIEM_EXPORT_IN_PROCESS=1) and the exporter role. Both know the box's two addresses."""
    state = tmp_path / "mgmt-egress.json"
    state.write_text(json.dumps({"state": "ready", "src": MGMT, "iface": "ens3", "subnet": SUBNET}), encoding="utf-8")
    monkeypatch.setenv("SWG_MGMT_IP", MGMT)
    monkeypatch.setenv("SWG_DATA_IP", DATA)
    monkeypatch.setenv("SWG_MGMT_EGRESS", "on")
    monkeypatch.setenv("SWG_MGMT_EGRESS_SUBNET", SUBNET)
    monkeypatch.setenv("SIEM_MGMT_EGRESS_STATE", str(state))
    if request.param == "exporter":
        monkeypatch.setenv("SWG_SIEM_EXPORTER", "1")
        monkeypatch.setenv("SIEM_EXPORT_IN_PROCESS", "0")
    else:
        monkeypatch.delenv("SWG_SIEM_EXPORTER", raising=False)
        monkeypatch.setenv("SIEM_EXPORT_IN_PROCESS", "1")
    assert siem._export_gate() is None, "fixture: this process may send"
    siem_tls.drop_connection()
    yield request.param
    siem_tls.drop_connection()


def _no_address_in(text: str, addr: str) -> None:
    bare = addr.removeprefix("::ffff:")
    assert bare not in text and addr not in text, f"the refusal repeats the address: {text!r}"


async def _webhook(monkeypatch, *addrs: str) -> tuple[bool, str, _RecordingBackend, _Answers]:
    answers = _Answers(*addrs)
    monkeypatch.setattr(socket, "getaddrinfo", answers)
    transport = httpx.AsyncHTTPTransport(retries=0)
    backend = _RecordingBackend()
    transport._pool._network_backend = backend  # test-only: no socket is opened
    async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
        ok, _status, err = await siem._webhook_post(client, f"https://{NAME}/hook", [{"event_type": "block"}], max_attempts=1)
    return ok, err, backend, answers


@pytest.mark.parametrize("own,kind", OWN)
@pytest.mark.asyncio
async def test_a_webhook_to_the_box_itself_is_refused(monkeypatch, caplog, sender, own: str, kind: str) -> None:
    caplog.set_level(logging.DEBUG)
    ok, err, backend, answers = await _webhook(monkeypatch, PUBLIC, own)
    assert ok is False
    assert err == f"destination refused: {kind} address", err
    assert backend.tcp == [], "nothing is dialled"
    assert answers.calls == [NAME]
    _no_address_in(err, own)
    _no_address_in(caplog.text, own)


@pytest.mark.parametrize("own,kind", OWN)
@pytest.mark.asyncio
async def test_pin_destination_refuses_the_box_itself(monkeypatch, sender, own: str, kind: str) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(own))
    refusal, pinned = await siem._pin_destination(f"http://{NAME}/hook")
    assert pinned is None and refusal == f"destination refused: {kind} address"


@pytest.mark.parametrize("own,kind", OWN)
@pytest.mark.asyncio
async def test_syslog_tls_to_the_box_itself_is_refused(monkeypatch, caplog, sender, own: str, kind: str) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(PUBLIC, own))
    dialled: list[str] = []

    async def _open_connection(host=None, port=None, **_kw):
        dialled.append(str(host))
        raise OSError("test: no connection")

    monkeypatch.setattr(siem_tls.asyncio, "open_connection", _open_connection)
    tls = siem_tls.SyslogTls(ca_pem=None, client_cert_pem=None, client_key_pem=None, hostname="amastan", epoch=1)
    assert await siem.send_syslog_lines(["a"], host=NAME, port=6514, tls=tls) is False
    assert dialled == []
    assert siem_tls.last_error() == f"refused_address:{kind}"
    _no_address_in(caplog.text, own)


@pytest.mark.parametrize("own,kind", OWN)
@pytest.mark.asyncio
async def test_syslog_udp_to_the_box_itself_is_refused(monkeypatch, caplog, sender, own: str, kind: str) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(own))
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host=NAME, port=514) is False
    assert dg.endpoints == []
    assert siem_tls.last_error() == f"refused_address:{kind}"
    _no_address_in(caplog.text, own)


@pytest.mark.asyncio
async def test_an_on_site_private_siem_is_allowed(monkeypatch, sender) -> None:
    ok, err, backend, _answers = await _webhook(monkeypatch, ON_SITE)
    assert ok is False and backend.tcp and all(h == ON_SITE for h, _p in backend.tcp), (err, backend.tcp)
    assert not err.startswith("destination refused"), err
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(ON_SITE))
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host=NAME, port=514) is True
    assert dg.endpoints == [(ON_SITE, 514)]


@pytest.mark.asyncio
async def test_without_the_box_addresses_nothing_extra_is_refused(monkeypatch, sender) -> None:
    """An empty SWG_DATA_IP (a Community box without a data role) refuses nothing more."""
    monkeypatch.setenv("SWG_DATA_IP", "")
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(DATA))
    refusal, pinned = await siem._pin_destination(f"http://{NAME}/hook")
    assert refusal is None and pinned is not None


@pytest.mark.parametrize("role", ["SWG_MGMT_IP", "SWG_DATA_IP"])
@pytest.mark.asyncio
async def test_an_unreadable_box_address_refuses_every_destination(monkeypatch, sender, role: str) -> None:
    """A check that cannot verify fails: a role variable set to something that is not an address
    refuses the send (fixed phrase, the value never repeated) rather than skipping the check."""
    if role == "SWG_MGMT_IP":
        # The egress gate compares the state's source with this value; keep it open for the case.
        monkeypatch.setattr(siem, "_export_gate", lambda: None)
    monkeypatch.setenv(role, "not-an-address")
    ok, err, backend, _answers = await _webhook(monkeypatch, ON_SITE)
    assert ok is False and err == "destination refused: box address unreadable" and backend.tcp == [], err
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(ON_SITE))
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host=NAME, port=514) is False
    assert dg.endpoints == [] and siem_tls.last_error() == "refused_address:box_address_unreadable"
