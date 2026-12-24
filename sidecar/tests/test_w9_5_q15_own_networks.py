"""Ruling W9-5 Q15 (P2): a sender never reaches a destination on its own container networks.

The mail engine and W9-1's exporter stay on ``swg-network`` (Mongo): a destination inside that
subnet is reached on the connected route, never through the management egress bridge. The one
address rule both senders use (``siem_forwarder._own_address_kind``, called by ``egress_pin``) now
refuses, at every send:

- an address inside a subnet on a link of the sender's own interfaces, read at send time from its
  network namespace (``/proc/self/net/route``, ``/proc/self/net/ipv6_route``);
- an address inside the box's container ranges the app knows (W9-2's ``metrics_custody.DOCKER_CIDRS``:
  the pinned Docker pools and the fixed compose subnets, ``swg-network`` and the egress bridge included);
- when the routes cannot be read, every destination (the check cannot verify).

Other private addresses (an on-site SIEM, an internal relay) stay allowed. Each refusal is a fixed
phrase that never names the address, and nothing is dialled. Senders: the exporter's webhook and
syslog (TLS and UDP), the mail engine's chat and SMTP relay. Nothing opens a socket.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
import struct
from pathlib import Path

import pytest

from sidecar.app.integrations import siem_tls
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests import w9_5_chat_harness as h
from sidecar.tests.test_siem_hunt_p2_round5 import _Datagrams
from sidecar.tests.test_w9_1_own_address import _Answers, _no_address_in, _webhook, sender  # noqa: F401
from sidecar.tests.test_w9_5_egress_pin import _settings

SWG_NET = "10.213.80.0/24"  # docker-compose.yml swg-network
IN_SWG_NET = "10.213.80.7"
OWN_LINK = "10.77.0.0/24"  # a link of this container outside every fixed range: only the routes know it
IN_OWN_LINK = "10.77.0.9"
DOCKER_POOL_ADDR = "172.18.0.5"  # a pinned Docker pool the sender is not attached to
ON_SITE = "10.20.0.25"
OWN_LINK_V6 = "fd00:77::/64"
IN_OWN_LINK_V6 = "fd00:77::9"
NAME = "siem.example"

CONTAINER = "container-network"
UNREADABLE = "own_networks_unreadable"


def _hex4(ip: str) -> str:
    """/proc/net/route prints the network-order bytes as a host-order integer."""
    return "%08X" % struct.unpack("=I", ipaddress.IPv4Address(ip).packed)[0]


def _v4_table(rows: list[tuple[str, str, str | None]]) -> str:
    out = ["Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"]
    for iface, cidr, gw in rows:
        net = ipaddress.IPv4Network(cidr)
        flags = 0x0001 | (0x0002 if gw else 0)
        out.append(f"{iface}\t{_hex4(str(net.network_address))}\t{_hex4(gw or '0.0.0.0')}\t{flags:04X}\t0\t0\t0\t"
                   f"{_hex4(str(net.netmask))}\t0\t0\t0")
    return "\n".join(out) + "\n"


def _v6_table(rows: list[tuple[str, int, str]]) -> str:
    out = []
    for cidr, flags, dev in rows:
        net = ipaddress.IPv6Network(cidr)
        out.append(f"{net.network_address.packed.hex()} {net.prefixlen:02x} {'0' * 32} 00 {'0' * 32} "
                   f"00000100 00000001 00000000 {flags:08x} {dev:>8}")
    return "\n".join(out) + "\n"


def _mail_engine_v4(*extra: tuple[str, str, str | None]) -> list[tuple[str, str, str | None]]:
    """The mail engine with W9-1's overlay: default route on the egress bridge, Mongo's swg-network."""
    return [("eth1", "0.0.0.0/0", "172.31.4.1"), ("eth0", SWG_NET, None), ("eth1", "172.31.4.0/28", None), *extra]


@pytest.fixture
def routes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point the rule at a route table of this test's container (never the test host's)."""

    def _set(v4: list | None, v6: list | None = ()) -> None:
        p4, p6 = tmp_path / "route", tmp_path / "ipv6_route"
        for p, body in ((p4, None if v4 is None else _v4_table(v4)), (p6, None if v6 is None else _v6_table(v6))):
            p.unlink(missing_ok=True)
            if body is not None:
                p.write_text(body, encoding="ascii")
        monkeypatch.setattr(siem, "_ROUTES_V4", str(p4), raising=False)
        monkeypatch.setattr(siem, "_ROUTES_V6", str(p6), raising=False)

    _set(_mail_engine_v4(), [("fe80::/64", 0x0001, "eth0"), ("::/0", 0x0201, "lo")])
    return _set


REFUSED = [
    pytest.param(IN_SWG_NET, lambda r: None, CONTAINER, id="swg-network"),
    pytest.param(IN_OWN_LINK, lambda r: r(_mail_engine_v4(("eth2", OWN_LINK, None))), CONTAINER, id="own-link-only-in-routes"),
    pytest.param("::ffff:" + IN_OWN_LINK, lambda r: r(_mail_engine_v4(("eth2", OWN_LINK, None))), CONTAINER,
                 id="own-link-v4-mapped"),
    pytest.param(IN_OWN_LINK_V6, lambda r: r(_mail_engine_v4(), [("fe80::/64", 1, "eth0"), (OWN_LINK_V6, 1, "eth0")]),
                 CONTAINER, id="own-link-v6"),
    pytest.param(DOCKER_POOL_ADDR, lambda r: None, CONTAINER, id="docker-pool"),
    pytest.param(ON_SITE, lambda r: r(None), UNREADABLE, id="routes-unreadable"),
    pytest.param(IN_OWN_LINK_V6, lambda r: r(_mail_engine_v4(), None), UNREADABLE, id="v6-routes-unreadable"),
]


# ---------- the rule ----------


def test_the_rule_reads_this_containers_own_routes() -> None:
    """The shipped paths (conftest points every unit test at a fixed container table instead)."""
    src = Path(siem.__file__).read_text(encoding="utf-8")
    assert '\n_ROUTES_V4 = "/proc/self/net/route"\n' in src
    assert '\n_ROUTES_V6 = "/proc/self/net/ipv6_route"\n' in src


@pytest.mark.parametrize("addr,setup,kind", REFUSED)
def test_the_shared_rule_refuses_the_senders_own_networks(monkeypatch, routes, addr, setup, kind) -> None:
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")
    setup(routes)
    assert siem._own_address_kind(addr) == kind


@pytest.mark.parametrize("addr", [ON_SITE, IN_OWN_LINK, "192.168.50.20", "172.16.5.10", "203.0.113.20"])
def test_other_private_addresses_stay_allowed(monkeypatch, routes, addr: str) -> None:
    """10.77.0.9 is allowed while it is not on a link of this container (the default table)."""
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")
    assert siem._own_address_kind(addr) is None


def test_the_default_route_and_reject_routes_refuse_nothing(monkeypatch, routes) -> None:
    """The default (0.0.0.0/0, ::/0) and the loopback reject route are not a link: they never refuse all."""
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")
    routes([("eth0", "0.0.0.0/0", None), ("eth0", SWG_NET, None)], [("::/0", 0x0201, "lo"), ("::/0", 0x0001, "eth0")])
    assert siem._own_address_kind("203.0.113.20") is None
    assert siem._own_address_kind("2001:db8::20") is None


# ---------- W9-1's exporter: webhook, syslog TLS and UDP ----------


@pytest.mark.parametrize("addr,setup,kind", REFUSED)
@pytest.mark.asyncio
async def test_an_exporter_webhook_to_its_own_network_is_refused(monkeypatch, caplog, sender, routes, addr, setup,
                                                                kind) -> None:
    caplog.set_level(logging.DEBUG)
    setup(routes)
    ok, err, backend, _answers = await _webhook(monkeypatch, "203.0.113.10", addr)
    phrase = "own networks unreadable" if kind == UNREADABLE else f"{kind} address"
    assert ok is False and err == f"destination refused: {phrase}", err
    assert backend.tcp == [], "nothing is dialled"
    _no_address_in(err, addr)
    _no_address_in(caplog.text, addr)


@pytest.mark.parametrize("addr,setup,kind", REFUSED)
@pytest.mark.asyncio
async def test_exporter_syslog_tls_to_its_own_network_is_refused(monkeypatch, caplog, sender, routes, addr, setup,
                                                                kind) -> None:
    caplog.set_level(logging.DEBUG)
    setup(routes)
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(addr))
    dialled: list[str] = []

    async def _open_connection(host=None, port=None, **_kw):
        dialled.append(str(host))
        raise OSError("test: no connection")

    monkeypatch.setattr(siem_tls.asyncio, "open_connection", _open_connection)
    tls = siem_tls.SyslogTls(ca_pem=None, client_cert_pem=None, client_key_pem=None, hostname="amastan", epoch=1)
    assert await siem.send_syslog_lines(["a"], host=NAME, port=6514, tls=tls) is False
    assert dialled == []
    assert siem_tls.last_error() == f"refused_address:{kind}"
    _no_address_in(caplog.text, addr)


@pytest.mark.parametrize("addr,setup,kind", REFUSED)
@pytest.mark.asyncio
async def test_exporter_syslog_udp_to_its_own_network_is_refused(monkeypatch, caplog, sender, routes, addr, setup,
                                                                kind) -> None:
    caplog.set_level(logging.DEBUG)
    setup(routes)
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(addr))
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host=NAME, port=514) is False
    assert dg.endpoints == []
    assert siem_tls.last_error() == f"refused_address:{kind}"
    _no_address_in(caplog.text, addr)


@pytest.mark.asyncio
async def test_the_exporter_still_reaches_an_on_site_siem(monkeypatch, sender, routes) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Answers(ON_SITE))
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host=NAME, port=514) is True
    assert dg.endpoints == [(ON_SITE, 514)]


# ---------- the mail engine: chat and the SMTP relay ----------


def _code(kind: str) -> str:
    return "own_addresses_unknown" if kind == UNREADABLE else "address_refused"


@pytest.fixture
def mail_planes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")


def _connect_answers(monkeypatch, table: dict[str, list[str]]) -> None:
    def _getaddrinfo(host, port, *_a, **_k):
        if host not in table:
            raise socket.gaierror(f"fixture resolver: no answer for {host}")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, int(port or 443)))
                for a in table[host]]

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo)


@pytest.mark.parametrize("addr,setup,kind", REFUSED)
def test_a_chat_send_to_its_own_network_is_refused(tmp_path, monkeypatch, caplog, mail_planes, routes, addr, setup,
                                                   kind) -> None:
    pytest.importorskip("apprise")
    from sidecar.app import database as database_mod
    from sidecar.app.mail_engine import chat, egress_pin, outbound
    from sidecar.app.mail_engine import settings as ms

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    store = h.FakeChatColl()
    monkeypatch.setattr(chat, "_coll", lambda: store)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    monkeypatch.setattr(siem, "_resolve_all", h.fake_resolver())  # at the save check: a public answer
    store.docs["chat_channels"] = {"_id": "chat_channels", "urls_enc": ms.encrypt(json.dumps([h.WEBHOOK_URL]))}
    setup(routes)
    _connect_answers(monkeypatch, {h.WEBHOOK_HOST: [addr]})  # at the connect: the sender's own network
    dials: list[tuple] = []

    def _connect(_sock, address):
        dials.append(tuple(address)[:2])
        raise ConnectionRefusedError("fixture: no network in tests")

    monkeypatch.setattr(socket.socket, "connect", _connect)
    with caplog.at_level("DEBUG"):
        out = asyncio.run(chat.test_channel(0))
        sent = asyncio.run(chat.notify(title="t", body="b", severity="warning"))
    code = _code(kind)
    assert dials == []
    assert out["status"] == "failed" and out["reason"] == code, out
    assert out["detail"] == egress_pin.PHRASES[code]
    assert sent["status"] == "failed" and sent["reason"] == code, sent
    (st,) = store.docs["chat_channels"]["status"].values()
    assert st["last_error"] == code
    _no_address_in(json.dumps(out) + json.dumps(sent, default=str) + json.dumps(st) + caplog.text, addr)


@pytest.mark.parametrize("addr,setup,kind", REFUSED)
def test_an_smtp_relay_on_its_own_network_is_refused(monkeypatch, caplog, mail_planes, routes, addr, setup,
                                                      kind) -> None:
    from sidecar.app.mail_engine import egress_pin, outbound
    from sidecar.app.mail_engine import settings as ms

    async def _load():
        return _settings()

    async def _no_wait(_s):
        return None

    monkeypatch.setattr(ms, "load", _load)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    monkeypatch.setattr(outbound, "_backoff", _no_wait)
    setup(routes)
    _connect_answers(monkeypatch, {_settings()["host"]: [addr]})
    dials: list[tuple] = []  # through outbound.send (asyncio): socket.socket stays real, connect is recorded
    monkeypatch.setattr(socket.socket, "connect", lambda _s, a: dials.append(tuple(a)[:2]))
    with caplog.at_level("DEBUG"):
        out = asyncio.run(outbound.send(to=["soc@example.test"], subject="s", text="t"))
    code = _code(kind)
    assert dials == [], "nothing is dialled"
    assert out["status"] == "failed" and out["reason"] == code, out
    assert out["detail"] == f"refused ({code}): {egress_pin.PHRASES[code]}"
    _no_address_in(str(out) + caplog.text, addr)


def test_an_internal_relay_stays_allowed(monkeypatch, mail_planes, routes) -> None:
    from sidecar.app.mail_engine import egress_pin

    _connect_answers(monkeypatch, {"relay.example.test": [ON_SITE]})
    assert [sa[0] for *_x, sa in egress_pin.checked("relay.example.test", 587)] == [ON_SITE]
