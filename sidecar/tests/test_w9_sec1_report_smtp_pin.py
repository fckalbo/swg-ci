"""W9-SEC1 Q14: report mail sent straight to REPORT_SMTP_HOST gets the mail engine's destination check.

The operator's REPORT_SMTP_HOST is dialled by smtplib with no address check: a name that resolves to
loopback, link-local or cloud metadata, or to this appliance's own management or data address, is
connected to. W9-5's mail engine (ruling EGRESS-PIN) looks the name up once, refuses the name when one
address fails the SIEM check or is the box's own, and dials only a checked address; it refuses when
the box's own addresses are not known. The same check and pinned connect are wanted here.

The shared helper is W9-5's (sidecar/app/mail_engine/egress_pin.py, merged): it is used, not copied.
The refusal cases were strict xfail until W9-5 merged (RULING (CTO) W9-SEC1 R1, item 5); the marks
are gone. The rebinding case is a guard: one lookup, one dial (check-then-connect must not look up
twice).

No network: getaddrinfo answers from a table and every connect is recorded, then refused.
"""

from __future__ import annotations

import socket
from typing import Any

import pytest

HOST = "smtp.customer.example"
PORT = 2525
OWN = {"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"}


class _Net:
    """getaddrinfo answers ``answers[i]`` at the i-th lookup (the last one after that); connects are refused."""

    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.lookups: list[str] = []
        self.dialled: list[Any] = []

    def getaddrinfo(self, host: str, port: Any, family: int = 0, type: int = 0, proto: int = 0, flags: int = 0) -> list:
        self.lookups.append(str(host))
        addr = self.answers[min(len(self.lookups), len(self.answers)) - 1]
        fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
        sa = (addr, int(port), 0, 0) if fam == socket.AF_INET6 else (addr, int(port))
        return [(fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sa)]


@pytest.fixture
def net(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app import config

    for key, value in {"REPORT_SMTP_HOST": HOST, "REPORT_SMTP_PORT": PORT, "REPORT_SMTP_FROM": "reports@box.example",
                       "REPORT_SMTP_STARTTLS": False, "REPORT_SMTP_USER": "", "REPORT_SMTP_PASSWORD": "",
                       "REPORT_SMTP_SSL": False}.items():
        monkeypatch.setattr(config, key, value)
    monkeypatch.delenv("MAIL_ENGINE_URL", raising=False)
    monkeypatch.delenv("MAIL_ENGINE_TOKEN", raising=False)
    for key, value in OWN.items():
        monkeypatch.setenv(key, value)

    def install(*answers: str) -> _Net:
        n = _Net(*answers)

        def connect(sock: socket.socket, sa: Any) -> None:
            n.dialled.append(sa[:2])
            raise ConnectionRefusedError(111, "refused (test)")

        monkeypatch.setattr(socket, "getaddrinfo", n.getaddrinfo)
        monkeypatch.setattr(socket.socket, "connect", connect)
        return n

    return install


def _send() -> dict[str, Any]:
    from sidecar.app.reporting import smtp_send

    return smtp_send._send_sync(recipients=["soc@customer.example"], subject="Amastan report", body_text="body",
                                attachment_path=None, attachment_name=None, content_type=None)


@pytest.mark.parametrize("addr", ["127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", OWN["SWG_MGMT_IP"], OWN["SWG_DATA_IP"]],
                         ids=["loopback", "metadata", "unspecified", "loopback6", "own_mgmt", "own_data"])
def test_a_report_smtp_host_on_a_refused_address_is_never_dialled(net, addr: str) -> None:
    n = net(addr)
    out = _send()
    assert n.dialled == [], f"dialled {n.dialled}"
    assert out["ok"] is False and out["error"] == "address_refused", out
    assert addr not in repr(out), "the refusal names the address it resolved to"


def test_report_smtp_is_refused_when_the_boxs_own_addresses_are_unknown(net, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWG_DATA_IP")
    n = net("198.51.100.7")
    out = _send()
    assert n.dialled == [], f"dialled {n.dialled}"
    assert out["ok"] is False and out["error"] == "own_addresses_unknown", out


def test_report_smtp_over_implicit_tls_on_a_refused_address_is_never_dialled(net, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config

    monkeypatch.setattr(config, "REPORT_SMTP_SSL", True)
    n = net("169.254.169.254")
    out = _send()
    assert n.dialled == [], f"dialled {n.dialled}"
    assert out["ok"] is False and out["error"] == "address_refused", out


def test_report_smtp_dials_only_the_address_it_looked_up(net) -> None:
    """Guard (passes before and after Q14): the name is looked up once and that address is dialled; a
    second lookup (the check's, then smtplib's own) would let a name rebind to loopback in between."""
    n = net("198.51.100.7", "127.0.0.1")
    out = _send()
    assert out["ok"] is False, out
    assert n.lookups == [HOST], n.lookups
    assert n.dialled == [("198.51.100.7", PORT)], n.dialled
