"""W3-R1 round 5 (P0): one CONNECT to the data TLS listener for appeals / Preparing.

Allowed: the appliance data address on port 8443 only.
Refused: that address on any other port, the management address on 8443, any other IP on
8443, and a host name for the appliance on 8443. 8443 is not added to ALWAYS_PORTS.
"""

from __future__ import annotations

import pytest

from sidecar.app import connect_policy as cp

DATA = "10.0.0.79"
MGMT = "10.0.0.78"
OTHER = "198.51.100.20"
APPLIANCE_NAME = "swg-data.example.com"


def decide(target, *, appeal_host=DATA, **kwargs):
    return cp.decide_connect(
        target,
        inspection=kwargs.pop("inspection", True),
        extra_ports=frozenset(kwargs.pop("extra", ())),
        ip_allowed=lambda ip: ip in set(kwargs.pop("allowed_ips", ())),
        ip_blocked=lambda ip: ip in set(kwargs.pop("blocked_ips", ())),
        operator_suffixes=tuple(kwargs.pop("operator", ())),
        appeal_connect_host=appeal_host,
    )


def test_data_address_8443_is_tunnelled_not_inspected() -> None:
    d = decide(f"{DATA}:8443")
    assert d.action == "tunnel", d
    assert d.is_ip is True
    assert d.port == 8443
    assert d.host == DATA
    assert d.reason == cp.NOT_INSPECTED_APPEAL_TLS
    # Must not require the admin's extra-port list or the tenant allow list.
    d2 = decide(f"https://{DATA}:8443", allowed_ips=(), extra=())
    assert (d2.action, d2.reason) == ("tunnel", cp.NOT_INSPECTED_APPEAL_TLS)


@pytest.mark.parametrize(
    "target,reason",
    [
        (f"{DATA}:8444", cp.REASON_PORT),
        (f"{DATA}:22", cp.REASON_PORT),
        (f"{DATA}:80", cp.REASON_PORT),
        (f"{DATA}:443", cp.REASON_IP),  # data on 443: still an IP literal, not the TLS listener hole
        (f"{MGMT}:8443", cp.REASON_PORT),
        (f"{OTHER}:8443", cp.REASON_PORT),
        (f"{APPLIANCE_NAME}:8443", cp.REASON_PORT),
    ],
)
def test_everything_else_on_8443_or_other_ports_stays_refused(target, reason) -> None:
    d = decide(target, appeal_host=DATA)
    assert d.action == "refuse", d
    assert d.reason == reason, d


def test_hostname_appeal_bypass_does_not_open_8443_by_name() -> None:
    """Even when APPEAL_BYPASS_HOST is a name, CONNECT by that name on 8443 stays refused."""
    d = decide(f"{APPLIANCE_NAME}:8443", appeal_host=APPLIANCE_NAME)
    assert d.action == "refuse"
    assert d.reason == cp.REASON_PORT


def test_8443_is_not_in_always_ports() -> None:
    assert cp.ALWAYS_PORTS == (443,)
    assert 8443 not in cp.ALWAYS_PORTS


def test_ipv4_mapped_form_of_data_address_on_8443_is_allowed() -> None:
    d = decide(f"[::ffff:{DATA}]:8443", appeal_host=DATA)
    assert (d.action, d.host, d.port) == ("tunnel", DATA, 8443)


def test_without_appeal_host_the_hole_is_closed() -> None:
    d = decide(f"{DATA}:8443", appeal_host="")
    assert d.action == "refuse"
    assert d.reason == cp.REASON_PORT
