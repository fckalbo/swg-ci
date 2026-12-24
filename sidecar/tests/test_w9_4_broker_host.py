"""W9-4 R2d (review A P2): one numeric-host refusal, shared by the sidecar save, the privileged path's
``parse_broker_request`` and keycloak-init's Test.

Failing first on 1b04b56e: ``sidecar/app/identity/broker_host.py`` does not exist yet.
Design: docs/design/w9-4-idp-broker.md §7 (numeric hosts), threat model T14.

The module is stdlib-only. keycloak-init mounts the same file read-only next to the setup script
(``/scripts/broker_host.py``), so the three places run the same code.

An IPv4 host is read the way the resolver reads it (glibc ``inet_aton``): hex, octal, dotless decimal,
short forms (``127.1``, ``127.0.1``). A trailing dot is stripped first and the rest checked; glibc
``inet_aton`` itself rejects ``127.0.0.1.``, but the refusal does not depend on that (ruling R2e).
IPv6 is read with brackets and zone ids. A numeric host is checked against the SIEM destination set
(metadata, unspecified, loopback, link-local, multicast). Every IPv6 form that carries an IPv4 address
is unwrapped into the same IPv4 refusal (code-start ruling, re-review 3 residual): mapped
``::ffff:0:0/96``, compatible ``::/96``, SIIT ``::ffff:0:0:0/96``, NAT64 ``64:ff9b::/96`` and
``64:ff9b:1::/48`` (RFC 6052 layouts), 6to4 ``2002::/16``. Something that looks numeric (last label all
digits, or ``0x``) but does not parse is refused. A zone id is stripped before the check; a zone id on
an address that is otherwise allowed is refused (only link-local addresses have one). A name returns no
reason here: names are resolved and checked by keycloak-init's Test, never by the sidecar.

The reason names the category (``metadata``, ``loopback``, ``unspecified``, ``link-local``,
``multicast``, ``not a valid address``, ``zone id``), and the tests pin it, not just a truthy reason.
"""

from __future__ import annotations

import ipaddress
import socket

import pytest

# The same set is in test_w9_4_broker_routes.py and test_w9_4_broker_representation.py (rulings R2d, R2e).
NUMERIC_SSRF = [
    "0xa9fea9fe", "2130706433", "127.1", "0177.0.0.1", "[::ffff:169.254.169.254]", "127.0.0.1.",
    "[::127.0.0.1]", "[::169.254.169.254]",  # IPv4-compatible (ruling R2e)
    # Embedded IPv4 (code-start ruling): SIIT, NAT64 well-known and local-use, 6to4; a zone id.
    "[::ffff:0:169.254.169.254]", "[64:ff9b::169.254.169.254]", "[64:ff9b:1::a9fe:a9fe]", "[2002:a9fe:a9fe::]",
    "[::127.0.0.1%25eth0]",
]


def _mod():
    from sidecar.app.identity import broker_host

    return broker_host


@pytest.mark.parametrize("host", NUMERIC_SSRF)
def test_shared_numeric_forms_are_refused(host) -> None:
    reason = _mod().refused_host_reason(host)
    assert reason, host


@pytest.mark.parametrize(
    "host,addr",
    [
        ("0xa9fea9fe", "169.254.169.254"),
        ("2852039166", "169.254.169.254"),
        ("2130706433", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("0x7f.1", "127.0.0.1"),
        ("017700000001", "127.0.0.1"),
        ("127.0.0.1.", "127.0.0.1"),
        ("[::ffff:169.254.169.254]", "169.254.169.254"),
        ("::ffff:127.0.0.1", "127.0.0.1"),
        ("[fd00:ec2::254]", "fd00:ec2::254"),
    ],
)
def test_numeric_forms_parse_to_the_address_the_resolver_uses(host, addr) -> None:
    got = _mod().numeric_host_address(host)
    assert got is not None
    if got.version == 6 and got.ipv4_mapped is not None:
        got = got.ipv4_mapped
    assert got == ipaddress.ip_address(addr), (host, got)


@pytest.mark.parametrize(
    "host", ["0xa9fea9fe", "0XA9FEA9FE", "2130706433", "127.1", "127.0.1", "0177.0.0.1", "0x7f.1", "017700000001", "10.1"]
)
def test_ipv4_parse_matches_inet_aton(host) -> None:
    """Same reading as the C resolver on this host (inet_aton is what getaddrinfo uses for literals)."""
    assert _mod().numeric_host_address(host) == ipaddress.IPv4Address(socket.inet_aton(host))


@pytest.mark.parametrize(
    "host",
    ["169.254.169.254", "127.0.0.1", "[::1]", "0.0.0.0", "224.0.0.1", "[fe80::1]", "fe80::1%eth0", "[fd00:ec2::254]"],
)
def test_canonical_refused_addresses(host) -> None:
    assert _mod().refused_host_reason(host)


@pytest.mark.parametrize("host", ["1.2.3.4.5", "0x1g", "08.0.0.1", "999.1.1.1", "4294967296"])
def test_numeric_looking_but_invalid_is_refused(host) -> None:
    assert _mod().refused_host_reason(host)


@pytest.mark.parametrize("host", ["203.0.113.10", "10.20.0.15", "192.168.1.5", "[2001:db8::10]"])
def test_customer_addresses_are_allowed(host) -> None:
    """An on-premises provider on a customer LAN is normal (same rule as the SIEM destination)."""
    assert _mod().refused_host_reason(host) is None


@pytest.mark.parametrize("host", ["idp.corp.example", "idp.corp.example.", "login.microsoftonline.com", "a1.b2.example"])
def test_names_are_left_to_the_test(host) -> None:
    mod = _mod()
    assert mod.numeric_host_address(host) is None
    assert mod.refused_host_reason(host) is None


def test_module_is_stdlib_only() -> None:
    """keycloak-init runs a bare python image: the shared file may import nothing from the sidecar."""
    import ast
    import sys
    from pathlib import Path

    src = Path(_mod().__file__).read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0, "no relative imports"
            names = [node.module or ""]
        elif isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        else:
            continue
        for name in names:
            top = name.split(".")[0]
            assert top in sys.stdlib_module_names or top == "__future__", name


@pytest.mark.parametrize("host", ["[::127.0.0.1]", "::127.0.0.1", "[::169.254.169.254]", "::a9fe:a9fe"])
def test_ipv4_compatible_addresses_are_unwrapped_and_refused(host) -> None:
    """Re-review 2 A P3: ``::a.b.c.d`` (high 96 bits zero) is checked as a.b.c.d, like ``::ffff:``."""
    assert _mod().refused_host_reason(host), host


@pytest.mark.parametrize("host", ["[::]", "[::1]"])
def test_unspecified_and_loopback_v6_stay_refused(host) -> None:
    """The compatible-address unwrap never turns ``::`` or ``::1`` into an allowed IPv4 address."""
    assert _mod().refused_host_reason(host), host


# --- Code-start ruling (re-review 3 residuals): every embedded IPv4 form, categories, zone ids -----


EMBEDDED_V4 = [
    ("[::ffff:169.254.169.254]", "metadata"),  # mapped ::ffff:0:0/96
    ("[::ffff:127.0.0.1]", "loopback"),
    ("[::127.0.0.1]", "loopback"),  # compatible ::/96
    ("::169.254.169.254", "metadata"),
    ("[::ffff:0:169.254.169.254]", "metadata"),  # SIIT ::ffff:0:0:0/96
    ("[::ffff:0:127.0.0.1]", "loopback"),
    ("[64:ff9b::169.254.169.254]", "metadata"),  # NAT64 well-known 64:ff9b::/96
    ("[64:ff9b::7f00:1]", "loopback"),
    ("[64:ff9b::e000:1]", "multicast"),
    ("[64:ff9b:1::a9fe:a9fe]", "metadata"),  # NAT64 local-use 64:ff9b:1::/48, /96 layout
    ("[64:ff9b:1:7f00:0:100::]", "loopback"),  # the same prefix, RFC 6052 /48 layout (u-octet skipped)
    ("[2002:a9fe:a9fe::]", "metadata"),  # 6to4 2002::/16, IPv4 in bits 16-47
    ("[2002:7f00:1::1]", "loopback"),
    ("[2002:a9fe:101::]", "link-local"),
    ("[2002::]", "unspecified"),
    # Ruling W9-4 R3: Teredo 2001::/32 (server in bits 32-63, client inverted in the low 32 bits;
    # both ends are checked) and ISATAP (interface id 0:5efe:a.b.c.d or 200:5efe:a.b.c.d, any prefix).
    ("[2001:0:a9fe:a9fe::34ff:8ef5]", "metadata"),  # server 169.254.169.254, client 203.0.113.10
    ("[2001:0:cb00:710a::80ff:fffe]", "loopback"),  # client 127.0.0.1
    ("[2001:0:cb00:710a::5601:5601]", "metadata"),  # client 169.254.169.254
    ("[2001:0:cb00:710a::1fff:fffe]", "multicast"),  # client 224.0.0.1
    ("[2001:db8::5efe:169.254.169.254]", "metadata"),
    ("[2001:db8::200:5efe:7f00:1]", "loopback"),
    ("[2002:cb00:710a::5efe:7f00:1]", "loopback"),  # 6to4 public, ISATAP loopback: both read
]


@pytest.mark.parametrize("host,category", EMBEDDED_V4, ids=[h for h, _c in EMBEDDED_V4])
def test_every_embedded_ipv4_form_gets_the_ipv4_refusal(host, category) -> None:
    reason = _mod().refused_host_reason(host)
    assert reason and category in reason.lower(), (host, reason)


CATEGORIES = [
    ("169.254.169.254", "metadata"),
    ("0xa9fea9fe", "metadata"),
    ("2852039166", "metadata"),
    ("[fd00:ec2::254]", "metadata"),
    ("127.0.0.1", "loopback"),
    ("127.0.0.1.", "loopback"),
    ("2130706433", "loopback"),
    ("127.1", "loopback"),
    ("0177.0.0.1", "loopback"),
    ("[::1]", "loopback"),
    ("0.0.0.0", "unspecified"),
    ("[::]", "unspecified"),
    ("224.0.0.1", "multicast"),
    ("[ff02::1]", "multicast"),
    ("[fe80::1]", "link-local"),
    ("169.254.1.1", "link-local"),
    ("1.2.3.4.5", "not a valid address"),
    ("0x1g", "not a valid address"),
    ("08.0.0.1", "not a valid address"),
    ("999.1.1.1", "not a valid address"),
    ("4294967296", "not a valid address"),
]


@pytest.mark.parametrize("host,category", CATEGORIES, ids=[h for h, _c in CATEGORIES])
def test_refusal_names_its_category(host, category) -> None:
    """Re-review 3 P4: a truthy reason is not enough; metadata wins over link-local for 169.254.169.254."""
    reason = _mod().refused_host_reason(host)
    assert reason and category in reason.lower(), (host, reason)


@pytest.mark.parametrize(
    "host",
    [
        "::203.0.113.10", "[::203.0.113.10]", "[::ffff:203.0.113.10]", "[::ffff:0:203.0.113.10]",
        "[64:ff9b::203.0.113.10]", "[64:ff9b:1::cb00:710a]", "[2002:cb00:710a::]", "[::ffff:10.20.0.15]",
        "[2001:0:cb00:710a::39cc:9bf8]",  # Teredo, server 203.0.113.10, client 198.51.100.7
        "[2001:db8::5efe:203.0.113.10]",  # ISATAP, public
        "[2001:db8::10]",  # 2001:db8::/32 is not Teredo 2001::/32
    ],
)
def test_embedded_public_or_customer_ipv4_is_allowed(host) -> None:
    """The unwrap refuses by the IPv4 inside, never by the wrapper alone."""
    assert _mod().refused_host_reason(host) is None, host


def test_teredo_and_isatap_name_the_ipv4_inside() -> None:
    """Ruling W9-4 R3: the reason names the IPv4 reached and the wrapper it was found in."""
    mod = _mod()
    reason = mod.refused_host_reason("[2001:0:cb00:710a::80ff:fffe]")
    assert "loopback" in reason and "127.0.0.1 inside 2001:0:cb00:710a::80ff:fffe" in reason, reason
    reason = mod.refused_host_reason("[2001:db8::5efe:169.254.169.254]")
    assert "metadata" in reason and "169.254.169.254 inside" in reason, reason
    ip = mod.numeric_host_address("[2002:cb00:710a::5efe:7f00:1]")
    assert [str(a) for a in mod.embedded_ipv4(ip)] == ["203.0.113.10", "127.0.0.1"]
    ip = mod.numeric_host_address("[2001:0:a9fe:a9fe::34ff:8ef5]")
    assert [str(a) for a in mod.embedded_ipv4(ip)] == ["169.254.169.254", "203.0.113.10"]


def test_local_use_nat64_is_refused_when_any_rfc6052_reading_is_refused() -> None:
    """64:ff9b:1::/48 does not say which RFC 6052 layout (/48, /56, /64, /96) the operator chose, so
    every well-formed reading (u-octet and suffix zero) is checked and any refusal refuses. Fail closed:
    a /48-layout address always has a 0.0.0.0 /96 reading, so only the /96 layout can pass."""
    mod = _mod()
    reason = mod.refused_host_reason("[64:ff9b:1:cb00:71:a00::]")  # 203.0.113.10 in the /48 layout
    assert reason and "unspecified" in reason.lower(), reason
    assert mod.refused_host_reason("[64:ff9b:1::cb00:710a]") is None  # /96 layout, only reading


ZONES = [
    ("[fe80::1%eth0]", "link-local"),
    ("fe80::1%eth0", "link-local"),
    ("[fe80::1%25eth0]", "link-local"),  # RFC 6874 form, as urlsplit leaves it
    ("[::127.0.0.1%eth0]", "loopback"),
    ("[::127.0.0.1%25eth0]", "loopback"),
    ("[::ffff:169.254.169.254%eth0]", "metadata"),
    ("[64:ff9b::a9fe:a9fe%1]", "metadata"),
    ("[2002:7f00:1::%eth0]", "loopback"),
    ("[2001:db8::10%eth0]", "zone id"),
    ("[::203.0.113.10%eth0]", "zone id"),
]


@pytest.mark.parametrize("host,category", ZONES, ids=[h for h, _c in ZONES])
def test_zone_ids_are_stripped_then_checked_and_never_allow(host, category) -> None:
    """Re-review 3 P4: compatible + zone pinned. The zone never hides the address; a zone on an
    otherwise allowed address is refused (only link-local addresses carry one)."""
    reason = _mod().refused_host_reason(host)
    assert reason and category in reason.lower(), (host, reason)


@pytest.mark.parametrize(
    "host,addr", [("[fe80::1%eth0]", "fe80::1"), ("::127.0.0.1%25eth0", "::127.0.0.1"), ("[2001:db8::10%eth0]", "2001:db8::10")]
)
def test_zone_id_is_dropped_from_the_parsed_address(host, addr) -> None:
    assert _mod().numeric_host_address(host) == ipaddress.IPv6Address(addr)
