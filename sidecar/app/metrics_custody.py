"""W9-2 remote_write custody: which destination URLs and names are refused (design §4.3, R2 item 4, R4).

No address parser of its own. The host is normalised as ``connect_policy.parse_target`` does
(``rstrip(".")``, lower case); an IP literal is canonicalised with ``connect_policy._canonical_ip``, so an
IPv4-mapped IPv6 address is checked as the IPv4 it carries, and an IPv6 zone (``[::1%25eth0]``) is
dropped before the range checks, as the Go agent's ``WithZone("")`` (R5 item 1; ``_canonical_ip`` keeps
the zone and is not changed here, FINDING ZONE-ID-CANONICAL-IP); a non-canonical numeric host (``2130706433``,
``127.1``, ``0177.0.0.1``, ``0x7f000001``) is refused with the same pair of patterns
``proxy_dest_guard`` gives Envoy. A host name is left to the management egress policy (W9-1e).

The cases are ``sidecar/tests/fixtures/w9_2_url_custody_cases.json``, shared with the renderer, the Python
host-agent and the Go agent tests.

TODO(W9-2 follow-up, after feat/w9-4-idp-broker merges): use the embedded-IPv4 set of
``sidecar/app/identity/broker_host.py`` (IPv4-compatible, SIIT, NAT64 / RFC 6052, 6to4, Teredo, ISATAP)
instead of the IPv4-mapped unwrap alone.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .connect_policy import _canonical_ip
from .proxy_dest_guard import CANONICAL_IPV4, NUMERIC_HOST

NAME_RULE = r"^[a-z0-9][a-z0-9-]{0,62}$"
_NAME = re.compile(NAME_RULE)
_NUMERIC = re.compile(NUMERIC_HOST)
_CANONICAL = re.compile(CANONICAL_IPV4)

# Always refused: loopback, unspecified, link-local.
_FIXED = ("127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "::1/128", "::/128", "fe80::/10")
# The Docker ranges the appliance uses: the pinned pools (packaging/image/scripts/lib-provision.sh:43) and
# the fixed compose subnets (docker-compose.yml:49 swg-network, goblin, tls-bump, ai-guard, W9-1e mgmt-egress).
DOCKER_CIDRS = (
    "172.17.0.0/16",
    "172.18.0.0/15",
    "172.20.0.0/14",
    "172.24.0.0/14",
    "172.28.0.0/15",
    "172.30.128.0/17",
    "172.31.128.0/17",
    "10.213.80.0/24",
    "172.30.0.0/24",
    "172.31.1.0/28",
    "172.31.2.0/29",
    "172.31.3.0/29",
    "172.31.4.0/28",
)


def valid_name(name: str) -> bool:
    """A destination name: it becomes a file name (``<name>.token``), so no ``..``, ``/`` or upper case."""
    return bool(_NAME.fullmatch(name or ""))


def _normalised_host(raw: str) -> str:
    return (raw or "").strip().rstrip(".").lower()


def _without_zone(canon: str) -> str:
    """``fe80::1%eth0`` -> ``fe80::1``: a zone names an interface, never another address."""
    return canon.split("%", 1)[0]


def _in(canon: str, cidrs) -> str | None:
    net = ipaddress.ip_network(canon)
    for cidr in cidrs:
        ref = ipaddress.ip_network(cidr, strict=False)
        if ref.version == net.version and net.subnet_of(ref):
            return cidr
    return None


def refused_url_reason(url: str, *, data_cidrs=()) -> str | None:
    """Why ``url`` may not be a remote_write destination, or ``None`` when it may. Never echoes the URL."""
    try:
        parts = urlsplit((url or "").strip())
        host = _normalised_host(parts.hostname or "")
        _ = parts.port  # an invalid port raises here
    except ValueError:
        return "not a valid URL"
    if parts.scheme != "https":
        return "only https:// destinations"
    if not host:
        return "no host"
    if parts.username or parts.password:
        return "credentials in the URL"
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback name"
    canon = _canonical_ip(host)
    if canon and "%" in canon:
        canon = _canonical_ip(_without_zone(canon))
    if not canon:
        if _NUMERIC.fullmatch(host) and not _CANONICAL.fullmatch(host):
            return "non-canonical numeric address"
        return None
    if _in(canon, _FIXED):
        return "loopback, unspecified or link-local address"
    if _in(canon, tuple(data_cidrs or ())):
        return "data-plane address"
    if _in(canon, DOCKER_CIDRS):
        return "appliance container address"
    return None
