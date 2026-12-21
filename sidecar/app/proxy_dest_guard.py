"""Forward-proxy internal-destination guard (F-001), shared by the host renderer and the sidecar.

A PC browsing through the data plane must never reach an appliance service: a Docker service
name, the Envoy container's loopback (Envoy admin), link-local, the Docker bridge ranges or the
appliance's own management and data addresses, whatever name or address form it uses.

Three layers, rendered into every forward-proxy HTTP connection manager:

1. Resolvers. The forward-proxy DNS cache never uses Docker's embedded DNS (``127.0.0.11``),
   which resolves compose service and container names. The list comes from
   ``SWG_PROXY_DNS_RESOLVERS`` (process environment, then the stack ``.env``), else from the
   host's upstream resolvers in ``/run/systemd/resolve/resolv.conf`` (not ``/etc/resolv.conf``,
   the ``127.0.0.53`` stub). There is no public default: no source means the render fails.
   Plane addresses ``SWG_MGMT_IP`` / ``SWG_DATA_IP`` prefer the stack ``.env`` over the process
   environment (F-127), with a warning when they differ.
2. ``:authority`` deny, first HTTP filter: single-label names, ``localhost``, IPv6 literals,
   internal IPv4 literals, non-canonical numeric hosts and the appliance's own addresses.
3. Resolved-address deny, after the dynamic forward proxy filter (``save_upstream_address``):
   the address the name resolved to, for names such as ``127.0.0.1.nip.io`` or a customer record
   that points at the appliance.
4. Connect-time egress guard (W1-F, review Part 2 option 2). Layer 3 sees only the first address of
   a DNS answer; when it refuses or hangs, Envoy's happy-eyeballs tries the next one. So every
   dynamic forward proxy cluster marks its upstream sockets (``SO_MARK`` ``EGRESS_MARK``, pre-bind,
   ``egress_mark_yaml``), and ``scripts/runtime/envoy-entrypoint.sh`` rejects marked packets to
   internal destinations with nftables in the Envoy container's network namespace. The renderer,
   the sidecar and the entrypoint refuse a config whose DFP cluster lacks the mark
   (``egress_mark_problems``). Static clusters (sidecar, TLS bump, otel, mail) stay unmarked.

The host renderer (``scripts/runtime/render-envoy-configs.py``, which loads this file by path:
stdlib only) writes the final list to ``config/dynamic/proxy-dns.json``. The sidecar reads it
from ``/etc/envoy/dynamic/proxy-dns.json`` (same directory, mounted in every sidecar) so the
static config and the sidecar-rendered ``listeners.yaml`` share one ``dns_cache_config`` per
cache name (Envoy rejects one cache name with two configs) and the same deny rules.

Limit (Wave 1, Q1): ``172.16.0.0/12`` is denied whole unless the admin punches holes through
``PUT /admin/network/intranet-cidrs`` (Wave 2). Each allowed CIDR must sit inside
``10.0.0.0/8``, ``172.16.0.0/12`` or ``192.168.0.0/16`` and must not overlap a Docker stack subnet.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv (`ip -4 -o addr show`), no shell
from pathlib import Path
from typing import Mapping

ENV_RESOLVERS = "SWG_PROXY_DNS_RESOLVERS"
ENV_MGMT = "SWG_MGMT_IP"
ENV_DATA = "SWG_DATA_IP"
SYSTEMD_RESOLV_CONF = Path("/run/systemd/resolve/resolv.conf")
# Host side (relative to the stack root) and sidecar side of the same file.
GUARD_FILE = Path("config/dynamic/proxy-dns.json")
SIDECAR_GUARD_FILE = Path("/etc/envoy/dynamic/proxy-dns.json")
# HA lab deploys keep the plane addresses here (scripts/appliance/deploy-lab-appliance-ha.sh).
LAN_IP_ENV_FILE = Path("config/dynamic/appliance-lan-ip.env")
INTRANET_ALLOWLIST_FILE = Path("config/dynamic/intranet-allowlist.json")
INTRANET_ALLOWLIST_REDIS_KEY = "swg:intranet_allowlist"
INTRANET_ALLOWLIST_MARKER = "# amastan-intranet-allowlist v1"
DOCKER_NETWORKS_BASENAME = "docker-networks.json"
STACK_EPOCH_BASENAME = "stack-epoch.json"
DOCKER_NETWORKS_FILE = Path("config/dynamic/docker-networks.json")
STACK_EPOCH_FILE = Path("config/dynamic/stack-epoch.json")
DOCKER_SNAPSHOT_VERSION = 1
DOCKER_NETWORKS_STALE_MSG = (
    "the appliance has not reported its networks yet; try again after the proxy has started"
)
_log = logging.getLogger(__name__)
EGRESS_NFT_IPV4_MARKER = "# amastan-egress-nft-ipv4 v1"
# Companion to EGRESS_NFT_IPV4_MARKER: one TCP accept before the internal4 reject (entrypoint).
EGRESS_NFT_APPEAL_TLS_MARKER = "# amastan-egress-nft-appeal-tls v1"
# Every rendered guard carries this comment plus " sha256=<guard_digest>"; stack-prepare re-renders a
# config or a listeners.yaml without it, or with a digest other than proxy-dns.json's (review P2-1).
GUARD_MARKER = "# amastan-proxy-dest-guard v1"
DOCKER_DNS = "127.0.0.11"
AUTHORITY_FILTER = "amastan.proxy_dest_guard.authority"
RESOLVED_FILTER = "amastan.proxy_dest_guard.resolved"
# W3-R1: one RBAC + nftables exception for CONNECT to the data-plane TLS appeal listener.
# Empty / missing appeal address in the guard file means no hole (fail closed).
APPEAL_TLS_CONNECT_PORT = 8443
APPEAL_TLS_CONNECT_ADDRESS_KEY = "appeal_tls_connect_address"
# W1-F: the SO_MARK every DFP upstream socket carries ("F001"); envoy-entrypoint.sh EGRESS_MARK must match.
EGRESS_MARK = 0x46303031
EGRESS_MARK_MARKER = "# amastan-proxy-egress-mark v1"
EGRESS_MARK_DESCRIPTION = "amastan-proxy-egress-mark"
DFP_CLUSTER_TYPE = "envoy.clusters.dynamic_forward_proxy"
_SOL_SOCKET, _SO_MARK = 1, 36
# Review P1-1: the bind that carries the mark must not pick a port before connect(), or the kernel cannot
# share local ports across destinations and the whole proxy is capped at the ephemeral-port range.
NO_PORT_DESCRIPTION = "amastan-proxy-egress-bind-no-port"
_IPPROTO_IP, _IP_BIND_ADDRESS_NO_PORT = 0, 24

_RBAC = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC"
_UPSTREAM_IP = "type.googleapis.com/envoy.extensions.rbac.matchers.upstream_ip_port.v3.UpstreamIpPortMatcher"
# Resolved-address deny: loopback, "this network", link-local, the Docker bridge ranges (Q1),
# multicast and reserved (224/3). The appliance's own addresses are added per box (/32).
DENIED_PREFIXES = (
    ("0.0.0.0", 8),
    ("127.0.0.0", 8),
    ("169.254.0.0", 16),
    ("172.16.0.0", 12),
    ("224.0.0.0", 3),
)
# :authority rules (Python ``re`` stands in for RE2 in tests; Envoy validate is the RE2 check).
AUTHORITY_RULES = (
    ("single_label", r"^[^.:\[\]]+\.?(:[0-9]+)?$"),
    ("localhost_suffix", r"(?i)^(.+\.)?localhost\.?(:[0-9]+)?$"),
    ("ipv6_literal", r"^\[.*\](:[0-9]+)?$"),
    ("internal_ipv4", r"^(127\.|0\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|22[4-9]\.|2[3-5][0-9]\.).*"),
)
NUMERIC_HOST = r"^[0-9][0-9a-fA-FxX]*(\.[0-9][0-9a-fA-FxX]*)*\.?(:[0-9]+)?$"
CANONICAL_IPV4 = (
    r"^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}"
    r"(:[0-9]+)?$"
)


class ProxyDestGuardError(ValueError):
    """The guard cannot be built or read; nothing may be rendered from it."""


# Review P2-2: IPv4 only. The Envoy containers' networks carry no IPv6 (swg-network and tls-bump use
# Docker's IPv4-only default; the ai-guard overlay sets enable_ipv6: false), so an IPv6 resolver in
# the c-ares config would validate but never answer.
IPV4_REQUIRED = (f"IPv4 DNS server required (the Envoy containers have IPv4 networking only): set "
                 f"{ENV_RESOLVERS} in .env, or give Setup an IPv4 DNS server")


def _forbidden_resolver(addr: ipaddress.IPv4Address) -> bool:
    # 0.0.0.0/8, loopback (Docker DNS is 127.0.0.11), link-local, multicast.
    return addr in ipaddress.IPv4Network("0.0.0.0/8") or addr.is_loopback or addr.is_link_local or addr.is_multicast


def parse_resolvers(raw: str, *, source: str = ENV_RESOLVERS) -> list[tuple[str, int]]:
    """Parse ``a.b.c.d[:port],...``; refuse loopback, 0.0.0.0/8, link-local and multicast."""
    out: list[tuple[str, int]] = []
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        host, _, port_s = item.partition(":")
        try:
            addr = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise ProxyDestGuardError(f"{source}: not an IPv4 address: {item!r}; {IPV4_REQUIRED}") from exc
        if _forbidden_resolver(addr):
            raise ProxyDestGuardError(
                f"{source}: resolver {host} is not allowed (loopback, 0.0.0.0/8, link-local or "
                "multicast; Docker's DNS would resolve internal container names)"
            )
        port = 53
        if port_s:
            if not port_s.isdigit() or not 0 < int(port_s) < 65536:
                raise ProxyDestGuardError(f"{source}: bad port in {item!r}")
            port = int(port_s)
        out.append((str(addr), port))
    if not out:
        raise ProxyDestGuardError(f"{source}: no resolvers configured")
    return out


def resolvers_from_resolv_conf(path: Path) -> list[tuple[str, int]] | None:
    """IPv4 ``nameserver`` lines of a resolv.conf; None when the file does not exist."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as exc:
        raise ProxyDestGuardError(f"cannot read {path}: {exc}") from exc
    found, ipv6 = [], []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            (ipv6 if ":" in parts[1] else found).append(parts[1])
    if not found:
        seen = f"it lists only IPv6: {', '.join(ipv6)}" if ipv6 else "it has no nameserver line"
        raise ProxyDestGuardError(f"{path}: {IPV4_REQUIRED}; {seen}")
    return parse_resolvers(",".join(found), source=str(path))


def dotenv_value(path: Path, key: str) -> str | None:
    """Last ``KEY=value`` (optionally ``export``ed, optionally quoted) in an env file."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return None
    value = None
    for line in lines:
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        name, sep, val = line.partition("=")
        if sep and name.strip() == key:
            value = val.strip().strip("'\"")
    return value


# F-127: plane addresses come from the stack's own files, not a hostile process environment.
_ROLE_ADDRESS_KEYS = frozenset({ENV_MGMT, ENV_DATA})


def _lookup(key: str, environ: Mapping[str, str], env_files: tuple[Path, ...]) -> tuple[str, str]:
    """Resolve ``key``. Resolvers keep process-env-first; ``SWG_MGMT_IP`` / ``SWG_DATA_IP`` prefer
    the stack ``.env`` (then ``appliance-lan-ip.env``), and log when the process environment differs.
    """
    import sys

    if key in _ROLE_ADDRESS_KEYS:
        for path in env_files:
            raw = (dotenv_value(path, key) or "").strip()
            if not raw:
                continue
            env_raw = (environ.get(key) or "").strip()
            if env_raw and env_raw != raw:
                print(
                    f"WARNING: {key} in process environment ({env_raw}) differs from {path} ({raw}); "
                    f"using {path}",
                    file=sys.stderr,
                )
            return raw, str(path)
        raw = (environ.get(key) or "").strip()
        if raw:
            return raw, "environment"
        return "", ""
    raw = (environ.get(key) or "").strip()
    if raw:
        return raw, "environment"
    for path in env_files:
        raw = (dotenv_value(path, key) or "").strip()
        if raw:
            return raw, str(path)
    return "", ""


def _appliance_address(key: str, environ: Mapping[str, str], env_files: tuple[Path, ...]) -> str:
    raw, source = _lookup(key, environ, env_files)
    if not raw:
        raise ProxyDestGuardError(
            f"{key} is unknown (environment, {', '.join(map(str, env_files)) or 'no env file'}): "
            "the proxy cannot deny the appliance's own address"
        )
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ProxyDestGuardError(f"{key} from {source} is not an IPv4 address: {raw!r}") from exc
    if addr.is_unspecified or addr.is_loopback:
        raise ProxyDestGuardError(f"{key} from {source} must be a LAN address, not {raw}")
    return str(addr)


def _appeal_tls_connect_address(environ: Mapping[str, str], env_files: tuple[Path, ...]) -> str:
    """The data-plane address that may be CONNECT-ed on ``APPEAL_TLS_CONNECT_PORT`` (SWG_DATA_IP).

    Empty when the data address is unknown or unusable: the guard then adds no exception (fail closed).
    Same address the connect policy uses for the appeal TLS listener when APPEAL_BYPASS_HOST is not an IP.
    """
    raw, _source = _lookup(ENV_DATA, environ, env_files)
    if not raw:
        return ""
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return ""
    if addr.is_unspecified or addr.is_loopback:
        return ""
    return str(addr)


def _already_denied(addr: str) -> bool:
    a = ipaddress.IPv4Address(addr)
    return any(a in ipaddress.IPv4Network(f"{ip}/{plen}") for ip, plen in DENIED_PREFIXES)


PRIVATE_INTRANET_SUPERS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _ipv4_network(cidr: str, *, source: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise ProxyDestGuardError(f"{source}: not a network: {cidr!r}") from exc
    if net.version != 4:
        raise ProxyDestGuardError(f"{source}: IPv4 only: {cidr!r}")
    return net


INTRANET_ALLOWLIST_MAX = 32
INTRANET_ALLOWLIST_MAX_UNION_ADDRESSES = 1 << 18  # one /14 of punchable space inside 172.16/12
_HOLE_DENY_SUPER = ipaddress.ip_network("172.16.0.0/12")


def validate_intranet_cidr(cidr: str, *, source: str = "intranet allowlist") -> str:
    """One allowlist CIDR: only a proper hole inside 172.16.0.0/12 (not broader than /16)."""
    net = _ipv4_network(cidr, source=source)
    if net.subnet_of(ipaddress.ip_network("10.0.0.0/8")) or net.subnet_of(ipaddress.ip_network("192.168.0.0/16")):
        raise ProxyDestGuardError(
            f"{source}: {net.with_prefixlen} has no effect on the forward-proxy deny rules "
            "(only 172.16.0.0/12 is denied whole; configure holes inside 172.16.0.0/12)"
        )
    if not net.subnet_of(_HOLE_DENY_SUPER):
        raise ProxyDestGuardError(f"{source}: {net.with_prefixlen} must be inside 172.16.0.0/12")
    if net.prefixlen < 16:
        raise ProxyDestGuardError(f"{source}: {net.with_prefixlen} is broader than /16")
    if net == _HOLE_DENY_SUPER:
        raise ProxyDestGuardError(f"{source}: cannot allowlist all of 172.16.0.0/12")
    for ip, plen in DENIED_PREFIXES:
        sup = ipaddress.ip_network(f"{ip}/{plen}")
        if net == sup:
            raise ProxyDestGuardError(
                f"{source}: cannot allowlist the whole deny range {sup.with_prefixlen}"
            )
    return net.with_prefixlen


def validate_intranet_allowlist(
    cidrs: list[object],
    *,
    source: str = "intranet allowlist",
    appliance_addresses: list[str] | None = None,
    docker_subnets: list[ipaddress.IPv4Network] | None = None,
    attached_subnets: list[str] | None = None,
    reject_attached_overlap: bool = True,
) -> list[str]:
    """Shared checks for PUT, render and (with relaxed attached) Envoy start."""
    if not isinstance(cidrs, list):
        raise ProxyDestGuardError(f"{source}: cidrs must be a list")
    if len(cidrs) > INTRANET_ALLOWLIST_MAX:
        raise ProxyDestGuardError(f"{source}: at most {INTRANET_ALLOWLIST_MAX} intranet allowlist entries")
    out = sorted({validate_intranet_cidr(str(c), source=source) for c in cidrs})
    _ = appliance_addresses  # plane /32 deny is enforced in resolved_deny_prefixes, not by refusing the hole
    overlap = first_allowlist_docker_overlap(out, docker_subnets if docker_subnets is not None else [])
    if overlap:
        raise ProxyDestGuardError(overlap)
    if reject_attached_overlap and attached_subnets:
        refuse_allowlist_attached_overlap(out, list(attached_subnets))
    refuse_intranet_allowlist_union(out, source=source)
    return out


def refuse_intranet_allowlist_union(cidrs: list[str], *, source: str) -> None:
    """Refuse holes whose merged union is too large or merges wider than /16."""
    if not cidrs:
        return
    nets = [_ipv4_network(c, source=source) for c in cidrs]
    merged = list(ipaddress.collapse_addresses(nets))
    total = sum(n.num_addresses for n in merged)
    if total > INTRANET_ALLOWLIST_MAX_UNION_ADDRESSES:
        raise ProxyDestGuardError(
            f"{source}: intranet allowlist union covers {total} addresses "
            f"(maximum is {INTRANET_ALLOWLIST_MAX_UNION_ADDRESSES}, the size of one /14)"
        )
    for block in merged:
        if block.prefixlen < 16:
            pair = pair_merging_broader_than_slash_16(sorted(set(cidrs)), source=source)
            if pair:
                a, b = pair
                collapsed = list(
                    ipaddress.collapse_addresses(
                        [_ipv4_network(a, source=source), _ipv4_network(b, source=source)]
                    )
                )
                raise ProxyDestGuardError(
                    f"{source}: {a} and {b} merge into {collapsed[0].with_prefixlen}, "
                    "which is broader than /16"
                )
            raise ProxyDestGuardError(
                f"{source}: merged allowlist covers {block.with_prefixlen}, which is broader than /16"
            )


def pair_merging_broader_than_slash_16(cidrs: list[str], *, source: str) -> tuple[str, str] | None:
    from itertools import combinations

    for a, b in combinations(cidrs, 2):
        na, nb = _ipv4_network(a, source=source), _ipv4_network(b, source=source)
        collapsed = list(ipaddress.collapse_addresses([na, nb]))
        if len(collapsed) == 1 and collapsed[0].prefixlen < min(na.prefixlen, nb.prefixlen):
            if collapsed[0].prefixlen < 16:
                return a, b
    return None


def appliance_addresses_still_denied(cidrs: list[str], appliance_addresses: list[str]) -> dict[str, list[str]]:
    """Per allowlisted CIDR: appliance addresses that stay refused as /32 inside the hole."""
    by_cidr: dict[str, list[str]] = {}
    for cidr in cidrs:
        net = _ipv4_network(cidr, source="intranet allowlist")
        inside: list[str] = []
        for addr in appliance_addresses:
            try:
                if ipaddress.IPv4Address(str(addr)) in net:
                    inside.append(str(addr))
            except ValueError:
                continue
        if inside:
            by_cidr[cidr] = sorted(inside, key=ipaddress.IPv4Address)
    return by_cidr


def appliance_still_denied_flat(by_cidr: dict[str, list[str]]) -> list[str]:
    return sorted({a for addrs in by_cidr.values() for a in addrs}, key=ipaddress.IPv4Address)


def filter_allowlist_attached_overlaps(cidrs: list[str], attached_subnets: list[str]) -> tuple[list[str], list[str]]:
    """Drop holes overlapping an attached subnet (Envoy start); return kept list and warning lines."""
    nets = intranet_allowlist_networks(cidrs)
    attached = [_ipv4_network(s, source="attached subnet") for s in attached_subnets]
    kept: list[str] = []
    warnings: list[str] = []
    for cidr, net in zip(cidrs, nets):
        drop = False
        for sub in attached:
            if networks_overlap(net, sub):
                warnings.append(
                    f"WARNING: intranet range {net.with_prefixlen} is not applied: it overlaps the "
                    f"appliance network {sub.with_prefixlen}; it stays refused until the list is corrected"
                )
                drop = True
                break
        if not drop:
            kept.append(cidr)
    return kept, warnings


def networks_overlap(a: ipaddress.IPv4Network, b: ipaddress.IPv4Network) -> bool:
    return a.overlaps(b)


def load_intranet_allowlist_file(root: Path) -> list[str]:
    """CIDRs from config/dynamic/intranet-allowlist.json when present (host renderer and sidecar)."""
    path = root / INTRANET_ALLOWLIST_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProxyDestGuardError(f"cannot read {path}: {exc}") from exc
    cidrs = data.get("cidrs") if isinstance(data, dict) else None
    if cidrs is None:
        return []
    if not isinstance(cidrs, list):
        raise ProxyDestGuardError(f"{path}: cidrs must be a list")
    return sorted({validate_intranet_cidr(str(c), source=str(path)) for c in cidrs})


def intranet_allowlist_networks(cidrs: list[str]) -> list[ipaddress.IPv4Network]:
    return [_ipv4_network(c, source="intranet allowlist") for c in cidrs]


DockerSubnetQuery = tuple[str, list[ipaddress.IPv4Network], str]


def query_docker_subnets() -> DockerSubnetQuery:
    """Ask Docker for IPv4 subnets. ``ok`` + [] means Docker has no networks; ``unavailable`` means it could not be asked."""
    docker = shutil.which("docker")
    if docker is None:
        return "unavailable", [], "docker not on PATH"
    try:
        subprocess.run([docker, "info"], capture_output=True, timeout=15, check=True)  # nosec B603
    except (OSError, subprocess.SubprocessError):
        return "unavailable", [], "cannot reach the Docker daemon"
    try:
        ids = subprocess.run(  # nosec B603
            [docker, "network", "ls", "-q"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        ).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return "unavailable", [], "cannot list Docker networks"
    if not ids:
        return "ok", [], ""
    found: list[ipaddress.IPv4Network] = []
    for nid in ids:
        if not nid:
            continue
        try:
            out = subprocess.run(  # nosec B603
                [docker, "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", nid],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            # A network we could not read is not an absent network: an intranet range over it
            # would be applied unchecked. No partial answers (a network removed between the
            # list and the inspect lands here too; the next render asks again).
            return "unavailable", [], f"cannot inspect Docker network {nid}"
        for part in out.split():
            if ":" in part:
                continue
            try:
                found.append(_ipv4_network(part, source="docker network"))
            except ProxyDestGuardError:
                return "unavailable", [], f"Docker network {nid} has an unreadable subnet"
    return "ok", found, ""


def discover_docker_subnets() -> list[ipaddress.IPv4Network]:
    """IPv4 subnets when Docker was asked successfully; [] when unavailable (host renderer should use query_docker_subnets)."""
    state, found, _ = query_docker_subnets()
    if state != "ok":
        return []
    return found


def dynamic_guard_dir() -> Path:
    """Directory holding proxy-dns.json, docker-networks.json and stack-epoch.json (mount ``./config/dynamic``)."""
    return SIDECAR_GUARD_FILE.parent


def read_stack_epoch_file(directory: Path) -> int | None:
    """``epoch`` from stack-epoch.json when present."""
    path = directory / STACK_EPOCH_BASENAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    epoch = data.get("epoch")
    try:
        return int(epoch)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def write_stack_epoch_file(root: Path, *, epoch: int | None = None) -> Path:
    """Record stack start/render time (host). Sidecar compares docker-networks.json against this."""
    import time

    ep = int(time.time()) if epoch is None else epoch
    path = root / STACK_EPOCH_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"epoch": ep}, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass
    return path


def _subnet_strings_to_networks(subnets: object, *, source: str) -> list[ipaddress.IPv4Network]:
    if not isinstance(subnets, list):
        raise ProxyDestGuardError(f"{source}: subnets must be a list")
    out: list[ipaddress.IPv4Network] = []
    for s in subnets:
        out.append(_ipv4_network(str(s), source=source))
    return out


def write_docker_networks_snapshot_file(
    root: Path,
    *,
    docker_query: DockerSubnetQuery | None = None,
    written_at_unix: int | None = None,
) -> Path:
    """Host renderer: Docker facts for the sidecar PUT validator (sibling of proxy-dns.json)."""
    import time

    query = docker_query if docker_query is not None else query_docker_subnets()
    state, subnets, detail = query
    directory = root / STACK_EPOCH_FILE.parent
    stack_epoch = read_stack_epoch_file(directory)
    if stack_epoch is None:
        stack_epoch = int(time.time())
    now = int(time.time()) if written_at_unix is None else written_at_unix
    gateways: list[str] = []
    if state == "ok":
        gateways, _ = _resolve_docker_gateway_addresses(None)
    payload = {
        "version": DOCKER_SNAPSHOT_VERSION,
        "discovery_ok": state == "ok",
        "written_at_unix": now,
        "stack_epoch_unix": stack_epoch,
        "subnets": [n.with_prefixlen for n in subnets],
        "gateways": gateways,
        "error": detail if state != "ok" else "",
    }
    path = root / DOCKER_NETWORKS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass
    return path


def load_docker_networks_snapshot(directory: Path) -> dict:
    """Read docker-networks.json from the dynamic guard directory."""
    path = directory / DOCKER_NETWORKS_BASENAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ProxyDestGuardError(DOCKER_NETWORKS_STALE_MSG) from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProxyDestGuardError(DOCKER_NETWORKS_STALE_MSG) from exc
    if not isinstance(data, dict):
        raise ProxyDestGuardError(DOCKER_NETWORKS_STALE_MSG)
    return data


def require_fresh_docker_networks_snapshot(directory: Path) -> tuple[list[ipaddress.IPv4Network], list[str]]:
    """PUT /admin/network/intranet-cidrs: refuse when the host has not reported Docker lately."""
    snap = load_docker_networks_snapshot(directory)
    current_epoch = read_stack_epoch_file(directory)
    if current_epoch is None:
        raise ProxyDestGuardError(DOCKER_NETWORKS_STALE_MSG)
    try:
        written = int(snap.get("written_at_unix", 0))
        snap_epoch = int(snap.get("stack_epoch_unix", 0))
    except (TypeError, ValueError) as exc:
        raise ProxyDestGuardError(DOCKER_NETWORKS_STALE_MSG) from exc
    if snap_epoch != current_epoch or written < current_epoch or not snap.get("discovery_ok"):
        raise ProxyDestGuardError(DOCKER_NETWORKS_STALE_MSG)
    subnets = _subnet_strings_to_networks(snap.get("subnets"), source=str(directory / DOCKER_NETWORKS_BASENAME))
    gateways_raw = snap.get("gateways")
    gateways = [str(g) for g in gateways_raw] if isinstance(gateways_raw, list) else []
    return subnets, gateways


def docker_snapshot_subnets_for_status(directory: Path) -> tuple[list[ipaddress.IPv4Network], dict | None]:
    """GET: use a fresh snapshot when possible; otherwise report every range unapplied."""
    try:
        subnets, _ = require_fresh_docker_networks_snapshot(directory)
        return subnets, None
    except ProxyDestGuardError as exc:
        return [], exc


def intranet_allowlist_entries_status(
    cidrs: list[str],
    docker_subnets: list[ipaddress.IPv4Network],
    *,
    snapshot_error: str | None = None,
) -> list[dict]:
    """Per saved CIDR: whether the last host render applied it (overlap with Docker drops it)."""
    out: list[dict] = []
    for cidr in sorted(cidrs):
        if snapshot_error:
            out.append({"cidr": cidr, "applied": False, "reason": snapshot_error})
            continue
        overlap = first_allowlist_docker_overlap([cidr], docker_subnets)
        if overlap:
            out.append({"cidr": cidr, "applied": False, "reason": overlap})
        else:
            out.append({"cidr": cidr, "applied": True, "reason": None})
    return out


def _resolve_docker_subnets_input(
    docker_subnets: list[ipaddress.IPv4Network] | DockerSubnetQuery | None,
) -> DockerSubnetQuery:
    if docker_subnets is None:
        return query_docker_subnets()
    if isinstance(docker_subnets, tuple) and len(docker_subnets) == 3:
        state, nets, detail = docker_subnets
        if state not in ("ok", "unavailable"):
            raise ProxyDestGuardError(f"docker_subnets query state must be ok or unavailable, not {state!r}")
        return state, list(nets), str(detail)
    return "ok", list(docker_subnets), ""


def apply_saved_intranet_allowlist(
    raw_cidrs: list[str],
    docker_query: DockerSubnetQuery,
    *,
    source: str,
) -> list[str]:
    """Render/start: punch holes only for ranges validated against known Docker networks."""
    if not raw_cidrs:
        return []
    saved = validate_intranet_allowlist(
        raw_cidrs,
        source=source,
        docker_subnets=[],
        reject_attached_overlap=False,
    )
    state, docker_nets, detail = docker_query
    if state != "ok":
        reason = detail or "Docker networks could not be queried"
        for cidr in saved:
            _log.error(
                "intranet allowlist %s not applied: Docker networks unknown (%s); range stays refused",
                cidr,
                reason,
            )
        return []
    applied: list[str] = []
    for cidr in saved:
        overlap = first_allowlist_docker_overlap([cidr], docker_nets)
        if overlap:
            _log.error("intranet allowlist %s not applied: %s", cidr, overlap)
        else:
            applied.append(cidr)
    refuse_intranet_allowlist_union(applied, source=source)
    return applied


def discover_docker_gateway_addresses() -> list[str]:
    """Gateway IP of every local Docker bridge/custom network (usually the subnet's .1)."""
    docker = shutil.which("docker")
    if docker is None:
        return []
    try:
        ids = subprocess.run(  # nosec B603
            [docker, "network", "ls", "-q"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        ).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return []
    gateways: list[str] = []
    for nid in ids:
        if not nid:
            continue
        try:
            out = subprocess.run(  # nosec B603
                [docker, "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", nid],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for part in out.split():
            if ":" in part or not part.strip():
                continue
            try:
                addr = str(ipaddress.IPv4Address(part.strip()))
            except ValueError:
                continue
            if addr not in gateways:
                gateways.append(addr)
    return sorted(gateways, key=ipaddress.IPv4Address)


def first_allowlist_docker_overlap(allowlist: list[str], docker_subnets: list[ipaddress.IPv4Network]) -> str | None:
    """When an allowlisted CIDR overlaps a Docker subnet, return a sentence; else None."""
    nets = intranet_allowlist_networks(allowlist)
    for hole in nets:
        for sub in docker_subnets:
            if networks_overlap(hole, sub):
                return (f"intranet allowlist {hole.with_prefixlen} overlaps the Docker subnet "
                        f"{sub.with_prefixlen}: the whole stack network would become reachable through the proxy")
    return None


def refuse_allowlist_attached_overlap(allowlist: list[str], attached: list[str]) -> None:
    """Refuse when an allowlist entry overlaps a container attached subnet (entrypoint / API)."""
    nets = intranet_allowlist_networks(allowlist)
    for raw in attached:
        sub = _ipv4_network(raw, source="attached subnet")
        for hole in nets:
            if networks_overlap(hole, sub):
                raise ProxyDestGuardError(
                    f"intranet allowlist {hole.with_prefixlen} overlaps attached subnet {sub.with_prefixlen}"
                )


def _carve_hole(base: ipaddress.IPv4Network, hole: ipaddress.IPv4Network) -> list[ipaddress.IPv4Network]:
    if not hole.subnet_of(base):
        return [base]
    out: list[ipaddress.IPv4Network] = []
    for part in base.address_exclude(hole):
        out.append(part)
    return out or []


def _prefix_tuple(net: ipaddress.IPv4Network) -> tuple[str, int]:
    return (str(net.network_address), net.prefixlen)


def resolved_deny_prefixes(guard: dict) -> list[tuple[str, int]]:
    """Denied IPv4 prefixes for RBAC and nft, with intranet allowlist holes punched out of DENIED_PREFIXES."""
    holes = intranet_allowlist_networks(guard.get("intranet_allowlist") or [])
    prefixes: list[ipaddress.IPv4Network] = []
    for ip, plen in DENIED_PREFIXES:
        net = ipaddress.ip_network(f"{ip}/{plen}", strict=False)
        remaining: list[ipaddress.IPv4Network] = [net]
        for hole in holes:
            if not any(hole.subnet_of(r) for r in remaining):
                continue
            nxt: list[ipaddress.IPv4Network] = []
            for r in remaining:
                if hole.subnet_of(r):
                    nxt.extend(_carve_hole(r, hole))
                else:
                    nxt.append(r)
            remaining = nxt
        prefixes.extend(remaining)
    for addr in guard.get("appliance_addresses") or []:
        prefixes.append(ipaddress.ip_network(f"{addr}/32", strict=False))
    prefixes.sort(key=lambda n: (int(n.network_address), n.prefixlen))
    out: list[tuple[str, int]] = []
    for net in prefixes:
        t = _prefix_tuple(net)
        if t not in out:
            out.append(t)
    return out


def nft_fixed_deny_cidrs(guard: dict) -> list[str]:
    """Fixed nft set members (no attached subnets; the entrypoint adds those)."""
    return [f"{ip}/{plen}" for ip, plen in resolved_deny_prefixes(guard)]


def intranet_allowlist_marker(guard: dict) -> str:
    cidrs = guard.get("intranet_allowlist") or []
    if not cidrs:
        return ""
    return f"{INTRANET_ALLOWLIST_MARKER} {','.join(cidrs)}"


def egress_nft_ipv4_marker(guard: dict) -> str:
    return f"{EGRESS_NFT_IPV4_MARKER} {','.join(nft_fixed_deny_cidrs(guard))}"


def egress_nft_appeal_tls_marker(guard: dict) -> str:
    """Comment the entrypoint reads for the single TCP accept before the internal4 reject.

    Empty when the data address is unknown: no exception (fail closed). The deny set still lists
    the data ``/32``; only ``tcp dport`` ``APPEAL_TLS_CONNECT_PORT`` to that address is accepted.
    """
    appeal = _appeal_tls_connect_address_from_guard(guard)
    if not appeal:
        return ""
    return f"{EGRESS_NFT_APPEAL_TLS_MARKER} {appeal} {APPEAL_TLS_CONNECT_PORT}"


def egress_nft_output_rules(guard: dict) -> str:
    """Output-chain rules the entrypoint installs (``rules_want`` body; newline-separated).

    Render tests assert the appeal accept sits before the internal4 reject and nowhere broader.
    """
    lines = [
        f"meta mark != 0x{EGRESS_MARK:08x} accept",
        "meta nfproto ipv6 counter drop",
    ]
    appeal = _appeal_tls_connect_address_from_guard(guard)
    if appeal:
        # Bare IPv4 (no /32): matches real `nft list chain` canonical form used by the entrypoint.
        lines.append(f"ip daddr {appeal} tcp dport {APPEAL_TLS_CONNECT_PORT} accept")
    lines.extend(
        [
            "ip daddr @internal4 meta l4proto 6 counter reject with tcp reset",
            "ip daddr @internal4 counter drop",
        ]
    )
    return "\n".join(lines)


def _octet_range_re(lo: int, hi: int) -> str:
    """RE2 fragment matching decimal integers ``lo``..``hi`` inclusive (0–255).

    Prefer compact classes for the common full-octet case (0–255); otherwise list each
    value (intranet holes are at most /16, and most are /24 or tighter).
    """
    if not (0 <= lo <= hi <= 255):
        raise ValueError(f"octet range out of bounds: {lo}..{hi}")
    if lo == hi:
        return str(lo)
    if lo == 0 and hi == 255:
        return r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    if hi - lo > 32:
        # Still bounded: build a safe alternation of tens-groups.
        parts: list[str] = []
        for n in range(lo, hi + 1):
            parts.append(str(n))
        return "(?:" + "|".join(parts) + ")"
    return "(?:" + "|".join(str(n) for n in range(lo, hi + 1)) + ")"


def _authority_allowed_host_regex(net: ipaddress.IPv4Network) -> str:
    """Regex for :authority IP literals (optional :port) inside an allowed intranet CIDR (F-120).

    Used as a ``not_rule`` under the ``internal_ipv4`` deny so a punched hole is reachable by
    address as well as by name.
    """
    first = net.network_address.packed
    last = net.broadcast_address.packed
    octets: list[str] = []
    for i in range(4):
        a, b = first[i], last[i]
        octets.append(str(a) if a == b else _octet_range_re(a, b))
    return "^" + r"\.".join(octets) + r"(:[0-9]+)?$"


def discover_host_addresses() -> list[str]:
    """Every IPv4 address of this host (``ip -4 -o addr show``), for the host renderer only.

    Review P3-3: a third NIC, a secondary address or a VIP answers host daemons on wildcard addresses
    just like the two plane addresses. Read at each render: an address added later is denied from the
    next render (stack-prepare re-renders when the list differs, see --check-proxy-guard)."""
    ip = shutil.which("ip")
    try:
        if ip is None:
            raise OSError("ip not found")
        out = subprocess.run([ip, "-4", "-o", "addr", "show"], capture_output=True, text=True,  # nosec B603
                             timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProxyDestGuardError(f"cannot list the host's IPv4 addresses (ip -4 -o addr show): {exc}") from exc
    found = {m.group(1) for m in re.finditer(r"\binet (\d+\.\d+\.\d+\.\d+)/\d+", out)}
    return sorted(found, key=ipaddress.IPv4Address)


def _address_in_intranet_hole(addr: str, intranet_allowlist: list[str]) -> bool:
    if not intranet_allowlist:
        return False
    a = ipaddress.IPv4Address(addr)
    for cidr in intranet_allowlist:
        if a in _ipv4_network(cidr, source="intranet allowlist"):
            return True
    return False


def needs_explicit_appliance_deny(addr: str, *, intranet_allowlist: list[str]) -> bool:
    """List as /32 when not covered by a whole deny prefix, or when an allowlist hole punches that cover."""
    try:
        a = ipaddress.IPv4Address(str(addr))
    except ValueError:
        return False
    if a.is_loopback:
        return False
    if not _already_denied(str(a)):
        return True
    return _address_in_intranet_hole(str(a), intranet_allowlist)


def _resolve_docker_gateway_addresses(docker_gateway_addresses: list[str] | None) -> tuple[list[str], str | None]:
    """None → discover; [] → none. Returns (gateways, warning line) when discovery is skipped or empty."""
    if docker_gateway_addresses is not None:
        return list(docker_gateway_addresses), None
    docker = shutil.which("docker")
    if docker is None:
        return [], "WARNING: docker not on PATH; Docker network gateways omitted from appliance deny list"
    found = discover_docker_gateway_addresses()
    if not found:
        try:
            subprocess.run([docker, "info"], capture_output=True, timeout=5, check=True)  # nosec B603
        except (OSError, subprocess.SubprocessError):
            return [], (
                "WARNING: cannot reach the Docker daemon; Docker network gateways omitted "
                "from appliance deny list (safe on a build host; the appliance must have Docker at render)"
            )
    return found, None


def collect_appliance_denied_addresses(
    env: Mapping[str, str],
    env_files: tuple[Path, Path],
    *,
    host_addresses: list[str] | None = None,
    docker_gateway_addresses: list[str] | None = None,
    intranet_allowlist: list[str] | None = None,
) -> tuple[list[str], str | None]:
    """Mgmt and data first, then other IPv4s that need an explicit /32 given the allowlist (sorted)."""
    allowlist = intranet_allowlist or []
    addresses: list[str] = []
    for key in (ENV_MGMT, ENV_DATA):
        addr = _appliance_address(key, env, env_files)
        if addr not in addresses:
            addresses.append(addr)
    extra = discover_host_addresses() if host_addresses is None else list(host_addresses)
    gateways, warn = _resolve_docker_gateway_addresses(docker_gateway_addresses)
    candidates = {str(ipaddress.IPv4Address(a)) for a in extra} | {str(ipaddress.IPv4Address(g)) for g in gateways}
    candidates -= set(addresses)
    for addr in sorted(candidates, key=ipaddress.IPv4Address):
        if needs_explicit_appliance_deny(addr, intranet_allowlist=allowlist):
            addresses.append(addr)
    return addresses, warn


def build_guard(
    root: Path,
    *,
    environ: Mapping[str, str] | None = None,
    resolv_conf: Path = SYSTEMD_RESOLV_CONF,
    host_addresses: list[str] | None = None,
    docker_gateway_addresses: list[str] | None = None,
    docker_subnets: list[ipaddress.IPv4Network] | DockerSubnetQuery | None = None,
) -> dict:
    """The guard for the stack at ``root``: resolvers and the appliance's own addresses.

    ``host_addresses`` / ``docker_gateway_addresses`` None: discover on the host; pass ``[]`` in tests."""
    import sys

    env = os.environ if environ is None else environ
    env_files = (root / ".env", root / LAN_IP_ENV_FILE)
    raw, source = _lookup(ENV_RESOLVERS, env, env_files[:1])
    if raw:
        resolvers = parse_resolvers(raw, source=f"{ENV_RESOLVERS} ({source})")
    else:
        resolvers = resolvers_from_resolv_conf(resolv_conf)
        source = str(resolv_conf)
        if resolvers is None:
            raise ProxyDestGuardError(
                f"no forward-proxy resolver: set {ENV_RESOLVERS} in .env, or run systemd-resolved "
                f"({resolv_conf} is missing). There is no public default; {IPV4_REQUIRED}."
            )
    raw_allowlist = load_intranet_allowlist_file(root)
    docker_query = _resolve_docker_subnets_input(docker_subnets)
    allowlist = (
        apply_saved_intranet_allowlist(
            raw_allowlist,
            docker_query,
            source=str(root / INTRANET_ALLOWLIST_FILE),
        )
        if raw_allowlist
        else []
    )
    addresses, docker_warn = collect_appliance_denied_addresses(
        env,
        env_files,
        host_addresses=host_addresses,
        docker_gateway_addresses=docker_gateway_addresses,
        intranet_allowlist=allowlist,
    )
    if docker_warn:
        print(docker_warn, file=sys.stderr)
    appeal = _appeal_tls_connect_address(env, env_files)
    out = {
        "version": 1,
        "resolvers": [{"address": host, "port": port} for host, port in resolvers],
        "resolver_source": source,
        "appliance_addresses": addresses,
        "intranet_allowlist": allowlist,
    }
    if appeal:
        out[APPEAL_TLS_CONNECT_ADDRESS_KEY] = appeal
    return out


def validate_guard(guard: object, *, source: str = "guard") -> dict:
    """Check a guard dict (from proxy-dns.json) the same way the builder would have."""
    if not isinstance(guard, dict) or guard.get("version") != 1:
        raise ProxyDestGuardError(f"{source}: not a version 1 proxy guard")
    resolvers = guard.get("resolvers")
    if not isinstance(resolvers, list) or not resolvers:
        raise ProxyDestGuardError(f"{source}: no resolvers")
    raw = ",".join(
        f"{r.get('address')}:{r.get('port')}" if isinstance(r, dict) else "?" for r in resolvers
    )
    parse_resolvers(raw, source=source)
    addresses = guard.get("appliance_addresses")
    if not isinstance(addresses, list) or not addresses:
        raise ProxyDestGuardError(f"{source}: no appliance addresses")
    for a in addresses:
        try:
            ipaddress.IPv4Address(str(a))
        except ValueError as exc:
            raise ProxyDestGuardError(f"{source}: bad appliance address {a!r}") from exc
    appeal = guard.get(APPEAL_TLS_CONNECT_ADDRESS_KEY)
    if appeal is not None and appeal != "":
        try:
            ipaddress.IPv4Address(str(appeal))
        except ValueError as exc:
            raise ProxyDestGuardError(f"{source}: bad {APPEAL_TLS_CONNECT_ADDRESS_KEY} {appeal!r}") from exc
    extra = guard.get("intranet_allowlist")
    if extra is not None:
        if not isinstance(extra, list):
            raise ProxyDestGuardError(f"{source}: intranet_allowlist must be a list")
        for c in extra:
            validate_intranet_cidr(str(c), source=source)
    return guard


def load_guard_file(path: Path = SIDECAR_GUARD_FILE) -> dict:
    """The guard the host renderer wrote. Missing or invalid: raise (never render without it)."""
    try:
        guard = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ProxyDestGuardError(f"{path} is missing: render the Envoy configs on the host first") from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProxyDestGuardError(f"{path} cannot be read as JSON: {exc}") from exc
    return validate_guard(guard, source=str(path))


def guard_json(guard: dict) -> str:
    return json.dumps(guard, indent=2, sort_keys=True) + "\n"


def guard_digest(guard: dict) -> str:
    """16 hex of sha256 over the rendered rules, marker lines left out (review R2-1): the resolvers, both
    deny blocks and the egress mark block. A later release that changes a rule (a prefix, a regex, the
    mark) with the same inputs changes the stamp, so stack-prepare re-renders listeners.yaml too.
    resolver_source is a label (environment, .env, resolv.conf) and in none of them."""
    import hashlib

    markers = (
        intranet_allowlist_marker(guard),
        egress_nft_ipv4_marker(guard),
        egress_nft_appeal_tls_marker(guard),
    )
    text = "\n".join(
        (resolvers_flow_yaml(guard), _authority_block(guard), _resolved_block(guard), egress_mark_yaml(), *markers)
    )
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def marker(guard: dict) -> str:
    """The comment line every rendered guard block starts with."""
    return f"{GUARD_MARKER} sha256={guard_digest(guard)}"


def resolvers_flow_yaml(guard: dict) -> str:
    """One-line YAML flow list for ``CaresDnsResolverConfig.resolvers``."""
    items = [
        "{socket_address: {address: %s, port_value: %d}}" % (json.dumps(r["address"]), int(r["port"]))
        for r in guard["resolvers"]
    ]
    return "[" + ", ".join(items) + "]"


def _header_rule(comment: str, regex: str) -> list[str]:
    return [
        f"- header:  # {comment}",
        '    name: ":authority"',
        "    string_match:",
        "      safe_regex:",
        f"        regex: '{regex}'",
    ]


def _exact_address_regex(addr: str) -> str:
    return "^" + addr.replace(".", r"\.") + r"\.?(:[0-9]+)?$"


def _appeal_tls_authority_regex(addr: str) -> str:
    """Exact ``addr:8443`` (optional trailing dot on the host); RE2, no lookahead."""
    return "^" + addr.replace(".", r"\.") + rf"\.?:{APPEAL_TLS_CONNECT_PORT}$"


def _appeal_tls_connect_address_from_guard(guard: dict) -> str:
    """The single address that gets the :8443 hole, or empty (fail closed)."""
    raw = guard.get(APPEAL_TLS_CONNECT_ADDRESS_KEY)
    if raw is None or raw == "":
        return ""
    try:
        addr = ipaddress.IPv4Address(str(raw))
    except ValueError:
        return ""
    if addr.is_unspecified or addr.is_loopback:
        return ""
    return str(addr)


def authority_filter_yaml(guard: dict) -> str:
    """RBAC DENY on ``:authority``; the first HTTP filter of every forward-proxy HCM."""
    return f"{marker(guard)}\n{_authority_block(guard)}"


def _authority_block(guard: dict) -> str:
    rules: list[str] = []
    holes = intranet_allowlist_networks(guard.get("intranet_allowlist") or [])
    for name, regex in AUTHORITY_RULES:
        if name == "internal_ipv4" and holes:
            rules += [
                "- and_rules:  # internal_ipv4 except intranet allowlist holes",
                "    rules:",
                *("      " + ln for ln in _header_rule(name, regex)),
                "      - not_rule:",
                "          or_rules:",
                "            rules:",
            ]
            for net in holes:
                rules += ["              " + ln for ln in _header_rule(
                    f"allowlist {net.with_prefixlen}", _authority_allowed_host_regex(net)
                )]
        else:
            rules += _header_rule(name, regex)
    rules += [
        "- and_rules:  # non-canonical numeric host (octal/hex/short forms)",
        "    rules:",
        *("      " + ln for ln in _header_rule("numeric_host", NUMERIC_HOST)),
        "      - not_rule:",
        "          header:",
        '            name: ":authority"',
        "            string_match:",
        "              safe_regex:",
        f"                regex: '{CANONICAL_IPV4}'",
    ]
    appeal = _appeal_tls_connect_address_from_guard(guard)
    for addr in guard["appliance_addresses"]:
        if appeal and addr == appeal:
            # Deny every spelling of this address except the exact appeal TLS port.
            rules += [
                f"- and_rules:  # appliance address {addr} except appeal TLS :{APPEAL_TLS_CONNECT_PORT}",
                "    rules:",
                *("      " + ln for ln in _header_rule(f"appliance address {addr}", _exact_address_regex(addr))),
                "      - not_rule:",
                f"          header:  # appeal TLS {addr}:{APPEAL_TLS_CONNECT_PORT}",
                '            name: ":authority"',
                "            string_match:",
                "              safe_regex:",
                f"                regex: '{_appeal_tls_authority_regex(addr)}'",
            ]
        else:
            rules += _header_rule(f"appliance address {addr}", _exact_address_regex(addr))
    body = "\n".join("                " + ln for ln in rules)
    return f"""# F-001: never proxy to an appliance-internal destination (Docker names, loopback incl. Envoy
# admin, link-local, Docker ranges, odd IP encodings, the appliance's own addresses).
- name: {AUTHORITY_FILTER}
  typed_config:
    "@type": {_RBAC}
    rules:
      action: DENY
      policies:
        internal-destination:
          principals: [{{ any: true }}]
          permissions:
            - or_rules:
                rules:
{body}
"""


def resolved_filter_yaml(guard: dict) -> str:
    """RBAC DENY on the address the dynamic forward proxy resolved (after it, before the router)."""
    return f"{marker(guard)}\n{_resolved_block(guard)}"


def _resolved_block(guard: dict) -> str:
    prefixes = resolved_deny_prefixes(guard)
    appeal = _appeal_tls_connect_address_from_guard(guard)
    parts: list[str] = []
    for ip, plen in prefixes:
        if appeal and ip == appeal and plen == 32:
            parts.append(
                f"""                - and_rules:  # appliance {ip}/32 except appeal TLS :{APPEAL_TLS_CONNECT_PORT}
                    rules:
                      - matcher:
                          name: envoy.rbac.matchers.upstream_ip_port
                          typed_config:
                            "@type": {_UPSTREAM_IP}
                            upstream_ip: {{ address_prefix: "{ip}", prefix_len: {plen} }}
                      - not_rule:
                          matcher:
                            name: envoy.rbac.matchers.upstream_ip_port
                            typed_config:
                              "@type": {_UPSTREAM_IP}
                              upstream_port_range: {{ start: {APPEAL_TLS_CONNECT_PORT}, end: {APPEAL_TLS_CONNECT_PORT} }}"""
            )
        else:
            parts.append(
                f"""                - matcher:
                    name: envoy.rbac.matchers.upstream_ip_port
                    typed_config:
                      "@type": {_UPSTREAM_IP}
                      upstream_ip: {{ address_prefix: "{ip}", prefix_len: {plen} }}"""
            )
    rules = "\n".join(parts)
    return f"""# F-001: a public name that resolves to an internal address (127.0.0.1.nip.io, a record that
# points at the appliance) is denied on the resolved address (save_upstream_address above).
- name: {RESOLVED_FILTER}
  typed_config:
    "@type": {_RBAC}
    rules:
      action: DENY
      policies:
        internal-resolved-address:
          principals: [{{ any: true }}]
          permissions:
            - or_rules:
                rules:
{rules}
"""


# W6F LABA-05 (Lab A S38): TCP_USER_TIMEOUT (IPPROTO_TCP 6, option 18, in ms) on every forward-proxy
# upstream socket. A request written on a kept-alive connection that went dead when the internet line was
# cut is not acknowledged; without this it waited for the 300 s stream idle timeout (connect_timeout only
# covers new connections). With it the connection fails after 15 s and the employee gets the "cannot be
# reached" page. Not a request timeout: a site that acknowledges, however slowly, is never cut.
USER_TIMEOUT_DESCRIPTION = "amastan-proxy-upstream-user-timeout"
_IPPROTO_TCP, _TCP_USER_TIMEOUT = 6, 18
UPSTREAM_USER_TIMEOUT_MS = 15000


def egress_mark_yaml() -> str:
    """Cluster fields for every dynamic forward proxy cluster (W1-F): each upstream socket, every
    happy-eyeballs attempt and retry included, carries SO_MARK EGRESS_MARK, set before bind.
    IP_BIND_ADDRESS_NO_PORT keeps the kernel's per-destination port sharing despite the bind (review P1-1).
    TCP_USER_TIMEOUT bounds a dead kept-alive connection (W6F LABA-05)."""
    return f"""{EGRESS_MARK_MARKER} mark=0x{EGRESS_MARK:08x}
# F-001: envoy-entrypoint.sh rejects marked packets to internal destinations (nftables, this container).
upstream_bind_config:
  source_address: {{ address: 0.0.0.0, port_value: 0 }}
  socket_options:
    - {{ description: {EGRESS_MARK_DESCRIPTION}, level: {_SOL_SOCKET}, name: {_SO_MARK}, int_value: {EGRESS_MARK}, state: STATE_PREBIND }}
    - {{ description: {NO_PORT_DESCRIPTION}, level: {_IPPROTO_IP}, name: {_IP_BIND_ADDRESS_NO_PORT}, int_value: 1, state: STATE_PREBIND }}
    - {{ description: {USER_TIMEOUT_DESCRIPTION}, level: {_IPPROTO_TCP}, name: {_TCP_USER_TIMEOUT}, int_value: {UPSTREAM_USER_TIMEOUT_MS}, state: STATE_PREBIND }}
"""


_DFP_TOKEN = re.compile(r"(?<![\w.])" + re.escape(DFP_CLUSTER_TYPE) + r"(?![\w.])")
_NO_PORT_OPTION = re.compile(r"^[ \t]*- \{ description: " + re.escape(NO_PORT_DESCRIPTION) + r", level: (\d+), "
                             r"name: (\d+), int_value: (\d+), state: STATE_PREBIND \}[ \t]*$")
_MARK_OPTION = re.compile(r"^[ \t]*- \{ description: " + re.escape(EGRESS_MARK_DESCRIPTION) + r", level: (\d+), "
                          r"name: (\d+), int_value: (\d+), state: STATE_PREBIND \}[ \t]*$")


def egress_mark_problems(text: str) -> list[str]:
    """What is wrong with the egress mark in a rendered Envoy config (block-style YAML, as rendered):
    every cluster whose type is the dynamic forward proxy must hold one ``upstream_bind_config`` with the
    mark option, and no other place may hold the mark. [] when right. envoy-entrypoint.sh runs the same
    check in awk (the Envoy image has no Python)."""
    lines = text.splitlines()

    def indent_of(s: str) -> int:
        return len(s) - len(s.lstrip(" "))

    def significant(s: str) -> bool:
        return bool(s.strip()) and not s.lstrip().startswith("#")

    problems: list[str] = []
    inside: set[int] = set()
    for i, line in enumerate(lines):
        if not significant(line) or not _DFP_TOKEN.search(line):
            continue
        start, cur = None, indent_of(line)
        for k in range(i - 1, -1, -1):   # the enclosing list item: the cluster
            if significant(lines[k]) and indent_of(lines[k]) < cur:
                cur = indent_of(lines[k])
                if lines[k].lstrip().startswith("- "):
                    start = k
                    break
        if start is None:
            problems.append(f"line {i + 1}: a dynamic forward proxy cluster outside a cluster list item")
            continue
        end = next((k for k in range(start + 1, len(lines))
                    if significant(lines[k]) and indent_of(lines[k]) <= indent_of(lines[start])), len(lines))
        name = lines[start].strip()[2:].strip()
        field = indent_of(lines[start]) + 2
        binds = [k for k in range(start, end) if lines[k].strip() == "upstream_bind_config:" and indent_of(lines[k]) == field]
        marks = [k for k in range(start, end) if _MARK_OPTION.match(lines[k])]
        inside.update(marks)
        good = [k for k in marks if _MARK_OPTION.match(lines[k]).groups() == (str(_SOL_SOCKET), str(_SO_MARK), str(EGRESS_MARK))]
        if len(binds) != 1 or len(marks) != 1 or len(good) != 1 or not binds[0] < good[0]:
            problems.append(f"cluster {name!r} (line {start + 1}): a dynamic forward proxy cluster without exactly one "
                            f"egress mark (SO_MARK 0x{EGRESS_MARK:08x}, pre-bind, in upstream_bind_config)")
        no_port = [k for k in range(start, end) if _NO_PORT_OPTION.match(lines[k])]
        if (len(no_port) != 1 or _NO_PORT_OPTION.match(lines[no_port[0]]).groups()
                != (str(_IPPROTO_IP), str(_IP_BIND_ADDRESS_NO_PORT), "1") or not binds or not binds[0] < no_port[0]):
            problems.append(f"cluster {name!r} (line {start + 1}): the egress mark without exactly one "
                            "IP_BIND_ADDRESS_NO_PORT option beside it (the bind would cap the proxy at its port range)")
    for k, line in enumerate(lines):
        if _MARK_OPTION.match(line) and k not in inside:
            problems.append(f"line {k + 1}: the egress mark outside a dynamic forward proxy cluster "
                            "(a static cluster must stay unmarked)")
    return problems


def require_egress_mark(text: str, *, source: str) -> None:
    """Raise ProxyDestGuardError when ``egress_mark_problems`` finds anything (never render it)."""
    problems = egress_mark_problems(text)
    if problems:
        raise ProxyDestGuardError(f"{source}: egress mark (F-001): " + "; ".join(problems))


def indent(block: str, pad: int) -> str:
    """Indent every non-empty line but the first by ``pad`` spaces (Jinja ``indent`` semantics)."""
    lines = block.rstrip("\n").splitlines()
    return "\n".join([lines[0]] + [(" " * pad + ln) if ln else "" for ln in lines[1:]])


def resolve_appeal_host(
    *,
    environ: Mapping[str, str] | None = None,
    env_file: Path | None = None,
    plugin_host: str | None = None,
) -> str:
    """F-164: the single host Envoy may route ``/appeal*`` to the sidecar (exemption host).

    Prefer the Wasm plugin's ``appeal_bypass_host`` when the renderer has it; else
    ``APPEAL_BYPASS_HOST`` / ``APPEAL_BASE_URL`` host / ``SWG_DATA_IP`` from the stack ``.env``
    (process env only as fallback). Never the management address. Empty means no appeal vhost.
    """
    import sys
    from urllib.parse import urlparse

    env = os.environ if environ is None else environ

    def _from_files_or_env(key: str) -> str:
        if env_file is not None:
            raw = (dotenv_value(env_file, key) or "").strip()
            if raw:
                env_raw = (env.get(key) or "").strip()
                if key in _ROLE_ADDRESS_KEYS and env_raw and env_raw != raw:
                    print(
                        f"WARNING: {key} in process environment ({env_raw}) differs from {env_file} ({raw}); "
                        f"using {env_file}",
                        file=sys.stderr,
                    )
                return raw
        return (env.get(key) or "").strip()

    data_ip = _from_files_or_env(ENV_DATA)
    mgmt_ip = _from_files_or_env(ENV_MGMT)

    def _usable(host: str) -> str:
        h = (host or "").strip().lower().rstrip(".")
        if not h or h == mgmt_ip:
            return ""
        if h in {"127.0.0.1", "localhost", "0.0.0.0", "::1"}:
            return data_ip if data_ip and data_ip != mgmt_ip else ""
        try:
            addr = ipaddress.IPv4Address(h)
            if addr.is_loopback or addr.is_unspecified:
                return data_ip if data_ip and data_ip != mgmt_ip else ""
        except ValueError:
            pass
        return h

    for candidate in (
        plugin_host,
        _from_files_or_env("APPEAL_BYPASS_HOST"),
    ):
        got = _usable(candidate or "")
        if got:
            return got
    base = _from_files_or_env("APPEAL_BASE_URL")
    if base:
        try:
            host = (urlparse(base).hostname or "").strip().lower()
        except ValueError:
            host = ""
        got = _usable(host)
        if got:
            return got
    return _usable(data_ip)


def listener_template_vars(guard: dict, *, appeal_bypass_host: str | None = None) -> dict[str, str]:
    """Jinja variables for ``sidecar/app/templates/listeners.yaml.j2`` (http_filters at 8 spaces)."""
    if appeal_bypass_host is not None:
        host = appeal_bypass_host.strip()
    else:
        host = resolve_appeal_host().strip()
        if not host:
            # Fall back to the data-plane address the guard already resolved (W3-R1 appeal TLS).
            host = str(guard.get("appeal_tls_connect_address") or "").strip()
        if not host:
            addrs = list(guard.get("appliance_addresses") or [])
            host = addrs[1] if len(addrs) > 1 else (addrs[0] if addrs else "")
    return {
        "proxy_dns_resolvers": resolvers_flow_yaml(guard),
        "proxy_dest_guard_authority": indent(authority_filter_yaml(guard), 8),
        "proxy_dest_guard_resolved": indent(resolved_filter_yaml(guard), 8),
        # F-164: empty host → template omits the appeal vhost (no /appeal on domains: ["*"]).
        "appeal_bypass_host": host,
    }


def _main(argv: list[str]) -> int:
    """``proxy_dest_guard.py ROOT``: print the guard for a stack root (debug aid).
    ``proxy_dest_guard.py --marker FILE``: the marker line for a proxy-dns.json (test harnesses)."""
    import sys

    if len(argv) == 2 and argv[0] == "--marker":
        try:
            print(marker(load_guard_file(Path(argv[1]))))
        except ProxyDestGuardError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        return 0
    if len(argv) != 1:
        print("usage: proxy_dest_guard.py ROOT | --marker FILE", file=sys.stderr)
        return 2
    try:
        print(guard_json(build_guard(Path(argv[0]))), end="")
    except ProxyDestGuardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
