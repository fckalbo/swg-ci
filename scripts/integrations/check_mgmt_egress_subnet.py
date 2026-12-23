#!/usr/bin/env python3
"""W9-1e: the management egress /28 must never overlap anything (design docs/design/w9-1-siem-tls.md
§12.5, §13.10). A collision fails the start (prep_mgmt_egress_subnet) or, after boot, closes the
egress (amastan-host-firewall.sh apply/refresh); it is never silent.

Each problem is ``<kind>:...:<cidr>``, the reason the host firewall writes after ``subnet_collision:``:
``fixed:<where>:<cidr>``, ``docker_pool:<cidr>``, ``docker_network:<name>:<cidr>``,
``host_route:<cidr>``, ``host_address:<cidr>``, ``customer_lan:<cidr>``.

Stdlib only (runs on the host). ``--no-live`` reads neither the host nor Docker (tests, image
build) and checks against the pools the image pins. ``--live`` adds the host's routes and
addresses and Docker's networks (``ip -j``, ``docker network inspect``); ``--skip-pools`` leaves
out the address pools (the firewall's after-boot check: pools only matter when Docker creates a
network, which the start-time check covers). ``--container-ranges`` prints the ranges the egress
bridge must never reach (ruling W9-1 EGRESS-PIN; the host firewall drops them).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

DEFAULT_SUBNET = "172.31.4.0/28"
EGRESS_BRIDGE = "amastan-mgmt0"
EGRESS_SUBNET_VAR = "SWG_MGMT_EGRESS_SUBNET"
# Docker's own default-address-pools when daemon.json sets none (17-31 as /16s, then 192.168/16).
DOCKER_BUILTIN_POOLS = [f"172.{i}.0.0/16" for i in range(17, 32)] + ["192.168.0.0/16"]
LIVE_TIMEOUT_SEC = 15

_SUBNET_RX = re.compile(r"(?m)^\s*-?\s*subnet:\s*[\"']?(?:\$\{([A-Z0-9_]+):-)?([0-9.]+/[0-9]+)")
_GOBLIN_RX = re.compile(r"(?m)^(GOBLIN_[A-Z_]*SUBNET)=([0-9.]+/[0-9]+)\s*$")
_POOLS_RX = re.compile(r"(?m)^AMASTAN_DOCKER_ADDRESS_POOLS='(\[.*\])'\s*$")


def _net(cidr: str) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(cidr.strip(), strict=False)


def _compose_files(root: Path) -> list[Path]:
    files = sorted(root.glob("docker-compose*.yml")) + sorted((root / "compose").rglob("*.yml"))
    return [p for p in files if p.is_file()]


def fixed_subnets_from_repo(root: Path) -> dict[str, list[str]]:
    """Every fixed `subnet:` of the compose files (a `${VAR:-x}` default included) and the Goblin
    env defaults, by file. The egress network itself (its variable) is not a collision."""
    root = Path(root)
    out: dict[str, list[str]] = {}
    for path in _compose_files(root):
        for m in _SUBNET_RX.finditer(path.read_text(encoding="utf-8", errors="replace")):
            if m.group(1) == EGRESS_SUBNET_VAR:
                continue
            out.setdefault(path.relative_to(root).as_posix(), []).append(str(_net(m.group(2))))
    goblin = root / "scripts/goblin/render-appliance-env.sh"
    if goblin.is_file():
        for m in _GOBLIN_RX.finditer(goblin.read_text(encoding="utf-8", errors="replace")):
            out.setdefault(f"{goblin.relative_to(root).as_posix()}:{m.group(1)}", []).append(str(_net(m.group(2))))
    return out


def pinned_docker_pools(root: Path) -> list[str]:
    """The pools the image writes to daemon.json (packaging/image/scripts/lib-provision.sh)."""
    text = (Path(root) / "packaging/image/scripts/lib-provision.sh").read_text(encoding="utf-8")
    m = _POOLS_RX.search(text)
    if not m:
        raise ValueError("lib-provision.sh: AMASTAN_DOCKER_ADDRESS_POOLS not found")
    return [str(_net(p["base"])) for p in json.loads(m.group(1))]


def container_ranges(root: Path, subnet: str) -> list[str]:
    """Ruling W9-1 EGRESS-PIN: the ranges the egress bridge must never reach (the host firewall
    drops them): every fixed compose subnet, the pools the image pins and the bridge itself."""
    fixed = {cidr for nets in fixed_subnets_from_repo(root).values() for cidr in nets}
    nets = fixed | set(pinned_docker_pools(root)) | {str(_net(subnet))}
    return sorted(nets, key=lambda c: (_net(c).network_address, _net(c).prefixlen))


def _overlaps(subnet: ipaddress.IPv4Network, items: Iterable[Any]) -> Iterable[tuple[str, str]]:
    for item in items:
        name, cidr = item if isinstance(item, tuple) else ("", item)
        try:
            other = _net(cidr)
        except ValueError:
            continue
        if subnet.overlaps(other):
            yield name, str(other)


def check_subnet(
    subnet: str,
    *,
    fixed: Sequence[Any],
    docker_pools: Sequence[str] | None,
    docker_networks: Sequence[Any],
    host_routes: Sequence[str],
    customer_lans: Sequence[str],
    host_addresses: Sequence[str] = (),
) -> list[str]:
    """One problem per overlap, naming it. ``docker_pools=None``: daemon.json has none, so
    Docker's built-in pools apply. ``fixed`` and ``docker_networks`` items are a CIDR or a
    ``(name, cidr)`` pair."""
    net = _net(subnet)
    problems: list[str] = []
    for where, cidr in _overlaps(net, fixed):
        problems.append(f"fixed:{where}:{cidr}" if where else f"fixed:{cidr}")
    if docker_pools is None:
        for _, cidr in _overlaps(net, DOCKER_BUILTIN_POOLS):
            problems.append(f"docker_pool:{cidr} (Docker's built-in pools: pin the pools, the image does)")
    else:
        for _, cidr in _overlaps(net, docker_pools):
            problems.append(f"docker_pool:{cidr}")
    for name, cidr in _overlaps(net, docker_networks):
        problems.append(f"docker_network:{name}:{cidr}" if name else f"docker_network:{cidr}")
    for _, cidr in _overlaps(net, host_routes):
        problems.append(f"host_route:{cidr}")
    for _, cidr in _overlaps(net, host_addresses):
        problems.append(f"host_address:{cidr}")
    for _, cidr in _overlaps(net, customer_lans):
        problems.append(f"customer_lan:{cidr}")
    return problems


# ---------- live inputs (host and Docker) ----------


def _run_json(argv: list[str]) -> Any:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=LIVE_TIMEOUT_SEC, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"{' '.join(argv[:3])} failed: {proc.stderr.strip()[:200]}")
    return json.loads(proc.stdout or "null")


def live_host_routes() -> list[str]:
    out = []
    for r in _run_json(["ip", "-j", "-4", "route", "show", "table", "all"]) or []:
        dst = r.get("dst") if isinstance(r, dict) else None
        if not dst or dst == "default" or r.get("dev") == EGRESS_BRIDGE or r.get("type") in ("local", "broadcast"):
            continue
        out.append(dst if "/" in dst else f"{dst}/32")
    return out


def live_host_addresses() -> list[str]:
    out = []
    for link in _run_json(["ip", "-j", "-4", "addr", "show"]) or []:
        if not isinstance(link, dict) or link.get("ifname") == EGRESS_BRIDGE:
            continue
        for a in link.get("addr_info") or []:
            if a.get("local") and a.get("prefixlen") is not None:
                out.append(f"{a['local']}/{a['prefixlen']}")
    return out


def live_docker_networks() -> list[tuple[str, str]]:
    ids = subprocess.run(
        ["docker", "network", "ls", "-q"], capture_output=True, text=True, timeout=LIVE_TIMEOUT_SEC, check=False
    )
    if ids.returncode != 0:
        raise RuntimeError(f"docker network ls failed: {ids.stderr.strip()[:200]}")
    names = ids.stdout.split()
    if not names:
        return []
    out = []
    for n in _run_json(["docker", "network", "inspect", *names]) or []:
        if (n.get("Options") or {}).get("com.docker.network.bridge.name") == EGRESS_BRIDGE:
            continue  # our own network is not an overlap
        for cfg in (n.get("IPAM") or {}).get("Config") or []:
            if cfg.get("Subnet") and ":" not in cfg["Subnet"]:
                out.append((str(n.get("Name") or n.get("Id")), cfg["Subnet"]))
    return out


_FIXED_TEST_ENV_HELPER = Path("/opt/amastan/scripts/productization/amastan-test-env.sh")


def _test_gated_path(var: str, fixed: str) -> str:
    """Ruling W9-1 GATE-ROOT: a test path from the environment only under a valid disposable-VM
    marker, decided by the one switch every test-gated name uses (amastan-test-env.sh
    ``amastan_test_env_overrides_active``), taken from the fixed install root, else from this
    tree. Otherwise the fixed path; an ignored value is named on stderr."""
    val = os.environ.get(var, "")
    if not val or val == fixed:
        return fixed
    for helper in (_FIXED_TEST_ENV_HELPER, Path(__file__).resolve().parents[1] / "productization" / "amastan-test-env.sh"):
        if not helper.is_file():
            continue
        try:
            rc = subprocess.run(
                ["/bin/bash", "-c", 'source "$1" && amastan_test_env_overrides_active', "bash", str(helper)],
                env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=10, check=False,
            ).returncode
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"check_mgmt_egress_subnet: marker check failed ({exc}): test paths off", file=sys.stderr)
            rc = 1
        if rc == 0:
            return val
        break
    print(f"check_mgmt_egress_subnet: {var} from the environment ignored (no disposable-VM marker): using {fixed}",
          file=sys.stderr)
    return fixed


def live_docker_pools(path: str) -> list[str] | None:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8") or "{}")
    except FileNotFoundError:
        return None
    pools = data.get("default-address-pools") if isinstance(data, dict) else None
    if not pools:
        return None
    return [str(_net(p["base"])) for p in pools]


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--subnet", default=os.environ.get(EGRESS_SUBNET_VAR) or DEFAULT_SUBNET)
    ap.add_argument("--customer-lans", default=os.environ.get("SWG_CUSTOMER_LANS", ""))
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="also the host's routes/addresses and Docker's networks")
    mode.add_argument("--no-live", action="store_true", help="read neither the host nor Docker (pinned pools)")
    ap.add_argument("--skip-pools", action="store_true", help="leave out Docker's address pools (after boot)")
    ap.add_argument("--first", action="store_true", help="print only the first problem on stdout")
    ap.add_argument("--container-ranges", action="store_true",
                    help="print the container ranges the egress bridge must never reach, one per line")
    args = ap.parse_args(argv)
    root = Path(args.root)
    if args.container_ranges:
        try:
            print("\n".join(container_ranges(root, args.subnet)))
        except (OSError, ValueError) as exc:
            print(f"check_failed:{type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        return 0
    try:
        lans = [x.strip() for x in args.customer_lans.split(",") if x.strip()]
        fixed = [(where, cidr) for where, nets in fixed_subnets_from_repo(root).items() for cidr in nets]
        if args.skip_pools:
            pools: list[str] | None = []
        elif args.live:
            pools = live_docker_pools(_test_gated_path("AMASTAN_DOCKER_DAEMON_JSON", "/etc/docker/daemon.json"))
        else:
            pools = pinned_docker_pools(root)
        routes: list[str] = []
        addresses: list[str] = []
        networks: list[tuple[str, str]] = []
        if args.live:
            routes, addresses, networks = live_host_routes(), live_host_addresses(), live_docker_networks()
        problems = check_subnet(
            args.subnet, fixed=fixed, docker_pools=pools, docker_networks=networks, host_routes=routes,
            customer_lans=lans, host_addresses=addresses,
        )  # fmt: skip
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired, KeyError, TypeError) as exc:
        print(f"check_failed:{type(exc).__name__}: {exc}", file=sys.stderr)
        if args.first:
            print("check_failed")
        return 2
    for p in problems:
        print(f"mgmt egress subnet {args.subnet} overlaps {p}", file=sys.stderr)
    if problems:
        if args.first:
            print(problems[0])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
