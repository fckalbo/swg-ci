"""W9-1e round 2: the management egress /28 never overlaps silently; a collision fails the start.

Design: docs/design/w9-1-siem-tls.md §12.5. Written before the checker: must fail on 6c46734a.
``scripts/integrations/check_mgmt_egress_subnet.py``:
- ``DEFAULT_SUBNET``; ``DOCKER_BUILTIN_POOLS``;
- ``fixed_subnets_from_repo(root) -> dict[str, list[str]]`` (where -> subnets; compose files and
  Goblin env defaults; the egress network itself excluded);
- ``pinned_docker_pools(root) -> list[str]`` (the pools the image writes, lib-provision.sh);
- ``check_subnet(subnet, *, fixed, docker_pools, docker_networks, host_routes, customer_lans) -> list[str]``
  (one problem per overlap, naming it; ``docker_pools=None`` means daemon.json has none: built-ins);
- ``main(argv) -> int``: 1 and the problems on stderr on any overlap, 0 when clear. ``--no-live`` uses
  the image's pinned pools and reads neither the host nor Docker (tests, image build).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "integrations" / "check_mgmt_egress_subnet.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_mgmt_egress_subnet", CHECKER)
    assert spec is not None and spec.loader is not None, CHECKER
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _repo_inputs(chk) -> dict:
    fixed = [n for nets in chk.fixed_subnets_from_repo(ROOT).values() for n in nets]
    return {"fixed": fixed, "docker_pools": chk.pinned_docker_pools(ROOT), "docker_networks": [], "host_routes": [],
            "customer_lans": []}


def test_the_fixed_list_is_read_from_the_repo() -> None:
    chk = _load_checker()
    found = {n for nets in chk.fixed_subnets_from_repo(ROOT).values() for n in nets}
    for want in ("10.213.80.0/24", "172.31.2.0/29", "172.31.3.0/29", "172.31.1.0/28", "172.30.0.0/24"):
        assert want in found, (want, sorted(found))
    assert chk.DEFAULT_SUBNET not in found, "the egress network itself is not a collision"


def test_the_default_subnet_is_clear_on_the_image() -> None:
    chk = _load_checker()
    assert chk.DEFAULT_SUBNET == "172.31.4.0/28"
    assert chk.check_subnet(chk.DEFAULT_SUBNET, **_repo_inputs(chk)) == []


@pytest.mark.parametrize(
    "subnet,named",
    [
        ("10.213.80.0/28", "10.213.80.0/24"),
        ("172.31.2.0/28", "172.31.2.0/29"),
        ("172.31.3.0/28", "172.31.3.0/29"),
        ("172.31.1.0/28", "172.31.1.0/28"),
        ("172.17.5.0/28", "172.17.0.0/16"),  # a pinned Docker pool
        ("172.31.200.0/28", "172.31.128.0/17"),
    ],
)
def test_an_overlap_with_the_stack_or_dockers_pools_is_named(subnet: str, named: str) -> None:
    chk = _load_checker()
    problems = chk.check_subnet(subnet, **_repo_inputs(chk))
    assert problems and any(named in p for p in problems), problems


def test_dockers_builtin_pools_are_checked_when_daemon_json_has_none() -> None:
    chk = _load_checker()
    inputs = {**_repo_inputs(chk), "docker_pools": None}
    problems = chk.check_subnet(chk.DEFAULT_SUBNET, **inputs)
    assert any("172.31.0.0/16" in p for p in problems), problems


def test_existing_docker_networks_host_routes_and_customer_lans_are_checked() -> None:
    chk = _load_checker()
    base = _repo_inputs(chk)
    assert chk.check_subnet(chk.DEFAULT_SUBNET, **{**base, "docker_networks": ["172.31.4.0/24"]})
    assert chk.check_subnet(chk.DEFAULT_SUBNET, **{**base, "host_routes": ["172.31.0.0/20"]})
    problems = chk.check_subnet(chk.DEFAULT_SUBNET, **{**base, "customer_lans": ["10.0.0.0/8", "172.31.4.0/26"]})
    assert any("customer" in p.lower() and "172.31.4.0/26" in p for p in problems), problems


def test_the_cli_fails_the_start_on_a_collision(capsys) -> None:
    chk = _load_checker()
    rc = chk.main(["--subnet", "10.213.80.0/28", "--no-live", "--customer-lans", ""])
    assert rc == 1
    assert "10.213.80.0/24" in capsys.readouterr().err
    assert chk.main(["--subnet", chk.DEFAULT_SUBNET, "--no-live", "--customer-lans", "172.31.4.0/28"]) == 1
    assert chk.main(["--subnet", chk.DEFAULT_SUBNET, "--no-live", "--customer-lans", ""]) == 0
