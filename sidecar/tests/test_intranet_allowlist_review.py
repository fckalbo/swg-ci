"""W2-N review round: stricter allowlist rules and appliance /32 holes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sidecar.app import proxy_dest_guard as g


def test_appliance_addresses_stay_denied_inside_allowed_hole() -> None:
    guard = {
        "intranet_allowlist": ["172.20.5.0/24"],
        "appliance_addresses": ["172.20.5.10", "172.20.5.11"],
    }
    prefixes = {f"{a}/{p}" for a, p in g.resolved_deny_prefixes(guard)}
    assert "172.20.5.10/32" in prefixes
    assert "172.20.5.11/32" in prefixes
    nft = g.nft_fixed_deny_cidrs(guard)
    assert "172.20.5.10/32" in nft
    assert "172.20.5.11/32" in nft
    assert "172.20.5.0/24" not in nft
    assert not any(c == "172.16.0.0/12" for c in nft)


def test_whole_172_16_slash_12_refused() -> None:
    with pytest.raises(g.ProxyDestGuardError):
        g.validate_intranet_cidr("172.16.0.0/12")


def test_broader_than_slash_16_refused() -> None:
    with pytest.raises(g.ProxyDestGuardError):
        g.validate_intranet_cidr("172.20.0.0/15")


def test_10_x_has_no_effect_message() -> None:
    with pytest.raises(g.ProxyDestGuardError, match="has no effect"):
        g.validate_intranet_cidr("10.1.0.0/24")


def test_at_most_32_entries() -> None:
    cidrs = [f"172.20.{i}.0/24" for i in range(33)]
    with pytest.raises(g.ProxyDestGuardError, match="32"):
        g.validate_intranet_allowlist(cidrs, source="test")


def test_host_in_172_16_omitted_from_appliance_list_without_hole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_text(
        "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=172.20.5.10\nSWG_DATA_IP=172.20.5.11\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(g, "discover_docker_subnets", lambda: [])
    guard = g.build_guard(
        tmp_path,
        environ={},  # the plane addresses come from this test's .env, never from the machine's environment
        host_addresses=["172.20.5.12"],
        docker_gateway_addresses=[],
        docker_subnets=[],
    )
    assert "172.20.5.12" not in guard["appliance_addresses"]
    assert guard["appliance_addresses"] == ["172.20.5.10", "172.20.5.11"]


def test_host_and_gateway_in_hole_are_explicit_slash_32(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dyn = tmp_path / "config" / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "intranet-allowlist.json").write_text(json.dumps({"cidrs": ["172.20.5.0/24"]}), encoding="utf-8")
    (tmp_path / ".env").write_text(
        "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=172.20.5.10\nSWG_DATA_IP=172.20.5.11\n",
        encoding="utf-8",
    )
    guard = g.build_guard(
        tmp_path,
        host_addresses=["172.20.5.10", "172.20.5.11", "172.20.5.12"],
        docker_gateway_addresses=["172.20.5.1"],
        docker_subnets=[],
    )
    assert "172.20.5.12" in guard["appliance_addresses"]
    assert "172.20.5.1" in guard["appliance_addresses"]


def test_allowlist_accepts_hole_containing_plane_addresses() -> None:
    cidrs = g.validate_intranet_allowlist(
        ["172.20.5.0/24"],
        source="test",
        docker_subnets=[],
    )
    assert cidrs == ["172.20.5.0/24"]
    still = g.appliance_addresses_still_denied(cidrs, ["172.20.5.10", "172.20.5.11"])
    assert still == {"172.20.5.0/24": ["172.20.5.10", "172.20.5.11"]}
    guard = {
        "intranet_allowlist": cidrs,
        "appliance_addresses": ["172.20.5.10", "172.20.5.11"],
        "resolvers": [{"address": "10.9.8.7", "port": 53}],
        "resolver_source": "test",
    }
    prefixes = {f"{a}/{p}" for a, p in g.resolved_deny_prefixes(guard)}
    assert "172.20.5.10/32" in prefixes
    assert "172.20.5.11/32" in prefixes
    assert "172.20.5.20/32" not in prefixes


def test_sixteen_slash_16_refused_union_covers_whole_12() -> None:
    cidrs = [f"172.{16 + i}.0.0/16" for i in range(16)]
    with pytest.raises(g.ProxyDestGuardError, match="/14"):
        g.validate_intranet_allowlist(cidrs, source="test", docker_subnets=[])


def test_four_separate_slash_16_accepted() -> None:
    cidrs = [f"172.{16 + 4 * i}.0.0/16" for i in range(4)]
    out = g.validate_intranet_allowlist(cidrs, source="test", docker_subnets=[])
    assert out == cidrs


def test_two_adjacent_slash_16_refused_merges_to_15() -> None:
    with pytest.raises(g.ProxyDestGuardError, match=r"172\.16\.0\.0/16.*172\.17\.0\.0/16"):
        g.validate_intranet_allowlist(
            ["172.16.0.0/16", "172.17.0.0/16"],
            source="test",
            docker_subnets=[],
        )


def test_thirty_two_scattered_slash_24_accepted() -> None:
    cidrs = [f"172.20.{i}.0/24" for i in range(32)]
    out = g.validate_intranet_allowlist(cidrs, source="test", docker_subnets=[])
    assert len(out) == 32


def test_docker_discovery_failure_leaves_full_deny(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dyn = tmp_path / "config" / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "intranet-allowlist.json").write_text(json.dumps({"cidrs": ["172.18.0.0/16"]}), encoding="utf-8")
    (tmp_path / ".env").write_text(
        "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=172.20.5.10\nSWG_DATA_IP=172.20.5.11\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(g, "query_docker_subnets", lambda: ("unavailable", [], "docker not on PATH"))
    guard = g.build_guard(
        tmp_path,
        host_addresses=["172.20.5.10", "172.20.5.11"],
        docker_gateway_addresses=[],
        docker_subnets=("unavailable", [], "docker not on PATH"),
    )
    assert guard["intranet_allowlist"] == []
    assert "172.18.0.0/16" not in g.egress_nft_ipv4_marker(guard)
    assert any(ip == "172.16.0.0" and pl == 12 for ip, pl in g.resolved_deny_prefixes(guard))


def test_docker_discovery_ok_applies_non_overlapping_hole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dyn = tmp_path / "config" / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "intranet-allowlist.json").write_text(json.dumps({"cidrs": ["172.20.5.0/24"]}), encoding="utf-8")
    (tmp_path / ".env").write_text(
        "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=172.20.5.10\nSWG_DATA_IP=172.20.5.11\n",
        encoding="utf-8",
    )
    docker_net = g._ipv4_network("172.18.0.0/16", source="test")
    guard = g.build_guard(
        tmp_path,
        host_addresses=["172.20.5.10", "172.20.5.11"],
        docker_gateway_addresses=[],
        docker_subnets=("ok", [docker_net], ""),
    )
    assert guard["intranet_allowlist"] == ["172.20.5.0/24"]
    assert "172.20.5.0/24" not in g.egress_nft_ipv4_marker(guard)


def test_docker_subnet_hole_refused_so_container_reachability_not_widened() -> None:
    docker_net = g._ipv4_network("172.18.0.0/16", source="test")
    with pytest.raises(g.ProxyDestGuardError, match="Docker"):
        g.validate_intranet_allowlist(
            ["172.18.0.0/16"],
            source="test",
            docker_subnets=[docker_net],
        )


def test_172_21_still_denied_with_hole() -> None:
    guard = {
        "intranet_allowlist": ["172.20.5.0/24"],
        "appliance_addresses": ["10.0.2.15"],
        "resolvers": [{"address": "10.9.8.7", "port": 53}],
        "resolver_source": "test",
    }
    prefixes = {f"{a}/{p}" for a, p in g.resolved_deny_prefixes(guard)}
    assert any(p.startswith("172.21") or "/172.21" in p for p in prefixes)
    assert "172.20.5.0/24" not in prefixes