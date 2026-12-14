"""Appliance RBI session cap — product ceiling and licence min term."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "goblin"))

from max_sessions import appliance_cap_from_host_ram_gb, effective_max_sessions  # noqa: E402


def test_licence_cap_is_another_min_term() -> None:
    gw = 7166
    assert (
        effective_max_sessions(
            configured=10,
            licence_cap=4,
            mem_total_mib=64 * 1024,
            gateway_reserve_mib=gw,
            appliance=True,
        )
        == 4
    )


def test_product_ceiling_ten() -> None:
    gw = 10000
    assert (
        effective_max_sessions(
            configured=10,
            licence_cap=None,
            mem_total_mib=128 * 1024,
            gateway_reserve_mib=gw,
            appliance=True,
        )
        == 10
    )


def test_appliance_cap_legacy_helper_uses_default_reserve() -> None:
    """appliance_cap_from_host_ram_gb keeps default 12 GiB reserve for non-pack callers."""
    assert appliance_cap_from_host_ram_gb(64, licence_cap=None) == 10


def test_community_12gib_ram_zero_seats() -> None:
    from max_sessions import render_appliance_max_sessions

    mem_mib = 12 * 1024
    gw = 9984
    assert render_appliance_max_sessions(licence_cap=10, mem_total_mib=mem_mib, gateway_reserve_mib=gw) == 0


def test_community_36gib_ten_seats() -> None:
    from max_sessions import render_appliance_max_sessions

    mem_mib = int(36.6 * 1024)
    gw = 9984
    assert render_appliance_max_sessions(licence_cap=10, mem_total_mib=mem_mib, gateway_reserve_mib=gw) == 10