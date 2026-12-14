"""Appliance GOBLIN_MAX_SESSIONS arithmetic (mirrors third_party/goblin/control/appliance.py)."""

from __future__ import annotations

_APPLIANCE_PRODUCT_MAX = 10
_DEFAULT_GATEWAY_RESERVE_MIB = 12288
_DEFAULT_GOBLIN_RESERVE_MIB = 1024
_DEFAULT_FIREFOX_MIB = 2560


def effective_max_sessions(
    *,
    configured: int,
    product_max: int = _APPLIANCE_PRODUCT_MAX,
    licence_cap: int | None,
    mem_total_mib: int | None,
    gateway_reserve_mib: int = _DEFAULT_GATEWAY_RESERVE_MIB,
    goblin_reserve_mib: int = _DEFAULT_GOBLIN_RESERVE_MIB,
    per_session_mib: int = _DEFAULT_FIREFOX_MIB,
    appliance: bool = True,
) -> int:
    if appliance and mem_total_mib is None:
        return 0
    cfg_cap = min(int(product_max), int(configured))
    caps: list[int] = [cfg_cap]
    if licence_cap is not None and int(licence_cap) >= 0:
        caps.append(int(licence_cap))
    if mem_total_mib is not None:
        budget = int(mem_total_mib) - int(gateway_reserve_mib) - int(goblin_reserve_mib)
        if per_session_mib > 0:
            seats = budget // int(per_session_mib) if budget > 0 else 0
            caps.append(max(0, seats))
        elif appliance:
            caps.append(0)
    return max(0, min(caps))


def appliance_cap_from_host_ram_gb(
    ram_gb: int,
    *,
    licence_cap: int | None = None,
    configured: int = _APPLIANCE_PRODUCT_MAX,
) -> int:
    return effective_max_sessions(
        configured=configured,
        licence_cap=licence_cap,
        mem_total_mib=int(ram_gb) * 1024,
        appliance=True,
    )


def render_appliance_max_sessions(
    *,
    licence_cap: int | None,
    mem_total_mib: int | None,
    gateway_reserve_mib: int | None = None,
) -> int:
    """Seat count for appliance.env — never fabricates seats the host cannot run."""
    gw = gateway_reserve_mib if gateway_reserve_mib is not None else _DEFAULT_GATEWAY_RESERVE_MIB
    seats = effective_max_sessions(
        configured=_APPLIANCE_PRODUCT_MAX,
        licence_cap=licence_cap,
        mem_total_mib=mem_total_mib,
        gateway_reserve_mib=int(gw),
        appliance=True,
    )
    if seats >= 1:
        return seats
    if mem_total_mib is not None:
        budget = int(mem_total_mib) - int(gw) - _DEFAULT_GOBLIN_RESERVE_MIB
        if budget >= _DEFAULT_FIREFOX_MIB:
            return 1
    return 0