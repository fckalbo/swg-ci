"""Free-pack gateway reserve: compose sum (CI/gen) or static JSON (appliance runtime)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pack_gateway_reserve import _service_mem_mib, gateway_reserve_mib, os_headroom_mib

ROOT = Path(__file__).resolve().parents[2]
GATEWAY_RESERVE_JSON = ROOT / "config/packs/gateway-reserve.json"
_GOBLIN_PREFIX = "goblin-"
# Fixture-only: never derived from compose during render-appliance-env.sh --fixture
FIXTURE_GATEWAY_RESERVE_MIB = 4096
# The two numbers of each pack in gateway-reserve.json (gateway_reserve_gen.py writes them).
RESERVE_SSO_OFF = "sso_off"
RESERVE_SSO_ON = "sso_on"


def _is_goblin_service(name: str) -> bool:
    return name.startswith(_GOBLIN_PREFIX)


def assert_free_pack_mem_limits(services: dict[str, Any], active_names: set[str]) -> None:
    missing: list[str] = []
    for name in sorted(active_names):
        spec = services.get(name) or {}
        if _service_mem_mib(spec) <= 0:
            missing.append(name)
    if missing:
        raise AssertionError(
            "every free-pack service must set mem_limit (or deploy.resources.limits.memory); "
            f"missing: {', '.join(missing)}"
        )


def is_one_shot_service(spec: dict[str, Any]) -> bool:
    """A one-shot init job: it says restart "no" explicitly (tests/scripts/test_pack_layouts.py
    makes every service name a policy), runs at stack start and exits, so it holds no memory
    while remote-browser sessions run. A service with no restart key is not treated as one."""
    return str((spec or {}).get("restart", "")).strip().lower() == "no"


def resident_non_goblin_services(services: dict[str, Any]) -> set[str]:
    """The services whose limits the gateway reserve counts: every non-Goblin service that
    stays running (one-shot init jobs excluded, see ``is_one_shot_service``)."""
    return {
        name
        for name, spec in services.items()
        if not _is_goblin_service(name) and not is_one_shot_service(spec or {})
    }


def compute_gateway_reserve_mib(merged: dict[str, Any]) -> int:
    """Sum the limits of the resident non-Goblin services in rendered compose + 1 GiB OS headroom.

    One-shot init jobs (restart "no", e.g. mongo-rs-init) are not counted: they exit at stack
    start (founder ruling 2026-12-18, proof35: the 16 GiB Community floor keeps 1 session)."""
    services = merged.get("services") or {}
    active = set(services.keys())
    assert_free_pack_mem_limits(services, active)
    return gateway_reserve_mib(
        services,
        resident_non_goblin_services(services),
        os_headroom_mib=os_headroom_mib(),
    )


def parse_gateway_reserve_entry(pack: str, entry: Any, *, source: Path = GATEWAY_RESERVE_JSON) -> dict[str, int]:
    """One pack of gateway-reserve.json: ``{"sso_off": MiB, "sso_on": MiB}``, both required.

    The one-number form of earlier releases is refused: it does not say whether Keycloak was
    counted, so no reader can tell whether it is enough.
    """
    if not isinstance(entry, dict):
        raise ValueError(
            f"pack {pack!r} in {source} is not in the two-number form (sso_off, sso_on) — "
            "run scripts/goblin/gateway_reserve_gen.py --write"
        )
    out: dict[str, int] = {}
    for state in (RESERVE_SSO_OFF, RESERVE_SSO_ON):
        value = entry.get(state)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"pack {pack!r} in {source}: {state} must be a positive number of MiB")
        out[state] = value
    if out[RESERVE_SSO_ON] < out[RESERVE_SSO_OFF]:
        raise ValueError(f"pack {pack!r} in {source}: sso_on is smaller than sso_off")
    return out


def load_gateway_reserve_mib(pack: str, *, sso_enabled: bool = True) -> int:
    """Appliance runtime: read committed JSON (no Docker).

    ``sso_enabled`` defaults to True, the larger reserve (Keycloak and its database counted):
    a caller gets the smaller one only by saying the switch is off. Never too little.
    """
    pack_id = (pack or "lite").strip().lower()
    if not GATEWAY_RESERVE_JSON.is_file():
        raise FileNotFoundError(
            f"missing {GATEWAY_RESERVE_JSON} — run scripts/goblin/gateway_reserve_gen.py --write"
        )
    data = json.loads(GATEWAY_RESERVE_JSON.read_text(encoding="utf-8"))
    if pack_id not in data:
        raise KeyError(f"pack {pack_id!r} not in {GATEWAY_RESERVE_JSON}")
    entry = parse_gateway_reserve_entry(pack_id, data[pack_id])
    return entry[RESERVE_SSO_ON if sso_enabled else RESERVE_SSO_OFF]


def sessions_table(
    pack: str,
    ram_sizes_gb: tuple[int, ...],
    *,
    licence_cap: int = 25,
    gateway_reserve_mib: int,
) -> list[tuple[int, int]]:
    from max_sessions import effective_max_sessions

    rows: list[tuple[int, int]] = []
    for ram_gb in ram_sizes_gb:
        seats = effective_max_sessions(
            configured=10,
            licence_cap=licence_cap,
            mem_total_mib=int(ram_gb) * 1024,
            gateway_reserve_mib=gateway_reserve_mib,
            appliance=True,
        )
        rows.append((ram_gb, seats))
    return rows