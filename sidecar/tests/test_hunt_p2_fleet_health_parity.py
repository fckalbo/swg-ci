"""AG-07 on the server-paged Computers list (C-06 / AG-06 merge), parity with the console.

The console pages on the server since C-06, so the tiles, the health filter and the problems-first
order come from ``sidecar/app/pilot/fleet_health.py``. It must apply the same AG-07 rules as the
console's ``admin-ui/src/features/computers/lib/fleetHealth.js``:

- needs agent update, refusing orders and ``no_gateway`` are their own states;
- a refused network order is not a proven proxy change (not "off the path");
- the ack's refused list also carries the Linux pack's system codes (``<area>:unsupported_*``,
  ``<area>:error_*``): those are not refusals; every other code, known or not, is;
- ``agentRefusing`` is a health filter, a tile count with samples, and sorts above "on the path".

Both sides read ``tests/fixtures/fleet-health/parity.json`` (the vitest twin is
``admin-ui/src/features/computers/lib/fleetHealthParity.test.js``), so a row chip in the console
and a tile count on the server cannot disagree.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from sidecar.app.auth import Identity
from sidecar.app.pilot import fleet_health
from sidecar.tests.test_hunt_p2_console import _install_fleet

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "fleet-health" / "parity.json").read_text(
        encoding="utf-8"
    )
)
FLEET = FIXTURE["fleet"]
NOW = datetime.fromisoformat(FLEET["now"]).timestamp()
ROWS: list[dict[str, Any]] = FLEET["rows"]
ADMIN = Identity(tenant_id="global", user_id="karim", claims={}, roles=["admin"])


# --------------------------------------------------------------------------- refused code classes


def test_fixture_has_every_class_and_the_go_agent_codes() -> None:
    assert {c["class"] for c in FIXTURE["codes"]} == {"unsupported", "error", "refusal"}
    assert len(FIXTURE["codes"]) > 50


@pytest.mark.parametrize("case", FIXTURE["codes"], ids=lambda c: json.dumps(c["code"]))
def test_refused_code_class_matches_the_console(case: dict[str, str]) -> None:
    code = case["code"]
    assert fleet_health.refused_code_class(code) == case["class"]
    expected = [code] if case["class"] == "refusal" else []
    assert fleet_health.refused_orders({"refused": [code]}) == expected


def test_unknown_codes_stay_refusing() -> None:
    row = {"refused": ["dlp_print:quarantine_full"], "proxy_ok": True, "last_heartbeat": FLEET["now"]}
    assert fleet_health.is_agent_refusing(row) is True
    assert fleet_health.path_status(row, NOW) == "refusingOrders"


# --------------------------------------------------------------------------- AG-07 states


def _by_host(host: str) -> dict[str, Any]:
    return next(r for r in ROWS if r["hostname"] == host)


def test_needs_agent_update_is_its_own_state() -> None:
    assert fleet_health.path_status(_by_host("PC-OLD-AGENT"), NOW) == "needsAgentUpdate"


def test_refusing_orders_is_its_own_state() -> None:
    assert fleet_health.path_status(_by_host("PC-BAD-PKG"), NOW) == "refusingOrders"


def test_no_gateway_is_off_the_path_even_with_proxy_ok() -> None:
    row = _by_host("PC-NO-GATEWAY")
    assert row["proxy_ok"] is True
    assert fleet_health.is_off_path(row) is True


def test_a_refused_network_order_is_not_off_the_path() -> None:
    row = _by_host("PC-PIN-LOST")
    assert row["proxy_ok"] is False and row["bypass_alert"] is True
    assert fleet_health.is_off_path(row) is False
    assert fleet_health.path_status(row, NOW) == "needsAgentUpdate"


def test_system_codes_alone_do_not_make_a_pc_refusing() -> None:
    row = _by_host("LNX-WAYLAND")
    assert fleet_health.refused_orders(row) == []
    assert fleet_health.is_agent_refusing(row) is False
    assert fleet_health.path_status(row, NOW) == "onPath"


def test_a_mixed_row_is_refusing_and_lists_only_the_genuine_code() -> None:
    row = _by_host("LNX-MIXED")
    assert fleet_health.refused_orders(row) == ["ca:bad_signature"]
    assert fleet_health.path_status(row, NOW) == "refusingOrders"


# --------------------------------------------------------------------------- mixed fleet parity


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["hostname"])
def test_server_path_status_matches_the_console_chip(row: dict[str, Any]) -> None:
    assert fleet_health.path_status(row, NOW) == row["expected_path_status"]


def test_server_tiles_agree_with_the_console_chips_on_a_mixed_fleet() -> None:
    """Row chips (console pathStatus, same fixture) and tile counts (server) give the same answers."""
    health = fleet_health.health_counts(ROWS, NOW)
    samples = health.pop("samples")
    assert health == FLEET["counts"]
    assert samples == FLEET["samples"]
    # Every chip the console shows is counted in the matching server tile, and nothing else is.
    by_chip: dict[str, list[str]] = {}
    for r in ROWS:
        by_chip.setdefault(r["expected_path_status"], []).append(r["hostname"])
    for key in ("offPath", "controlUnreachable", "silent"):
        assert [r["hostname"] for r in ROWS if fleet_health.matches_health(r, key, NOW)] == by_chip.get(key, [])
    refusing_chips = by_chip.get("needsAgentUpdate", []) + by_chip.get("refusingOrders", [])
    refusing_tile = [r["hostname"] for r in ROWS if fleet_health.matches_health(r, "agentRefusing", NOW)]
    assert set(refusing_chips) <= set(refusing_tile)
    assert refusing_tile == FLEET["agentRefusing"]


def test_server_problems_first_order_matches_the_console() -> None:
    ordered = sorted(ROWS, key=lambda r: fleet_health.problems_first_key(r, NOW))
    assert [r["hostname"] for r in ordered] == FLEET["problems_first"]


def test_agent_refusing_is_a_health_filter() -> None:
    assert "agentRefusing" in fleet_health.HEALTH_FILTERS


# --------------------------------------------------------------------------- GET /admin/endpoints


def _docs() -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)

    def doc(i: int, host: str, telemetry: dict[str, Any], **extra: Any) -> dict[str, Any]:
        return {
            "device_id": f"dev-{i:02d}",
            "hostname": host,
            "tenant_id": "global",
            "status": "active",
            "last_heartbeat": now - timedelta(minutes=i),
            "telemetry": {"proxy_ok": True, "ca_ok": True, **telemetry},
            "desired_state_ack": {"proxy_ok": True},
            **extra,
        }

    return [
        doc(1, "PC-ON", {}),
        doc(2, "PC-BAD-PKG", {"refused": ["software:chrome:bad_signature"]}),
        doc(3, "PC-OLD-AGENT", {"needs_agent_update": True}),
        doc(4, "LNX-WAYLAND", {"refused": ["dlp_clipboard:unsupported_wayland", "dlp_print:error_cups_unreachable"]}),
        doc(5, "PC-NO-GATEWAY", {}, desired_proxy_mode="none"),
    ]


async def _list(**kw: Any) -> dict[str, Any]:
    from sidecar.app.pilot import admin_routes

    args: dict[str, Any] = {
        "skip": 0,
        "limit": 100,
        "status": "live",
        "q": "",
        "health": "",
        "order": "heartbeat",
        "principal": ADMIN,
    }
    args.update(kw)
    return await admin_routes.list_endpoints(**args)


@pytest.mark.asyncio
async def test_endpoints_count_filter_and_chip_agent_refusing(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fleet(monkeypatch, _docs())
    body = await _list()
    status = {r["hostname"]: r["path_status"] for r in body["items"]}
    assert status == {
        "PC-ON": "onPath",
        "PC-BAD-PKG": "refusingOrders",
        "PC-OLD-AGENT": "needsAgentUpdate",
        "LNX-WAYLAND": "onPath",
        "PC-NO-GATEWAY": "offPath",
    }
    assert body["health"]["agentRefusing"] == 2
    assert body["health"]["samples"]["agentRefusing"] == ["PC-BAD-PKG", "PC-OLD-AGENT"]
    assert body["health"]["offPath"] == 1

    refusing = await _list(health="agentRefusing")
    assert [r["hostname"] for r in refusing["items"]] == ["PC-BAD-PKG", "PC-OLD-AGENT"]
    assert refusing["total"] == 2

    first = await _list(order="problems")
    assert [r["hostname"] for r in first["items"]][:3] == ["PC-NO-GATEWAY", "PC-BAD-PKG", "PC-OLD-AGENT"]


@pytest.mark.asyncio
async def test_endpoints_still_refuse_an_unknown_health_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fleet(monkeypatch, _docs())
    with pytest.raises(HTTPException) as exc:
        await _list(health="refusing")
    assert exc.value.status_code == 400
