"""Guard: every API path the console names is a route the sidecar really mounts, at the gate it cites.

Read from the app's own route table (``sidecar.app.main.app``), never from a hand list:
- role views: each measured tile in ``admin-ui/src/features/role-views/catalog.js`` (``api.route`` /
  ``api.gate``);
- dashboard registry: every widget and health item with a ``route`` in
  ``sidecar/app/dashboard/registry.py`` (offered or not; the gate-by-gate check of offered entries is
  ``test_w8c_dashboard_registry.py``).
A query string in a cited route (``?status=open``) is not part of the path. ``session`` means a
signed-in admin session with no role stricter than ``console``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from sidecar.app.dashboard import registry as reg
from sidecar.tests.test_w8c_dashboard_registry import _chart_gate, app_routes  # noqa: F401 (fixture)

REPO = Path(__file__).resolve().parents[2]
CATALOG = REPO / "admin-ui" / "src" / "features" / "role-views" / "catalog.js"

_TILE = re.compile(
    r"id:\s*'(?P<id>[a-zA-Z]+\.[a-zA-Z]+)',\s*href:\s*'[^']*',\s*api:\s*\{(?P<api>.*?)\}",
    re.S,
)


def _role_view_tiles() -> list[dict[str, str]]:
    text = CATALOG.read_text(encoding="utf-8")
    out = []
    for m in _TILE.finditer(text):
        api = m.group("api")
        route = re.search(r"route:\s*'([^']+)'", api)
        gate = re.search(r"gate:\s*'([^']+)'", api)
        assert route and gate, m.group("id")
        out.append({"id": m.group("id"), "route": route.group(1), "gate": gate.group(1)})
    return out


TILES = _role_view_tiles()


def test_catalog_parse_found_every_measured_tile() -> None:
    # 49 tiles, of which the measured ones carry an api block; the parse must not silently miss any.
    text = CATALOG.read_text(encoding="utf-8")
    assert len(TILES) == text.count("api: {") and len(TILES) >= 25


def _check(app_routes, ident: str, route: str, gate: str) -> None:
    method, raw = route.split(" ", 1)
    path = raw.split("?", 1)[0]
    chart_gate = _chart_gate(path)
    if chart_gate is not None:
        got = app_routes.get((method, "/api/dashboard/trends/{chart}"))
        assert got is not None, ident
        assert chart_gate == gate, (ident, chart_gate)
        return
    got = app_routes.get((method, path))
    assert got is not None, f"{ident}: {method} {path} is not a mounted route of the sidecar"
    if gate == "session":
        assert got["session"] and got["role"] <= {"console"}, (ident, got)
    else:
        assert got["role"] == {gate}, f"{ident}: cites gate {gate!r}, the route requires {sorted(got['role'])}"


@pytest.mark.parametrize("tile", TILES, ids=lambda t: t["id"])
def test_role_view_tile_path_is_mounted_at_its_gate(app_routes, tile: dict[str, str]) -> None:
    _check(app_routes, tile["id"], tile["route"], tile["gate"])


def _registry_entries() -> list[dict[str, Any]]:
    return [i for i in reg.WIDGETS + reg.HEALTH_ITEMS if i.get("route")]


@pytest.mark.parametrize("item", _registry_entries(), ids=lambda i: i["id"])
def test_registry_path_is_mounted_at_its_gate(app_routes, item: dict[str, Any]) -> None:
    _check(app_routes, item["id"], item["route"], item["gate"])


# W8C-4 round 4 (review P3): role-view tiles carried by a measured dashboard widget read that widget's
# route at that widget's gate on /views too (they were "not measured" there). Literal list, not derived.
CARRIED_NOW_MEASURED = {
    "soc.riskyPeople": "top.users",
    "systems.cpuRamDisk": "system.resources",
    "technician.agent": "gauge.fleet",
    "technician.appeals": "appeals.pending",
}


@pytest.mark.parametrize("tile_id", sorted(CARRIED_NOW_MEASURED))
def test_carried_tile_reads_its_widget_route_at_the_widget_gate(app_routes, tile_id: str) -> None:
    tile = next((t for t in TILES if t["id"] == tile_id), None)
    assert tile is not None, f"{tile_id} has no api block in catalog.js (still not measured on /views)"
    widget = reg.widget(CARRIED_NOW_MEASURED[tile_id])
    assert not widget.get("notMeasured")
    assert (tile["route"], tile["gate"]) == (widget["route"], widget["gate"])
    _check(app_routes, tile_id, tile["route"], tile["gate"])
