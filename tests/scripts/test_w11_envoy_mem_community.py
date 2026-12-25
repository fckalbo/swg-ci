"""FINDING W11-ENVOY-MEM-VS-BUNDLE (P2; RULINGS (CTO) W11-ENVOY-MEM-VS-BUNDLE DESIGN, option 1, 25 Dec):
envoy-a on the Community pack gets a memory limit sized to the Wasm policy-bundle clamp.

Each of envoy-a's 6 roots holds the policy bundle. The lab1 measurement (team report
w11-envoy-mem-measure, 25 Dec) put envoy-a's peak at a 10.45 MB bundle (P_a(t104)) at 485.5 MiB; with the
x1.3 headroom that is 631.1 MiB, rounded up to a 64 MiB step: 640 MiB, which is also the CTO ceiling (the
one-session Goblin promise at 16 GiB with SSO off).

Pinned here:

* ``compose/packs/community-pack.yml`` sets envoy-a's limit as a literal. The update bundle ships that file
  (``scripts/release/build-update-bundle.sh``, UPDATE_CONFIG_PATHS) but not ``config/sku/*.env``, so a box
  that updates keeps 512m in its stack .env, and an interpolated ``${SWG_ENVOY_MEM_LIMIT:-...}`` would render
  that 512m. A render with a stale 512m in the environment must still give the pack's limit.
* The Community render (the appliance argv) gives envoy-a at least 640 MiB. The pack file, both Community SKU
  files, the Community row of ``config/packs/memory-limits.json`` and the generated reserve's envoy-a row
  carry the same number.
* The Lite rows are unchanged (FINDING W11-ENVOY-MEM-LITE: Lite has the same exposure and stays frozen).

The one-session promise itself stays in ``tests/productization/image/test_pack_memory_budget.sh``; the
committed reserve against the renders stays in ``tests/scripts/test_gateway_reserve_json.py``.
Docker renders the compose files; without it this fails rather than skips (a check that cannot verify
must fail).
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

# FINDING W11-ENVOY-MEM-VS-BUNDLE: the floor the measurement set. The CTO may rule a higher value up to the
# ceiling; a lower one needs a new measurement, so this is ">=", not "==".
COMMUNITY_ENVOY_FLOOR_MIB = 640
ENVOY_KEY = "SWG_ENVOY_MEM_LIMIT"
COMMUNITY_SKU_FILES = ("community.env", "community-standard.env")
# FINDING W11-ENVOY-MEM-LITE (frozen): the Lite values as they are at the base of this fix.
LITE_ENVOY_ROW = {"idle_mib": 374, "peak_mib": 381, "limit": "512m", "source": "attempt14-peak-381.4-of-512"}
LITE_SKU_FILES = ("community-lite.env", "sku-25.env")
LITE_ENVOY_MIB = 512
LITE_LAYOUT_ENVOY_LINE = "mem_limit: ${SWG_ENVOY_MEM_LIMIT:-512m}"
LITE_RESERVE = {"sso_off": 6656, "sso_on": 7936}


def _mib(raw: object) -> int:
    from pack_gateway_reserve import parse_mem_limit_mib

    mib = parse_mem_limit_mib(raw)
    assert mib > 0, f"cannot read the memory limit {raw!r}"
    return mib


def _sku(name: str) -> dict[str, str]:
    out = {}
    for line in (ROOT / "config/sku" / name).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip().strip("'\"")
    return out


class _ComposeLoader(yaml.SafeLoader):
    """Compose YAML with its own tags (!override, !reset) read as plain values."""


def _compose_tag(loader: yaml.Loader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _compose_tag)


def _pack_file_envoy_limit() -> object:
    doc = yaml.load((ROOT / "compose/packs/community-pack.yml").read_text(encoding="utf-8"), Loader=_ComposeLoader)
    return ((doc.get("services") or {}).get("envoy-a") or {}).get("mem_limit")


def _memory_table() -> dict:
    return json.loads((ROOT / "config/packs/memory-limits.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def env(tmp_path_factory) -> dict[str, str]:
    assert shutil.which("docker"), "docker is required to render the packs"
    from compose_config_test import build_compose_test_env, render_goblin_fixture_dir

    return build_compose_test_env(fixture_dir=render_goblin_fixture_dir(tmp_path_factory.mktemp("goblin-fixture")))


def _render(pack: str, env: dict[str, str], **override: str) -> dict:
    """The appliance render of ``pack`` with the pack's SKU limits, then ``override`` on top (what a stack
    .env that disagrees with the SKU file gives compose)."""
    from compose_config_test import (
        appliance_pack_argv,
        compose_argv_with_env_file,
        pack_sku_mem_limits,
        run_compose_config,
    )

    child = {**env, **pack_sku_mem_limits(pack), **override}
    return run_compose_config(compose_argv_with_env_file(appliance_pack_argv(pack, child)), child)


def _render_envoy_mib(pack: str, env: dict[str, str], **override: str) -> int:
    svc = (_render(pack, env, **override).get("services") or {}).get("envoy-a")
    assert svc is not None, f"the {pack} render has no envoy-a"
    return _mib(svc.get("mem_limit"))


# --- Community: the new limit ------------------------------------------------------------------------


def test_the_community_pack_file_gives_envoy_a_a_literal_limit() -> None:
    """A literal, not an interpolation: an updated box's stack .env still says 512m (no SKU file in the
    update), and ``${SWG_ENVOY_MEM_LIMIT:-...}`` would render that."""
    raw = _pack_file_envoy_limit()
    assert raw is not None, "compose/packs/community-pack.yml sets no mem_limit for envoy-a"
    assert isinstance(raw, str) and "$" not in raw, f"envoy-a mem_limit must be a literal, got {raw!r}"
    assert _mib(raw) >= COMMUNITY_ENVOY_FLOOR_MIB, raw


def test_the_community_pack_file_is_in_the_update_set() -> None:
    """The pack file is how the limit reaches a box that updates."""
    text = (ROOT / "scripts/release/build-update-bundle.sh").read_text(encoding="utf-8")
    body = text.split("UPDATE_CONFIG_PATHS=(", 1)[1].split("\n)", 1)[0]
    assert "  compose/packs/community-pack.yml\n" in body + "\n", "community-pack.yml left the update set"


def test_the_community_render_gives_envoy_a_at_least_the_measured_need(env) -> None:
    got = _render_envoy_mib("community", env)
    assert got >= COMMUNITY_ENVOY_FLOOR_MIB, f"Community envoy-a renders {got} MiB, need >= {COMMUNITY_ENVOY_FLOOR_MIB}"


def test_an_updated_box_with_512m_in_its_stack_env_still_gets_the_pack_limit(env) -> None:
    got = _render_envoy_mib("community", env, **{ENVOY_KEY: "512m"})
    assert got == _mib(_pack_file_envoy_limit()), f"a stale {ENVOY_KEY}=512m renders envoy-a at {got} MiB"
    assert got >= COMMUNITY_ENVOY_FLOOR_MIB, got


def test_both_community_sku_files_give_envoy_the_same_limit_at_least_the_floor() -> None:
    values = {name: _sku(name).get(ENVOY_KEY) for name in COMMUNITY_SKU_FILES}
    assert all(values.values()), f"{ENVOY_KEY} missing: {values}"
    assert len(set(values.values())) == 1, f"the Community SKU files disagree: {values}"
    assert _mib(values["community.env"]) >= COMMUNITY_ENVOY_FLOOR_MIB, values


def test_the_community_table_row_names_the_finding_and_holds_the_headroom() -> None:
    table = _memory_table()
    row = table["community"]["envoy-a"]
    limit = _mib(row["limit"])
    assert limit >= COMMUNITY_ENVOY_FLOOR_MIB, row
    assert "W11-ENVOY-MEM-VS-BUNDLE" in row["source"], row["source"]
    assert row["peak_mib"] * float(table["headroom_factor"]) <= limit, (row, "limit below peak x headroom")


def test_every_community_source_of_the_limit_says_the_same_number(env) -> None:
    """Pack file, both SKU files, the table row, the render and the reserve's own envoy-a row."""
    from gateway_reserve_gen import generate_pack_details

    _reserve, rows = generate_pack_details("community", dict(env, SWG_SSO_ENABLED="0"))
    numbers = {
        "compose/packs/community-pack.yml": _mib(_pack_file_envoy_limit()),
        **{f"config/sku/{name}": _mib(_sku(name)[ENVOY_KEY]) for name in COMMUNITY_SKU_FILES},
        "config/packs/memory-limits.json community": _mib(_memory_table()["community"]["envoy-a"]["limit"]),
        "the Community render": _render_envoy_mib("community", env),
        "the reserve's envoy-a row": dict(rows).get("envoy-a"),
    }
    assert len(set(numbers.values())) == 1, numbers
    assert numbers["the Community render"] >= COMMUNITY_ENVOY_FLOOR_MIB, numbers


# --- Lite: frozen (FINDING W11-ENVOY-MEM-LITE) -------------------------------------------------------


def test_the_lite_table_row_is_unchanged() -> None:
    assert _memory_table()["lite"]["envoy-a"] == LITE_ENVOY_ROW


@pytest.mark.parametrize("name", LITE_SKU_FILES)
def test_the_lite_sku_files_keep_512m(name: str) -> None:
    assert _sku(name).get(ENVOY_KEY) == f"{LITE_ENVOY_MIB}m", name


def test_the_lite_layout_keeps_its_512m_default() -> None:
    text = (ROOT / "compose/layout/lite.yml").read_text(encoding="utf-8")
    blocks = re.findall(r"^  envoy-a:\n(.*?)(?=^  \S|\Z)", text, re.S | re.M)
    assert len(blocks) == 1, f"compose/layout/lite.yml has {len(blocks)} envoy-a services"
    assert re.findall(r"^    (mem_limit: .+)$", blocks[0], re.M) == [LITE_LAYOUT_ENVOY_LINE]


def test_the_lite_reserve_entry_is_unchanged() -> None:
    raw = json.loads((ROOT / "config/packs/gateway-reserve.json").read_text(encoding="utf-8"))
    assert raw["lite"] == LITE_RESERVE


def test_the_lite_render_keeps_envoy_a_at_512m(env) -> None:
    assert _render_envoy_mib("lite", env) == LITE_ENVOY_MIB
