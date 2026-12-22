"""FOUNDER RULING AI-LITE-MEM-LIMIT ("Raise to 2 GiB"): the Community AI service (ai-lite, compose
service "triton" in compose/layout/lite.yml) gets 2048m. Five real-image passes at 1536m peaked at
1361-1477 MiB (W6F AI-WEIGHTS R3b/R3c, docs in the team report). The published minimum box sizes still
give one secure-browser session, on the reserves generated from the render with the new limit.
"""

from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.skip("docker CLI required for compose config", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import build_compose_test_env, merged_pack_config, render_goblin_fixture_dir  # noqa: E402
from gateway_reserve_gen import generate_pack_details, load_committed_gateway_reserve  # noqa: E402
from pack_memory_budget import load_gateway_reserve_mib, sessions_table  # noqa: E402

AI_LITE_MIB = 2048


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    return build_compose_test_env(fixture_dir=render_goblin_fixture_dir())


def _sku(name: str) -> dict[str, str]:
    out = {}
    for line in (ROOT / "config/sku" / name).read_text(encoding="utf-8").splitlines():
        k, sep, v = line.strip().partition("=")
        if sep:
            out[k] = v.strip().strip("'\"")
    return out


def test_the_lite_layout_gives_ai_lite_2048m() -> None:
    text = (ROOT / "compose/layout/lite.yml").read_text(encoding="utf-8")
    triton = re.search(r"^  triton:\n(.*?)(?=^  \S)", text, re.S | re.M)
    assert triton, "compose/layout/lite.yml has no triton service"
    limits = re.findall(r"^    mem_limit: (.+)$", triton.group(1), re.M)
    assert limits == ["${SWG_TRITON_MEM_LIMIT:-2048m}"], limits


@pytest.mark.parametrize("name", ["community.env", "community-standard.env"])
def test_the_community_sku_files_give_ai_lite_2048m(name: str) -> None:
    assert _sku(name).get("SWG_TRITON_MEM_LIMIT") == "2048m", name


def test_the_community_render_gives_ai_lite_2048m(env: dict[str, str]) -> None:
    svc = merged_pack_config("community", env)["services"]["triton"]
    assert int(svc["mem_limit"]) == AI_LITE_MIB * 1024 * 1024, svc.get("mem_limit")


@pytest.mark.parametrize("sso", ["0", "1"])
def test_the_committed_community_reserve_counts_ai_lite_at_2048(env: dict[str, str], sso: str) -> None:
    reserve, rows = generate_pack_details("community", dict(env, SWG_SSO_ENABLED=sso))
    assert ("triton", AI_LITE_MIB) in rows, rows
    state = "sso_on" if sso == "1" else "sso_off"
    assert load_committed_gateway_reserve()["community"][state] == reserve, "regenerate gateway-reserve.json"


@pytest.mark.parametrize(
    "pack, sso_on, ram_gib",
    [("lite", False, 12), ("lite", True, 12), ("community", False, 16), ("community", True, 18)],
    ids=["lite-12-sso-off", "lite-12-sso-on", "community-16-sso-off", "community-18-sso-on"],
)
def test_the_published_minimums_still_give_one_session(pack: str, sso_on: bool, ram_gib: int) -> None:
    reserve = load_gateway_reserve_mib(pack, sso_enabled=sso_on)
    [(_ram, seats)] = sessions_table(pack, (ram_gib,), gateway_reserve_mib=reserve)
    assert seats >= 1, (pack, sso_on, ram_gib, reserve)
