"""W6F AI-WEIGHTS R3: the ai-lite container healthcheck the appliance really runs (merged render).

ai-lite scores once per model at start; /v2/health/ready is 503 while the page model cannot score.
compose/layout/lite.yml gates the container on live + the URL model only, so a page model that cannot
score fails closed on the grey band instead of keeping the gateway down at boot. Community composes
compose/packs/community-pack.yml after lite.yml, and that file put /v2/health/ready back. This checks
the final healthcheck of the argv Setup and the image export use (scripts/release/lib-community-compose.sh),
rendered by docker compose with stub secrets in a temporary project (as the other layout tests).
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.skip("docker CLI required for compose config", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import build_compose_test_env, merged_pack_config, render_goblin_fixture_dir  # noqa: E402

LIVE = "http://localhost:8000/v2/health/live"
EDGE = "http://localhost:8000/v2/models/edge_ai/ready"


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    return build_compose_test_env(fixture_dir=render_goblin_fixture_dir())


def _healthcheck(cfg: dict) -> str:
    return " ".join(str(part) for part in cfg["services"]["triton"]["healthcheck"]["test"])


def test_community_gates_ai_lite_on_live_and_the_url_model_only(env: dict[str, str]) -> None:
    cfg = merged_pack_config("community", env)
    assert "triton" in cfg["services"], "Community runs ai-lite as the triton service"
    test = _healthcheck(cfg)
    assert LIVE in test and EDGE in test, test
    assert "/v2/health/ready" not in test, f"the merged Community healthcheck gates on every model: {test}"
    assert "heavy_ai" not in test, test


def test_community_ai_lite_keeps_the_malloc_arena_cap(env: dict[str, str]) -> None:
    """W6F AI-WEIGHTS R3b: MALLOC_ARENA_MAX=2 from lite.yml survives the merged Community render."""
    raw = merged_pack_config("community", env)["services"]["triton"].get("environment") or {}
    got = raw if isinstance(raw, dict) else dict(str(i).split("=", 1) for i in raw if "=" in str(i))
    assert str(got.get("MALLOC_ARENA_MAX")) == "2", got


def test_the_lite_pack_does_not_gate_on_the_page_model_either(env: dict[str, str]) -> None:
    """Lite turns the AI off; if it still renders the triton service, the same gate applies."""
    cfg = merged_pack_config("lite", env)
    if "triton" not in cfg["services"]:
        return
    test = _healthcheck(cfg)
    assert "/v2/health/ready" not in test and "heavy_ai" not in test, test
