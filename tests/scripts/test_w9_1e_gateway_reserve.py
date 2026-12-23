"""W9-1 R3 item 3 (design §12.1/§12.6): the siem-exporter is counted in the gateway reserve.

The exporter is a resident service with ``mem_limit`` 192m on every pack. The committed
config/packs/gateway-reserve.json must include it (test_gateway_reserve_json.py checks the
whole number against the generator; this pins the exporter's own row). Docker renders the
compose files; without it this fails rather than skips (a check that cannot verify must fail).
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

EXPORTER_MIB = 192


@pytest.fixture(scope="module")
def pack_states() -> dict:
    assert shutil.which("docker"), "docker is required to render the packs"
    from compose_config_test import build_compose_test_env, render_goblin_fixture_dir
    from gateway_reserve_gen import PACKS, generate_pack_states

    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    return {pack: generate_pack_states(pack, env) for pack in PACKS}


def test_the_exporter_is_counted_at_192_mib_in_every_pack_and_sso_state(pack_states) -> None:
    from gateway_reserve_gen import load_committed_gateway_reserve

    committed = load_committed_gateway_reserve()
    for pack, states in pack_states.items():
        for state, (reserve, rows) in states.items():
            mib = dict(rows)
            assert mib.get("siem-exporter") == EXPORTER_MIB, (pack, state, mib.get("siem-exporter"))
            assert committed[pack][state] == reserve, (pack, state, committed[pack][state], reserve)
