"""Committed gateway-reserve.json must match the compose-derived generator: two numbers per
pack, one from a render without the `sso` profile and one from a render with it."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.exit("docker required for gateway-reserve drift test", returncode=2)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

import gateway_reserve_gen  # noqa: E402
from gateway_reserve_gen import (  # noqa: E402
    PACKS,
    SSO_SERVICES,
    generate_pack_states,
    generate_reserves,
    load_committed_gateway_reserve,
)

STATES = {"sso_off", "sso_on"}


@pytest.fixture(scope="module")
def pack_states() -> dict[str, dict]:
    """Both real renders of both packs: {pack: {state: (reserve, [(service, MiB)])}}."""
    from compose_config_test import build_compose_test_env, render_goblin_fixture_dir

    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    return {pack: generate_pack_states(pack, env) for pack in PACKS}


def test_gateway_reserve_json_matches_generator() -> None:
    """Both committed numbers of both packs are what the renders give today."""
    committed = load_committed_gateway_reserve()
    generated = generate_reserves()
    assert set(committed) == set(PACKS)
    for pack in PACKS:
        assert set(committed[pack]) == STATES, (pack, committed[pack])
        for state in sorted(STATES):
            assert committed[pack][state] == generated[pack][state], (
                f"drift: {pack} {state} committed={committed[pack][state]} generated={generated[pack][state]}"
            )


def test_the_two_numbers_differ_by_the_keycloak_services_and_nothing_else(pack_states) -> None:
    """sso_off comes from a render with no Keycloak service, sso_on from one with all three,
    and the difference is exactly their memory limits (Keycloak >= 768 MiB, its database
    >= 512 MiB)."""
    committed = load_committed_gateway_reserve()
    for pack in PACKS:
        off_gw, off_rows = pack_states[pack]["sso_off"]
        on_gw, on_rows = pack_states[pack]["sso_on"]
        off, on = dict(off_rows), dict(on_rows)
        assert not set(off) & SSO_SERVICES, (pack, "Keycloak counted with SSO off")
        assert set(on) - set(off) == SSO_SERVICES, (pack, sorted(set(on) - set(off)))
        assert {name: on[name] for name in off} == off, (pack, "a limit changes with the switch")
        assert on["keycloak"] >= 768 and on["keycloak-db"] >= 512, (pack, on["keycloak"], on["keycloak-db"])
        assert on_gw - off_gw == sum(on[name] for name in SSO_SERVICES), pack
        assert committed[pack]["sso_on"] - committed[pack]["sso_off"] == on_gw - off_gw, pack


@pytest.mark.parametrize("state", sorted(STATES))
@pytest.mark.parametrize("pack", PACKS)
def test_check_fails_when_either_number_drifts(pack: str, state: str, pack_states, monkeypatch, capsys) -> None:
    """`--check` compares both numbers of both packs: one MiB off in any of the four fails.
    (The renders are the module's; what is under test is what --check compares.)"""
    generated = {p: {s: gw for s, (gw, _) in states.items()} for p, states in pack_states.items()}
    monkeypatch.setattr(gateway_reserve_gen, "print_reserve_breakdown", lambda p, env: dict(generated[p]))
    monkeypatch.setattr(sys, "argv", ["gateway_reserve_gen.py", "--check"])

    monkeypatch.setattr(gateway_reserve_gen, "load_committed_gateway_reserve", lambda: generated)
    assert gateway_reserve_gen.main() == 0

    drifted = {p: dict(v) for p, v in generated.items()}
    drifted[pack][state] += 1
    monkeypatch.setattr(gateway_reserve_gen, "load_committed_gateway_reserve", lambda: drifted)
    assert gateway_reserve_gen.main() == 1
    assert f"{pack} {state}: committed={drifted[pack][state]} generated={generated[pack][state]}" in capsys.readouterr().err


def test_write_produces_the_committed_file(pack_states, tmp_path) -> None:
    """`--write` of today's renders gives the committed bytes (so --write and --check agree)."""
    generated = {p: {s: gw for s, (gw, _) in states.items()} for p, states in pack_states.items()}
    out = tmp_path / "gateway-reserve.json"
    gateway_reserve_gen.write_gateway_reserve_json(generated, path=out)
    assert out.read_text(encoding="utf-8") == gateway_reserve_gen.GATEWAY_RESERVE_JSON.read_text(encoding="utf-8")
    assert load_committed_gateway_reserve(out) == generated


def test_the_one_number_form_is_refused(tmp_path) -> None:
    """A file of an earlier release (one number per pack) does not say whether Keycloak was
    counted: the loader refuses it instead of guessing, and so does a file where sso_on is
    the smaller number."""
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"lite": 6400, "community": 11072}), encoding="utf-8")
    with pytest.raises(ValueError, match="two-number form"):
        load_committed_gateway_reserve(old)
    swapped = tmp_path / "swapped.json"
    swapped.write_text(json.dumps({"lite": {"sso_off": 7000, "sso_on": 6000}}), encoding="utf-8")
    with pytest.raises(ValueError, match="smaller"):
        load_committed_gateway_reserve(swapped)
