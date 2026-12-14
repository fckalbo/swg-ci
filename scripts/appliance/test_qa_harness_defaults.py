"""CR-405/406/401/418: QA harness defaults must not disrupt live HA."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_tier_b_and_destructive_default_off() -> None:
    text = (ROOT / "scripts/appliance/run-lab-qa-manifest.sh").read_text(encoding="utf-8")
    assert 'RUN_TIER_B:-0' in text or 'RUN_TIER_B:-"0"' in text
    assert 'TIERB_RUN_DESTRUCTIVE:-0' in text
    assert 'RUN_TIER_B:-1' not in text
    assert 'TIERB_RUN_DESTRUCTIVE:-1' not in text


def test_verify_stack_never_runs_full_sidecar_suite() -> None:
    text = (ROOT / "scripts/ops/verify-stack.sh").read_text(encoding="utf-8")
    assert "python -m pytest sidecar/tests" not in text
    assert "REFUSE" in text or "run-*-unit.sh" in text


def test_root_winvm_proxy_default_is_not_retired_11() -> None:
    text = (ROOT / "verify-winvm-proxy.sh").read_text(encoding="utf-8")
    assert "192.168.122.11" not in text.split("WINVM01_IP")[1][:80]
    assert "192.168.122.21" in text


def test_phase6b_stays_opt_in_with_banner() -> None:
    chaos = ROOT / "scripts/ops/verify-redis-failure-under-write.sh"
    if chaos.is_file():
        text = chaos.read_text(encoding="utf-8")
        assert "RUN_PHASE6B" in text
        assert "do not recreate Redis" in text.lower() or "DANGER" in text or "destructive" in text.lower()
