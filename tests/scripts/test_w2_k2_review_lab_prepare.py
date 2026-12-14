"""P1-3: HA lab deploy prepares ownership/secrets like stack-prepare before up."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_lab_deploy_calls_stack_prepare_or_equivalent():
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    assert (
        "amastan_stack_prepare" in text
        or "lib-stack-prepare.sh" in text
        or "prep_write_service_secrets" in text
    ), "lab HA deploy must run stack-prepare (or the same ownership/secrets steps) before up"


def test_ensure_cert_rotator_token_writes_secrets_file():
    text = (ROOT / "scripts/ops/ensure-cert-rotator-token.sh").read_text(encoding="utf-8")
    assert "secrets/cert-rotator.env" in text, (
        "ensure-cert-rotator-token must write the file the rotator env_file mounts"
    )
