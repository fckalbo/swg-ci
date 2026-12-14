"""Static fixtures: buyer-gated prevent/USB/classify holds stay off in lab compose."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LAB = ROOT / "docker-compose.lab-appliance.yml"

HELD = (
    "DLP_BODY_PREVENT_EXT_PROC",
    "DLP_ENDPOINT_KERNEL_USB",
    "DLP_ENGINE_CLASSIFY",
)


def test_lab_compose_pins_buyer_gates_to_zero() -> None:
    text = LAB.read_text(encoding="utf-8")
    for var in HELD:
        assert re.search(rf"{var}\s*=\s*0\b", text), f"{var} must be pinned =0 in lab overlay"


def test_config_defaults_do_not_flip_prevent_holds() -> None:
    cfg = (ROOT / "sidecar" / "app" / "config.py").read_text(encoding="utf-8")
    for var in HELD:
        # getenv / env_bool defaults near the symbol should not default-on
        for m in re.finditer(rf"{var}.{{0,160}}", cfg):
            snip = m.group(0)
            assert not re.search(r"default\s*=\s*True", snip), snip
