"""PR1 honesty: clamav must not publish :3310; SCAN_FAIL_MODE must not default to block."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_LAB = _ROOT / "docker-compose.lab-appliance.yml"


def test_clamav_compose_omits_host_port_publish() -> None:
    text = _LAB.read_text(encoding="utf-8")
    assert re.search(r"(?m)^  clamav:\s*$", text), "clamav service missing from lab-appliance compose"
    # Isolate clamav service block until next top-level service
    m = re.search(r"(?ms)^  clamav:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    assert m, "could not parse clamav service block"
    # Ignore comment lines that may sit between clamav and the next service.
    block = "\n".join(
        ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )
    assert "ports:" not in block, "clamav must not publish ports (no host :3310)"
    assert "0.0.0.0" not in block
    assert "3310:" not in block  # host publish form HOST:3310:3310


def test_lab_appliance_scan_fail_mode_not_block() -> None:
    text = _LAB.read_text(encoding="utf-8")
    assert "SCAN_FAIL_MODE=block" not in text
    assert "SCAN_FAIL_MODE=detect_only" in text


def test_config_default_scan_fail_mode_not_block() -> None:
    from sidecar.app import config

    assert config.SCAN_FAIL_MODE != "block"
