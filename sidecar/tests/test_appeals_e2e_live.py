"""Live-stack appeal E2E (optional).

Run only when the HA Compose stack is up and reachable:

    RUN_APPEAL_E2E=1 pytest sidecar/tests/test_appeals_e2e_live.py -v

This executes ``scripts/test-appeal-e2e.sh`` (block page → gateway /appeal → admin list).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_E2E_SCRIPT = _REPO_ROOT / "scripts" / "test-appeal-e2e.sh"


@pytest.mark.integration
def test_appeal_e2e_live_stack() -> None:
    """Block → appeal form → admin pending queue through HAProxy and Envoy."""
    if os.getenv("RUN_APPEAL_E2E") != "1":
        pytest.skip("Set RUN_APPEAL_E2E=1 with HA stack running (see scripts/test-appeal-e2e.sh)")

    if not _E2E_SCRIPT.is_file():
        pytest.fail(f"Missing script: {_E2E_SCRIPT}")

    env = os.environ.copy()
    env.setdefault("GATEWAY_URL", "http://127.0.0.1")
    env.setdefault("SIDECAR_URL", "http://127.0.0.1:8010")

    proc = subprocess.run(
        ["bash", str(_E2E_SCRIPT)],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
    assert proc.returncode == 0, "test-appeal-e2e.sh failed (see stdout/stderr above)"
    assert "All appeal E2E checks passed" in proc.stdout
