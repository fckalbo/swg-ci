"""W3-K F-140: the bash secrets writer refuses a symlinked secrets/ directory."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"


def test_prep_write_service_secrets_refuses_symlinked_secrets_dir(tmp_path: Path) -> None:
    root = tmp_path / "install"
    root.mkdir()
    (root / ".env").write_text(
        "CERT_ROTATOR_API_TOKEN='fixture-rotator-token'\n"
        "AUDIT_CHAIN_SIGNING_KEY='fixture-audit-key=='\n"
        "AI_DRILL_KEY='fixture-drill-key'\n"
        "MONGODB_ROOT_PASSWORD='fixture-mongo-pw/+/='\n"
        "MONGODB_ROOT_USER='fixture_admin'\n",
        encoding="utf-8",
    )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, root / "secrets")

    proc = subprocess.run(
        [
            "bash",
            "-c",
            'set -euo pipefail; ROOT=$1; log() { :; }; die() { echo "die: $*" >&2; exit 1; }; '
            'source "$2"; prep_write_service_secrets',
            "bash",
            str(root),
            str(LIB),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode != 0, "symlinked secrets/ must be refused"
    err = (proc.stderr or "") + (proc.stdout or "")
    assert "symlink" in err.lower() or "symbolic link" in err.lower(), err
    # Nothing written through the link.
    assert list(elsewhere.iterdir()) == []
