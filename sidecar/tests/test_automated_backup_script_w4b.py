"""W4-B: run-automated-backup.sh dry-run refuses when API URL/token is missing."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "appliance" / "run-automated-backup.sh"


def test_automated_backup_dry_run_refuses_without_api_url(tmp_path: Path, monkeypatch) -> None:
    env = os.environ.copy()
    env.pop("SIDECAR_URL", None)
    env.pop("BACKUP_SIDECAR_URL", None)
    env["SWG_PROJECT_DIR"] = str(ROOT)
    env["BACKUP_OFFSITE_DIR"] = str(tmp_path / "offsite")
    # Explicit empty forces the refuse path (default 127.0.0.1 would hide the gap).
    env["SIDECAR_URL"] = ""
    env["AMASTAN_ADMIN_TOKEN"] = "unit-test-token-not-a-secret-for-prod"
    proc = subprocess.run(
        ["bash", str(SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        timeout=30,
    )
    assert proc.returncode != 0, proc.stdout + proc.stderr
    combined = (proc.stdout + proc.stderr).lower()
    assert "silent" not in combined or "refuse" in combined or "missing" in combined
    assert "sidecar" in combined or "url" in combined or "api" in combined
    assert list(tmp_path.iterdir()) == [] or not any(tmp_path.rglob("*.json.gz"))


def test_automated_backup_dry_run_refuses_without_token(tmp_path: Path) -> None:
    env = os.environ.copy()
    env["SWG_PROJECT_DIR"] = str(ROOT)
    env["BACKUP_OFFSITE_DIR"] = str(tmp_path / "offsite")
    env["SIDECAR_URL"] = "http://127.0.0.1:8010"
    env.pop("AMASTAN_ADMIN_TOKEN", None)
    env.pop("SWG_ADMIN_TOKEN", None)
    env["BACKUP_TOKEN_FILE"] = str(tmp_path / "missing-token")
    # Prevent minting via generate_jwt.py in dry-run when token is required up front.
    env["BACKUP_REQUIRE_TOKEN"] = "1"
    proc = subprocess.run(
        ["bash", str(SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        timeout=30,
    )
    assert proc.returncode != 0, proc.stdout + proc.stderr
    combined = (proc.stdout + proc.stderr).lower()
    assert "token" in combined or "missing" in combined or "refuse" in combined
    assert "skip" not in combined or "refuse" in combined
