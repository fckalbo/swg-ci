"""P1-1: secrets/*.env must never be tracked; stack-prepare creates them (0600)."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_git_does_not_track_secrets_env_files():
    out = subprocess.check_output(
        ["git", "ls-files", "secrets"],
        cwd=ROOT,
        text=True,
    )
    tracked = [line.strip() for line in out.splitlines() if line.strip()]
    env_tracked = [p for p in tracked if p.endswith(".env")]
    assert env_tracked == [], f"tracked secret env files: {env_tracked}"


def test_secrets_env_files_are_gitignored():
    r = subprocess.run(
        ["git", "check-ignore", "-q", "secrets/sidecar.env"],
        cwd=ROOT,
    )
    assert r.returncode == 0, "secrets/sidecar.env must be ignored"
    r2 = subprocess.run(
        ["git", "check-ignore", "-q", "secrets/cert-rotator.env"],
        cwd=ROOT,
    )
    assert r2.returncode == 0
    r3 = subprocess.run(
        ["git", "check-ignore", "-q", "secrets/mongodb.env"],
        cwd=ROOT,
    )
    assert r3.returncode == 0


def test_stack_prepare_writes_secrets_files_mode_0600(tmp_path: Path, monkeypatch):
    """prep_write_service_secrets creates the three files at 0600 in a temp stack tree."""
    import importlib.util

    # Exercise the Python body by invoking prep via a minimal .env + sourced function.
    root = tmp_path / "opt" / "amastan"
    root.mkdir(parents=True)
    (root / ".env").write_text(
        "CERT_ROTATOR_API_TOKEN=" + ("c" * 40) + "\n"
        "AUDIT_CHAIN_SIGNING_KEY=" + ("a" * 40) + "\n"
        "AI_DRILL_KEY=" + ("0" * 64) + "\n"
        "MONGODB_ROOT_PASSWORD=mongo-secret\n"
        "MONGODB_ROOT_USER=swg_admin\n",
        encoding="utf-8",
    )
    os.chmod(root / ".env", 0o600)
    lib = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    script = tmp_path / "run.sh"
    script.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
ROOT={root}
STACK_PREP_PYTHON=python3
log() {{ :; }}
die() {{ echo "$*" >&2; exit 1; }}
# shellcheck source=/dev/null
source {lib}
prep_write_service_secrets
""",
        encoding="utf-8",
    )
    os.chmod(script, 0o755)
    subprocess.check_call(["bash", str(script)])
    for name in ("cert-rotator.env", "sidecar.env", "mongodb.env"):
        path = root / "secrets" / name
        assert path.is_file(), name
        mode = path.stat().st_mode & 0o777
        assert mode == 0o600, f"{name} mode {oct(mode)}"
        # Values must not appear in the process environment of this test runner beyond the file.
        body = path.read_text(encoding="utf-8")
        assert "=" in body


def test_the_stub_helper_never_touches_an_existing_secrets_file(tmp_path):
    """Re-review P1: the helper truncated live secrets files when a CI script ran in a real
    stack directory. It may only create a missing file."""
    import shutil
    import subprocess

    work = tmp_path / "stack"
    (work / "scripts/ci").mkdir(parents=True)
    shutil.copy(ROOT / "scripts/ci/ensure-compose-secret-stubs.sh", work / "scripts/ci/")
    (work / "secrets").mkdir()
    live = work / "secrets/cert-rotator.env"
    live.write_text("CERT_ROTATOR_API_TOKEN=live-value-0123456789\n", encoding="utf-8")
    live.chmod(0o600)
    before = (live.read_bytes(), live.stat().st_mtime_ns, live.stat().st_ino)

    subprocess.run(["bash", str(work / "scripts/ci/ensure-compose-secret-stubs.sh")], check=True, timeout=30)

    assert (live.read_bytes(), live.stat().st_mtime_ns, live.stat().st_ino) == before
    for name in ("sidecar.env", "mongodb.env"):
        stub = work / "secrets" / name
        assert stub.is_file() and stub.read_bytes() == b""
        assert stub.stat().st_mode & 0o777 == 0o600
    # A second run changes nothing either.
    subprocess.run(["bash", str(work / "scripts/ci/ensure-compose-secret-stubs.sh")], check=True, timeout=30)
    assert live.read_bytes() == before[0]
