"""certs/envoy must be a real directory; writers must not follow symlinks."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

import pytest

from certmgmt import ca_lifecycle, crypto  # noqa: E402
from certmgmt.envoy_public import EnvoyDirectoryError, prepare_envoy_directory, prune_envoy_directory  # noqa: E402


def _seed_certs(tmp: Path) -> None:
    ca_pem, ca_key = crypto.generate_ca_pem(valid_days=90)
    (tmp / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (tmp / "ca.key").write_text(ca_key, encoding="utf-8")
    chain, skey = crypto.issue_leaf_pem("swg.local", tmp / "ca.crt", tmp / "ca.key", validity_days=30)
    (tmp / "server.crt").write_text(chain, encoding="utf-8")
    (tmp / "server.key").write_text(skey, encoding="utf-8")
    os.chmod(tmp / "server.key", 0o640)


def test_refuse_envoy_symlink_to_outside_victim(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    victim = tmp_path / "victim"
    victim.mkdir()
    marker = victim / "keep-me.txt"
    marker.write_text("untouched", encoding="utf-8")
    os.symlink(victim, tmp_path / "envoy")
    with pytest.raises(EnvoyDirectoryError, match="symlink"):
        prepare_envoy_directory(tmp_path)
    assert marker.read_text(encoding="utf-8") == "untouched"
    assert list(victim.iterdir()) == [marker]


def test_refuse_envoy_symlink_to_dot(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    os.symlink(".", tmp_path / "envoy")
    with pytest.raises(EnvoyDirectoryError, match="symlink"):
        prepare_envoy_directory(tmp_path)
    ca_key = tmp_path / "ca.key"
    with pytest.raises(EnvoyDirectoryError, match="symlink"):
        ca_lifecycle.sync_envoy_certs_copy(certs_dir=tmp_path, strict=True)
    assert ca_key.is_file()


def test_prune_unlinks_inner_symlink_not_target_ca_key(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    envoy = tmp_path / "envoy"
    envoy.mkdir()
    leak = envoy / "leak.key"
    os.symlink(tmp_path / "ca.key", leak)
    ca_before = (tmp_path / "ca.key").read_text(encoding="utf-8")
    prune_envoy_directory(envoy, ca_key=tmp_path / "ca.key", certs_dir=tmp_path)
    assert not leak.exists()
    assert (tmp_path / "ca.key").read_text(encoding="utf-8") == ca_before


def test_sync_respects_envoy_symlink_guard(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "note").write_text("safe", encoding="utf-8")
    os.symlink(victim, tmp_path / "envoy")
    with pytest.raises(EnvoyDirectoryError):
        ca_lifecycle.sync_envoy_certs_copy(certs_dir=tmp_path, strict=True)
    assert (victim / "note").read_text(encoding="utf-8") == "safe"


def test_prep_envoy_certs_shell_rejects_empty_root() -> None:
    lib = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    script = f"""
set -euo pipefail
die() {{ echo "$*"; exit 1; }}
log() {{ :; }}
export ROOT=""
source {lib}
prep_envoy_certs
"""
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd=ROOT)
    assert proc.returncode != 0
    assert "ROOT unset" in proc.stdout + proc.stderr