"""certs/envoy/ must contain only the three public Envoy files."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

import pytest

from certmgmt import ca_lifecycle, crypto  # noqa: E402
from certmgmt.envoy_public import ENVOY_ALLOWLIST, prepare_envoy_directory, prune_envoy_directory  # noqa: E402


def _seed_certs(tmp: Path) -> None:
    ca_pem, ca_key = crypto.generate_ca_pem(valid_days=90)
    (tmp / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (tmp / "ca.key").write_text(ca_key, encoding="utf-8")
    chain, skey = crypto.issue_leaf_pem("swg.local", tmp / "ca.crt", tmp / "ca.key", validity_days=30)
    (tmp / "server.crt").write_text(chain, encoding="utf-8")
    (tmp / "server.key").write_text(skey, encoding="utf-8")
    os.chmod(tmp / "server.key", 0o640)


def test_prune_removes_stray_ca_key_symlink_and_junk(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    envoy = tmp_path / "envoy"
    envoy.mkdir()
    (envoy / "ca.key").write_text((tmp_path / "ca.key").read_text(), encoding="utf-8")
    (envoy / "notes.txt").write_text("nope", encoding="utf-8")
    os.symlink(tmp_path / "ca.key", envoy / "leak.key")
    prune_envoy_directory(envoy, ca_key=tmp_path / "ca.key")
    remaining = {p.name for p in envoy.iterdir()}
    assert remaining <= ENVOY_ALLOWLIST
    assert "ca.key" not in remaining
    assert "notes.txt" not in remaining
    assert "leak.key" not in remaining


def test_sync_envoy_leaves_only_allowlist(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    envoy = tmp_path / "envoy"
    envoy.mkdir()
    (envoy / "ca.key").write_bytes(b"PRIVATE")
    (envoy / "extra.pem").write_text("x", encoding="utf-8")
    ca_lifecycle.sync_envoy_certs_copy(certs_dir=tmp_path, strict=True)
    names = {p.name for p in envoy.iterdir()}
    assert names == ENVOY_ALLOWLIST


def test_envoy_server_key_mode_matches_live_not_world_readable(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    live_mode = (tmp_path / "server.key").stat().st_mode & 0o777
    assert live_mode & 0o007 == 0, "fixture leaf key must not be world-accessible"
    ca_lifecycle.sync_envoy_certs_copy(certs_dir=tmp_path, strict=True)
    copy_mode = (tmp_path / "envoy" / "server.key").stat().st_mode & 0o777
    assert copy_mode == live_mode
    assert copy_mode & 0o004 == 0


def test_prepare_envoy_directory_matches_allowlist(tmp_path: Path) -> None:
    _seed_certs(tmp_path)
    envoy = tmp_path / "envoy"
    envoy.mkdir()
    (envoy / "ca.key").write_text("bad", encoding="utf-8")
    prepare_envoy_directory(tmp_path)
    assert {p.name for p in envoy.iterdir()} == ENVOY_ALLOWLIST