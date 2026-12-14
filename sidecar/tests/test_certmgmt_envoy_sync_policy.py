"""Envoy public copy must not break CA confirm when server leaf files are absent."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from certmgmt.crypto import generate_ca_pem  # noqa: E402


def test_confirm_ca_rotation_without_server_leaf_succeeds(tmp_path: Path, caplog) -> None:
    active_pem, active_key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(active_pem)
    ca_key.write_text(active_key)

    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "Promoted CA", "country": "US", "key_size": 2048},
    )
    with caplog.at_level(logging.ERROR, logger="certmgmt.ca_lifecycle"):
        confirmed = ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    assert confirmed["status"] == "activated"
    envoy_ca = tmp_path / "envoy" / "ca.crt"
    assert envoy_ca.is_file()
    assert fingerprint_sha256(load_pem_cert(envoy_ca)) == confirmed["fingerprint_sha256"]
    assert any("server.key" in r.message for r in caplog.records)


def test_sync_envoy_strict_raises_when_incomplete(tmp_path: Path) -> None:
    ca_pem, ca_key_pem = generate_ca_pem(valid_days=90)
    (tmp_path / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (tmp_path / "ca.key").write_text(ca_key_pem, encoding="utf-8")
    try:
        ca_lifecycle.sync_envoy_certs_copy(certs_dir=tmp_path, strict=True)
    except FileNotFoundError as exc:
        assert "server.key" in str(exc)
    else:
        raise AssertionError("strict sync should require server leaf files")


def test_sync_envoy_best_effort_copies_available_only(tmp_path: Path, caplog) -> None:
    ca_pem, _ = generate_ca_pem(valid_days=90)
    (tmp_path / "ca.crt").write_text(ca_pem, encoding="utf-8")
    with caplog.at_level(logging.ERROR, logger="certmgmt.ca_lifecycle"):
        result = ca_lifecycle.sync_envoy_certs_copy(certs_dir=tmp_path, strict=False)
    assert result["synced"] == ["ca.crt"]
    assert "server.crt" in result["missing"]
    assert (tmp_path / "envoy" / "ca.crt").is_file()