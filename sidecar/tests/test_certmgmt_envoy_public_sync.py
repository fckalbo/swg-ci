"""Envoy public cert copy: only server leaf + ca.crt (never ca.key)."""

from __future__ import annotations

from pathlib import Path

from scripts.runtime.certmgmt import ca_lifecycle, crypto


def test_sync_envoy_certs_copy_has_no_ca_key(tmp_path: Path) -> None:
    ca_cert, ca_key = tmp_path / "ca.crt", tmp_path / "ca.key"
    cert_pem, key_pem = crypto.generate_ca_pem(valid_days=90)
    ca_cert.write_text(cert_pem, encoding="utf-8")
    ca_key.write_text(key_pem, encoding="utf-8")
    chain, srv_key = crypto.issue_leaf_pem("swg.local", ca_cert, ca_key, validity_days=30)
    (tmp_path / "server.crt").write_text(chain, encoding="utf-8")
    (tmp_path / "server.key").write_text(srv_key, encoding="utf-8")

    ca_lifecycle.sync_envoy_certs_copy(certs_dir=ca_cert.parent, strict=True)

    envoy = tmp_path / "envoy"
    for name in ("ca.crt", "server.crt", "server.key"):
        p = envoy / name
        assert p.is_file() and not p.is_dir(), name
        assert p.stat().st_size > 0
    assert not (envoy / "ca.key").exists()