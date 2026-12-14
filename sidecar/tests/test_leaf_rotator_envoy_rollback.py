"""Leaf promote keeps certs/ and certs/envoy/ aligned; Envoy is not restarted (SDS)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import crypto, leaf_rotator  # noqa: E402


def _cfg(tmp: Path) -> dict:
    ca_pem, ca_key = crypto.generate_ca_pem(valid_days=90)
    ca_crt, ca_key_p = tmp / "ca.crt", tmp / "ca.key"
    ca_crt.write_text(ca_pem, encoding="utf-8")
    ca_key_p.write_text(ca_key, encoding="utf-8")
    chain, skey = crypto.issue_leaf_pem("swg.local", ca_crt, ca_key_p, validity_days=30)
    srv_crt, srv_key = tmp / "server.crt", tmp / "server.key"
    srv_crt.write_text(chain, encoding="utf-8")
    srv_key.write_text(skey, encoding="utf-8")
    os.chmod(srv_key, 0o640)
    return {
        "target_cert": srv_crt,
        "target_key": srv_key,
        "ca_cert": ca_crt,
        "ca_key": ca_key_p,
        "envoy_containers": ["envoy-a"],
        "health_timeout": 1,
        "health_poll": 0.01,
    }


def _envoy_leaf_fingerprint(certs_dir: Path) -> str:
    return (certs_dir / "envoy" / "server.crt").read_text(encoding="utf-8")[:80]


def _live_fingerprint(certs_dir: Path) -> str:
    return (certs_dir / "server.crt").read_text(encoding="utf-8")[:80]


def test_leaf_rotation_success_envoy_matches_live(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    live_before = _live_fingerprint(tmp_path)
    ok = leaf_rotator.run_leaf_rotation(cfg, None, {"validity_days": 31})
    assert ok is True
    assert _envoy_leaf_fingerprint(tmp_path) == _live_fingerprint(tmp_path)
    assert _live_fingerprint(tmp_path) != live_before
    # SDS description is static under config/; certs/envoy stays exactly three files.
    assert not (tmp_path / "envoy" / "leaf-sds.yaml").exists()
    envoy_names = sorted(p.name for p in (tmp_path / "envoy").iterdir() if p.is_file())
    assert envoy_names == ["ca.crt", "server.crt", "server.key"]
    assert (tmp_path / "server.key").stat().st_mode & 0o777 == 0o640


def test_leaf_rotation_does_not_call_docker_restart(tmp_path: Path, monkeypatch) -> None:
    cfg = _cfg(tmp_path)

    def _boom(*_a, **_k):
        raise AssertionError("Docker restart must not run after SDS")

    monkeypatch.setattr(leaf_rotator, "restart_and_wait", _boom)
    assert leaf_rotator.run_leaf_rotation(cfg, None, {"validity_days": 31}) is True
