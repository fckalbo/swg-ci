"""W2-K2: live server.key must be 0640 (group-readable for Envoy/admin-ui, not world)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import crypto, leaf_rotator  # noqa: E402


def test_leaf_rotation_promotes_server_key_mode_0640(tmp_path: Path, monkeypatch) -> None:
    ca_pem, ca_key = crypto.generate_ca_pem(valid_days=90)
    ca_crt, ca_key_p = tmp_path / "ca.crt", tmp_path / "ca.key"
    ca_crt.write_text(ca_pem, encoding="utf-8")
    ca_key_p.write_text(ca_key, encoding="utf-8")
    chain, skey = crypto.issue_leaf_pem("swg.local", ca_crt, ca_key_p, validity_days=30)
    srv_crt, srv_key = tmp_path / "server.crt", tmp_path / "server.key"
    srv_crt.write_text(chain, encoding="utf-8")
    srv_key.write_text(skey, encoding="utf-8")
    os.chmod(srv_key, 0o644)

    cfg = {
        "target_cert": srv_crt,
        "target_key": srv_key,
        "ca_cert": ca_crt,
        "ca_key": ca_key_p,
        "envoy_containers": ["envoy-a"],
        "health_timeout": 1,
        "health_poll": 0.01,
    }
    # After SDS, rotation must not restart Envoy.
    monkeypatch.setattr(
        leaf_rotator,
        "restart_and_wait",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("Envoy must not be restarted")),
    )
    ok = leaf_rotator.run_leaf_rotation(cfg, None, {"validity_days": 31})
    assert ok is True
    mode = srv_key.stat().st_mode & 0o777
    assert mode == 0o640, f"server.key mode {oct(mode)}, want 0o640"
    assert not (mode & 0o004), "server.key must not be world-readable"
