"""W4-CA round 9: start_ca_rotation must refuse before any staged write.

An Amastan Appliance CA start that cannot read tls-bump/ (legacy bump-owned 0750 /
chmod 000 in the unit) raises CaActivationError and must leave no ca.crt.new,
ca.key.new, interception.*.new, or state.json — and must not change rotation state.

Mutation: move the tls-bump probe after the first staged write → this suite fails
(leftovers and/or source order).
"""

from __future__ import annotations

import inspect
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.crypto import APPLIANCE_CA_CN, generate_ca_pem  # noqa: E402

STAGE_NAMES = (
    "ca.crt.new",
    "ca.key.new",
    "interception.crt.new",
    "interception.key.new",
    "state.json",
)


def _appliance_box_unreadable_bump(tmp_path: Path) -> tuple[Path, Path, Path, bytes, bytes]:
    """Live CA + tls-bump copy; bump made unreadable before start (Amastan Appliance CA)."""
    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    os.chmod(ca_key, 0o600)
    before_crt, before_key = ca_crt.read_bytes(), ca_key.read_bytes()
    bump = certs / "tls-bump"
    bump.mkdir()
    (bump / "ca.crt").write_text(pem)
    (bump / "ca.key").write_text(key)
    os.chmod(bump / "ca.key", 0o440)
    os.chmod(bump / "ca.crt", 0o444)
    os.chmod(bump, 0o000)
    return ca_crt, ca_key, bump, before_crt, before_key


def test_start_amastan_appliance_ca_unreadable_bump_refuses_without_staged_files(
    tmp_path: Path,
) -> None:
    ca_crt, ca_key, bump, before_crt, before_key = _appliance_box_unreadable_bump(tmp_path)
    stage = ca_crt.parent / ca_lifecycle.STAGE_DIRNAME
    try:
        with pytest.raises(ca_lifecycle.CaActivationError) as err:
            ca_lifecycle.start_ca_rotation(
                ca_cert=ca_crt,
                ca_key=ca_key,
                body={"common_name": APPLIANCE_CA_CN, "key_size": 2048},
            )
        text = str(err.value)
        assert type(err.value).__name__ == "CaActivationError"
        assert "tls-bump" in text and "not activated" in text, text
        leftovers = [n for n in STAGE_NAMES if (stage / n).is_file()] if stage.exists() else []
        assert leftovers == [], f"refused start left staged files: {leftovers}"
        assert ca_lifecycle.rotation_state(ca_crt).get("status") == "idle"
        assert ca_crt.read_bytes() == before_crt and ca_key.read_bytes() == before_key
    finally:
        os.chmod(bump, 0o750)


def test_start_ca_rotation_probes_tls_bump_before_any_staged_write() -> None:
    """Source order: unreadable-bump probe must precede the first staged write.

    Mutation: move tls_bump_has_independent_interception_ca after _atomic_write_text → fails.
    """
    src = inspect.getsource(ca_lifecycle.start_ca_rotation)
    probe_at = src.index("tls_bump_has_independent_interception_ca")
    write_at = src.index("_atomic_write_text")
    assert probe_at < write_at, (
        "tls-bump probe must run before any staged _atomic_write_text in start_ca_rotation"
    )
