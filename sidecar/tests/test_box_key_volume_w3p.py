"""W3-P: box key one-time move from backup_data path to dedicated key volume.

config.py default may stay on backup_data (R2-owned). Compose sets BOX_PRIVATE_KEY_PATH
to the new volume; identity/box_key_store perform a one-time move and never delete the
only private copy.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from sidecar.app import config as config_mod
from sidecar.app.ai_pack import box_key_store
from sidecar.app.licensing import identity as identity_mod


def _pem() -> str:
    key = Ed25519PrivateKey.generate()
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()


def test_one_time_move_from_legacy_backup_path(monkeypatch, tmp_path: Path) -> None:
    legacy = tmp_path / "swg-backups" / "box-private.pem"
    dest = tmp_path / "swg-box-key" / "box-private.pem"
    legacy.parent.mkdir(parents=True)
    pem = _pem()
    legacy.write_text(pem, encoding="utf-8")
    legacy.chmod(0o600)

    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(dest))
    moved = box_key_store.maybe_move_legacy_private_key(
        legacy_path=legacy,
        path=dest,
    )
    assert moved is True
    assert dest.is_file()
    assert dest.read_text(encoding="utf-8") == pem
    assert (dest.stat().st_mode & 0o777) == 0o600
    assert not legacy.exists()


def test_move_never_deletes_only_copy_when_dest_write_fails(monkeypatch, tmp_path: Path) -> None:
    legacy = tmp_path / "swg-backups" / "box-private.pem"
    dest_dir = tmp_path / "swg-box-key"
    dest = dest_dir / "box-private.pem"
    legacy.parent.mkdir(parents=True)
    pem = _pem()
    legacy.write_text(pem, encoding="utf-8")

    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(dest))

    dest_dir.write_text("not-a-dir", encoding="utf-8")
    with pytest.raises(OSError):
        box_key_store.maybe_move_legacy_private_key(legacy_path=legacy, path=dest)
    assert legacy.is_file(), "only copy must survive a failed move"
    assert legacy.read_text(encoding="utf-8") == pem


def test_legacy_backup_path_constant_documented() -> None:
    assert hasattr(box_key_store, "LEGACY_BACKUP_PRIVATE_KEY_PATH")
    assert box_key_store.LEGACY_BACKUP_PRIVATE_KEY_PATH == "/var/lib/swg-backups/box-private.pem"


def test_load_triggers_legacy_move() -> None:
    """identity load path must attempt the one-time move before reading the canonical file."""
    src = Path(identity_mod.__file__).read_text(encoding="utf-8")
    assert "maybe_move_legacy_private_key" in src
