"""W3-S2-r2 addendum: box private key path must not pollute the repository checkout.

- Default ``BOX_PRIVATE_KEY_PATH`` is an absolute path on the sidecar persistent volume.
- ``_new_identity_doc`` / tests must not write under the repo ``secrets/`` tree.
- A session fixture in conftest fails the suite if ``secrets/box-private.pem`` is left behind.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app.licensing import identity as identity_mod

_REPO_ROOT = Path(__file__).resolve().parents[2]
_REPO_LEFTOVER = _REPO_ROOT / "secrets" / "box-private.pem"
# Named volume ``backup_data`` → ``/var/lib/swg-backups`` on sidecar-a/b (docker-compose.yml).
_EXPECTED_DEFAULT = "/var/lib/swg-backups/box-private.pem"


def test_box_private_key_default_is_absolute_on_backup_volume() -> None:
    path = Path(config_mod.BOX_PRIVATE_KEY_PATH)
    assert path.is_absolute(), (
        f"BOX_PRIVATE_KEY_PATH must be absolute, got {config_mod.BOX_PRIVATE_KEY_PATH!r}"
    )
    assert str(path) == _EXPECTED_DEFAULT, (
        f"expected default {_EXPECTED_DEFAULT!r} (backup_data volume), "
        f"got {config_mod.BOX_PRIVATE_KEY_PATH!r}"
    )
    assert not str(path).startswith("secrets/"), "relative secrets/ path must not be the default"


def test_new_identity_doc_does_not_write_repo_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The host-id helper must never land a private key in the checkout."""
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(tmp_path / "box-private.pem"))
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_ID", "dep-0123456789abcdef")
    before = _REPO_LEFTOVER.exists()
    doc = identity_mod._new_identity_doc()
    assert doc["deployment_id"] == "dep-0123456789abcdef"
    assert not (tmp_path / "box-private.pem").exists(), (
        "_new_identity_doc must not write the private key file"
    )
    assert _REPO_LEFTOVER.exists() == before
    assert not _REPO_LEFTOVER.exists() or before


def test_repo_secrets_box_private_pem_is_absent_now() -> None:
    """Fail immediately if a previous run already left key material in the tree."""
    assert not _REPO_LEFTOVER.is_file(), (
        f"found {_REPO_LEFTOVER}: remove it and ensure tests monkeypatch BOX_PRIVATE_KEY_PATH "
        "to pytest tmp_path (never the repo secrets/ tree)"
    )
