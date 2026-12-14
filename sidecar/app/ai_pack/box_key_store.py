"""F-116 / W3-P: appliance box private key file (mode 0600).

Canonical path is set by compose ``BOX_PRIVATE_KEY_PATH`` on the dedicated ``box_key_data``
volume (``/var/lib/swg-box-key/box-private.pem``, directory mode 0700). The ``config.py``
default may still name the old ``backup_data`` path (R2-owned); compose overrides it.

W3-P one-time move: if the canonical path is missing and the legacy backup_data file exists,
copy it to the new path then remove the legacy file only after the new file matches. Never
delete the only private copy.

The public key bytes stay in Mongo so fingerprints and enrolled agent pins are unchanged.
Callers load the private key through ``licensing.identity``.

First-create (W3-S2-r2): stage to a unique temp file, promote to the canonical path only
after winning the Mongo insert, and discard the staging file on loss — never write the
canonical path before the insert lands.
"""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

from .. import config

logger = logging.getLogger(__name__)

# Pre-W3-P location on the backup_data volume (compose default before the dedicated key volume).
LEGACY_BACKUP_PRIVATE_KEY_PATH = "/var/lib/swg-backups/box-private.pem"


def private_key_path(path: str | os.PathLike[str] | None = None) -> Path:
    return Path(path or config.BOX_PRIVATE_KEY_PATH)


def _write_pem_file(dest: Path, pem: str) -> Path:
    """Atomically write PEM bytes to ``dest`` with mode 0600."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    data = pem.encode("utf-8") if isinstance(pem, str) else bytes(pem)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
    os.chmod(dest, 0o600)
    return dest


def write_private_key_file(pem: str, *, path: str | os.PathLike[str] | None = None) -> Path:
    """Atomically write the PEM private key with mode 0600 (canonical path)."""
    return _write_pem_file(private_key_path(path), pem)


def stage_private_key_file(pem: str, *, path: str | os.PathLike[str] | None = None) -> Path:
    """Write PEM to a unique staging file beside the canonical path (mode 0600).

    Does not touch the canonical path. Caller must ``promote_staged_private_key`` on
    insert win or ``discard_staged_private_key`` on loss.
    """
    dest = private_key_path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = dest.with_name(f"{dest.name}.creating.{os.getpid()}.{secrets.token_hex(8)}")
    return _write_pem_file(staging, pem)


def promote_staged_private_key(
    staging: Path, *, path: str | os.PathLike[str] | None = None
) -> Path:
    """Move a staging file to the canonical private-key path (atomic replace)."""
    dest = private_key_path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(staging, 0o600)
    os.replace(staging, dest)
    os.chmod(dest, 0o600)
    return dest


def discard_staged_private_key(staging: Path) -> None:
    """Delete a staging private-key file; ignore if already gone."""
    try:
        staging.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("box key staging cleanup failed path=%s err=%s", staging, type(exc).__name__)


def list_staged_private_key_files(*, path: str | os.PathLike[str] | None = None) -> list[Path]:
    """Return sibling ``<name>.creating.*`` staging files beside the canonical path.

    Sorted by name for stable recovery order. Does not touch the files.
    """
    dest = private_key_path(path)
    parent = dest.parent
    if not parent.is_dir():
        return []
    pattern = f"{dest.name}.creating.*"
    return sorted(p for p in parent.glob(pattern) if p.is_file())


def read_private_key_file(*, path: str | os.PathLike[str] | None = None) -> str:
    dest = private_key_path(path)
    return dest.read_text(encoding="utf-8")


def private_key_file_exists(*, path: str | os.PathLike[str] | None = None) -> bool:
    return private_key_path(path).is_file()


def maybe_move_legacy_private_key(
    *,
    legacy_path: str | os.PathLike[str] | None = None,
    path: str | os.PathLike[str] | None = None,
) -> bool:
    """One-time move from the backup_data path to the dedicated key volume.

    Returns True when a move happened. Never deletes ``legacy`` unless the new
    file exists and its bytes match. Raises OSError on write failure without
    removing the legacy file.
    """
    dest = private_key_path(path)
    legacy = Path(legacy_path) if legacy_path is not None else Path(LEGACY_BACKUP_PRIVATE_KEY_PATH)
    if dest.is_file():
        return False
    if not legacy.is_file():
        return False
    # Same path (config default still on backup_data and no compose override): nothing to move.
    try:
        if dest.resolve() == legacy.resolve():
            return False
    except OSError:
        if str(dest) == str(legacy):
            return False
    pem = legacy.read_text(encoding="utf-8")
    write_private_key_file(pem, path=dest)
    if not dest.is_file() or dest.read_text(encoding="utf-8") != pem:
        raise OSError("box key move verification failed; legacy file kept")
    try:
        legacy.unlink()
    except OSError as exc:
        logger.warning(
            "box key legacy cleanup failed path=%s err=%s",
            legacy,
            type(exc).__name__,
        )
    logger.info("appliance box key moved to dedicated volume path=%s", dest)
    return True
