"""Modes for files on setgid shared volumes (control writes, proxy/runner read)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

SHARED_VOLUME_FILE_MODE = 0o640


def parent_is_setgid_volume(directory: Path) -> bool:
    try:
        mode = stat.S_IMODE(directory.stat().st_mode)
    except OSError:
        return False
    return bool(mode & stat.S_ISGID)


def apply_shared_volume_file_metadata(fd: int, directory: Path, *, mode: int = SHARED_VOLUME_FILE_MODE) -> None:
    """Set mode and ownership on an open file before atomic rename into directory."""
    try:
        dst = directory.stat()
    except OSError:
        os.fchmod(fd, mode)
        return
    os.fchmod(fd, mode)
    if parent_is_setgid_volume(directory):
        try:
            os.fchown(fd, dst.st_uid, dst.st_gid)
        except OSError:
            pass


def finalize_shared_volume_file(path: Path, *, mode: int = SHARED_VOLUME_FILE_MODE) -> None:
    """After a direct write (no temp rename), match setgid parent group."""
    parent = path.parent
    if not parent_is_setgid_volume(parent):
        return
    try:
        dst = parent.stat()
        os.chmod(path, mode)
        os.chown(path, dst.st_uid, dst.st_gid)
    except OSError:
        pass