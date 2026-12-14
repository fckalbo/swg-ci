"""Atomic listeners.yaml writes with cross-process file locking."""

from __future__ import annotations

import fcntl
import logging
import os
from contextlib import contextmanager
from pathlib import Path

logger = logging.getLogger(__name__)

_LOCK_SUFFIX = ".lock"


@contextmanager
def listeners_yaml_lock(path: Path):
    """Exclusive flock for all listeners.yaml writers (SNI render + Wasm patch)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + _LOCK_SUFFIX)
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def write_text_atomic(path: Path, content: str) -> None:
    """Write UTF-8 text via tmp + fsync + replace (call under listeners_yaml_lock)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_text_locked(path: Path) -> str:
    """Read listeners YAML under exclusive lock."""
    with listeners_yaml_lock(path):
        return path.read_text(encoding="utf-8")


def write_text_locked(path: Path, content: str) -> None:
    """Atomically write listeners YAML under exclusive lock."""
    with listeners_yaml_lock(path):
        write_text_atomic(path, content)
