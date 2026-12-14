"""Unix socket for Caddy → control (proxy lane)."""

from __future__ import annotations

import logging
import os
import socket
import stat
from pathlib import Path

logger = logging.getLogger(__name__)

_CONTROL_SOCKET_MODE = 0o660


def prepare_appliance_proxy_volume(routes_dir: Path, *, uid: int, gid: int) -> None:
    """Shared goblin-proxy-routes volume: control writes, proxy reads (group goblin)."""
    routes_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chown(routes_dir, uid, gid)
        os.chmod(routes_dir, 0o2775)
    except OSError:
        try:
            os.chmod(routes_dir, 0o2775)
        except OSError:
            pass


def prepare_control_socket(socket_path: Path) -> None:
    """Create run directory (750) and remove stale socket."""
    parent = socket_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    os.chmod(parent, 0o2770)
    if socket_path.exists():
        try:
            socket_path.unlink()
        except OSError:
            pass


def bind_control_socket(socket_path: Path, *, backlog: int = 128) -> socket.socket:
    """Bind AF_UNIX, chmod 0o660, listen — uvicorn must use Config(fd=...) to avoid its 0o666."""
    prepare_control_socket(socket_path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(socket_path))
        os.chmod(socket_path, _CONTROL_SOCKET_MODE)
        sock.listen(backlog)
    except Exception:
        sock.close()
        raise
    mode = stat.S_IMODE(socket_path.stat().st_mode)
    if mode != _CONTROL_SOCKET_MODE:
        sock.close()
        raise RuntimeError(f"control socket mode {oct(mode)} != {oct(_CONTROL_SOCKET_MODE)} after bind")
    return sock


def assert_control_socket_mode(socket_path: Path, *, expected: int = _CONTROL_SOCKET_MODE) -> None:
    if not socket_path.is_socket():
        raise RuntimeError(f"control socket missing: {socket_path}")
    mode = stat.S_IMODE(socket_path.stat().st_mode)
    if mode != expected:
        raise RuntimeError(f"control socket mode {oct(mode)} != {oct(expected)}")