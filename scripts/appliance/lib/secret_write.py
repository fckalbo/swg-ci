"""Owner-only writes for files that carry secrets (Pomerium runtime config, client secrets).

The file is owner-only (0600) from its first byte: a temp file is created by mkstemp (O_EXCL, mode
0600 whatever the umask) in the target's directory, written, fsynced and renamed over the target,
so the target never exists with wider bits, not even for an instant, and a reader never sees a
half-written file. When the directory is not writable by this user (root-owned runtime dir), the same
is done by a root container: umask 077, copy to a temp name in that directory, rename over.

Used by the scripts/appliance/*ztna* and *pomerium* helpers (python3 run from the repo root):
    sys.path.insert(0, "scripts/appliance/lib"); from secret_write import write_secret_file
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

DOCKER_HELPER_IMAGE = "alpine"


def _atomic_write(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def docker_copy_command(path: Path) -> list[str]:
    """The root-container fallback: umask 077 before the copy, rename over the target."""
    name = path.name
    script = f"umask 077 && cp /in/{name} /out/.{name}.tmp && mv -f /out/.{name}.tmp /out/{name}"
    return [
        "docker", "run", "--rm",
        "-v", f"{path.parent.resolve()}:/out",
        "-v", "{src}:/in/" + name + ":ro",
        DOCKER_HELPER_IMAGE, "sh", "-c", script,
    ]


def write_secret_file(path: Path | str, text: str) -> str:
    """Write TEXT to PATH owner-only (0600) with no wider window. Returns "direct" or "docker"."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(path, text)
        return "direct"
    except PermissionError:
        pass
    fd, src = tempfile.mkstemp(prefix=".secret-write.", suffix=".yaml")  # 0600, removed below
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        cmd = [part.replace("{src}", src) for part in docker_copy_command(path)]
        subprocess.check_call(cmd)
    finally:
        try:
            os.unlink(src)
        except FileNotFoundError:
            pass
    return "docker"


def private_dir(prefix: str) -> Path:
    """A 0700 directory for temporary secret copies (e.g. a config backup), never shared /tmp files."""
    return Path(tempfile.mkdtemp(prefix=prefix))
