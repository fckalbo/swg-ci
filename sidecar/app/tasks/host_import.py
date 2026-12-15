"""Read-only import of host task JSON files (D-3: /var/lib/amastan/tasks)."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .redact import redact_task_record

logger = logging.getLogger(__name__)

DEFAULT_HOST_TASKS_DIR = Path("/var/lib/amastan/tasks")
MAX_HOST_TASK_BYTES = 256 * 1024  # 256 KiB per file; oversized skipped

# Same rule as appliance-cli WriteHostRecord: safe single path segment under tasks dir.
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def is_safe_task_id(task_id: str | None) -> bool:
    """True when id is a single safe path segment (no .., separators, or empty)."""
    if not isinstance(task_id, str):
        return False
    text = task_id.strip()
    if not text or ".." in text or "/" in text or "\\" in text:
        return False
    return bool(_TASK_ID_RE.match(text))


@dataclass
class HostImportResult:
    tasks: list[dict[str, Any]] = field(default_factory=list)
    imported: int = 0
    skipped: int = 0


def _read_host_task_bytes(path: Path) -> str:
    """Read a regular task file without following a final symlink (O_NOFOLLOW)."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1  # ownership transferred to fh
            return fh.read(MAX_HOST_TASK_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)


def import_host_tasks(directory: Path | str | None = None) -> HostImportResult:
    """Load ``*.json`` task records. Never writes. Malformed/oversized → skip+count."""
    result = HostImportResult()
    root = Path(directory) if directory is not None else DEFAULT_HOST_TASKS_DIR
    try:
        if not root.is_dir():
            return result
        entries = sorted(root.glob("*.json"))
    except OSError as exc:
        logger.warning("host tasks: cannot list %s: %s", root, exc)
        return result

    for path in entries:
        # Validate the filename stem the same way as WriteHostRecord validates ids.
        if not is_safe_task_id(path.stem):
            logger.warning("host tasks: skip unsafe filename %s", path.name)
            result.skipped += 1
            continue
        try:
            st = path.lstat()
        except OSError:
            result.skipped += 1
            continue
        if stat.S_ISLNK(st.st_mode):
            logger.warning("host tasks: skip symlink %s", path.name)
            result.skipped += 1
            continue
        if not stat.S_ISREG(st.st_mode):
            logger.warning("host tasks: skip non-regular %s", path.name)
            result.skipped += 1
            continue
        size = st.st_size
        if size > MAX_HOST_TASK_BYTES:
            logger.warning("host tasks: skip oversized %s (%s bytes)", path.name, size)
            result.skipped += 1
            continue
        try:
            # Read-only open; refuse to follow a raced symlink (O_NOFOLLOW).
            raw = _read_host_task_bytes(path)
        except OSError as exc:
            logger.warning("host tasks: skip unreadable %s: %s", path.name, exc)
            result.skipped += 1
            continue
        if len(raw.encode("utf-8", errors="replace")) > MAX_HOST_TASK_BYTES:
            result.skipped += 1
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            result.skipped += 1
            continue
        if not isinstance(data, dict):
            result.skipped += 1
            continue
        if "id" in data:
            task_id = str(data.get("id") or "").strip()
        else:
            task_id = path.stem
        if not is_safe_task_id(task_id):
            logger.warning("host tasks: skip unsafe id %r in %s", task_id, path.name)
            result.skipped += 1
            continue
        data["id"] = task_id
        data["source"] = "host"
        # Host records are never cancellable from the sidecar.
        data["cancellable"] = False
        if not isinstance(data.get("visibility"), list) or not data["visibility"]:
            data["visibility"] = ["admin", "superadmin", "auditor"]
        # Free-text leaving the Tasks API must be redacted even for host-imported rows.
        result.tasks.append(redact_task_record(data))
        result.imported += 1
    return result
