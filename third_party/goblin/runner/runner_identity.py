"""Stable runner instance id stamped on session containers (survives process restart)."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

RUNNER_ID_LABEL = "goblin.runner_id"
_RUNNER_ID_FILE = "runner.id"


def resolve_runner_id(state_root: Path) -> str:
    """Load or create a runner id under state_root (runner-writable volume only)."""
    explicit = (os.environ.get("GOBLIN_RUNNER_ID") or "").strip()
    if explicit:
        return explicit
    root = Path(state_root)
    path = root / _RUNNER_ID_FILE
    if path.is_file():
        rid = path.read_text(encoding="utf-8").strip()
        if rid:
            return rid
    rid = f"runner-{uuid.uuid4().hex}"
    root.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    tmp.write_text(rid + "\n", encoding="utf-8")
    os.replace(tmp, path)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return rid