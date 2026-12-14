"""Stable control instance id for Docker session container ownership."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

from .settings import Settings

INSTANCE_LABEL = "goblin.instance"
_INSTANCE_FILE = "instance.id"


def resolve_instance_id(settings: Settings) -> str:
    explicit = (os.environ.get("GOBLIN_INSTANCE_ID") or settings.goblin_instance_id or "").strip()
    if explicit:
        return explicit
    path = Path(settings.goblin_state_dir) / _INSTANCE_FILE
    if path.is_file():
        iid = path.read_text(encoding="utf-8").strip()
        if iid:
            return iid
    iid = f"goblin-{uuid.uuid4().hex}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(iid + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return iid