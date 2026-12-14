"""Expiry warning events written for the sidecar to poll."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


def write_events(events_file: Path, payload: dict[str, Any]) -> None:
    events_file.parent.mkdir(parents=True, exist_ok=True)
    body = dict(payload)
    body["ts"] = time.time()
    events_file.write_text(json.dumps(body), encoding="utf-8")


def read_events(events_file: Path) -> dict[str, Any] | None:
    if not events_file.is_file():
        return None
    try:
        return json.loads(events_file.read_text(encoding="utf-8"))
    except Exception:
        return None
