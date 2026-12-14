"""Local JSONL audit. Never writes Amastan verdict=rbi."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def append_audit(path: Path, action: str, **fields: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "ts": now_stamp(),
        "action": action,
        "verdict": None,
        **fields,
    }
    # Honesty lock: this log is Goblin, not SWG classify.
    row.pop("verdict_rbi", None)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, separators=(",", ":")) + "\n")


def read_audit(path: Path, *, limit: int = 100) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    out: list[dict[str, Any]] = []
    for line in lines[-max(1, limit) :]:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out
