"""Edge snapshot atomic writes (H5-18 / polish)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from sidecar.app.edge_policy import snapshot_builder as sb


def test_write_json_atomic_uses_os_replace(tmp_path: Path) -> None:
    """Manifest writes go through a .tmp file and os.replace."""
    dest = tmp_path / "current.json"
    calls: list[tuple[str, str]] = []

    real_replace = sb.os.replace

    def track_replace(src, dst):
        calls.append((str(src), str(dst)))
        return real_replace(src, dst)

    with patch.object(sb.os, "replace", side_effect=track_replace):
        sb._write_json_atomic(dest, {"version": 1, "tenant_id": "global"})

    assert dest.is_file()
    assert json.loads(dest.read_text(encoding="utf-8"))["version"] == 1
    assert len(calls) == 1
    assert calls[0][0].endswith(".tmp")
    assert calls[0][1] == str(dest)
    assert not Path(calls[0][0]).exists()
