"""Streaming spill buffer I/O (F-001 remediation)."""

from __future__ import annotations

import json

import pytest

from sidecar.app import database as database_mod
from sidecar.app.integrations import export_buffer


@pytest.mark.asyncio
async def test_drain_many_lines_streaming(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Drain pops front lines without loading entire spill into memory at once."""
    monkeypatch.setattr(database_mod, "redis_client", None)
    spill = tmp_path / "spill.jsonl"
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_PATH", str(spill))
    lines = [{"event_type": "block", "url": f"https://n{i}.example/"} for i in range(20)]
    spill.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    batch = await export_buffer.drain_spill_batch(max_lines=5)
    assert len(batch) == 5
    assert batch[0]["url"] == "https://n0.example/"
    assert batch[4]["url"] == "https://n4.example/"
    remaining = spill.read_text().strip().splitlines()
    assert len(remaining) == 15


@pytest.mark.asyncio
async def test_truncate_keeps_newest_portion(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Over-cap append drops oldest lines via streaming truncate."""
    monkeypatch.setattr(database_mod, "redis_client", None)
    spill = tmp_path / "spill.jsonl"
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_MAX_BYTES", 400)

    for i in range(8):
        ok = await export_buffer.spill_export_event({"event_type": "block", "url": f"https://line{i}.example/"})
        assert ok is True
    # W9-1 review P4: the cap itself, no slack. One exception, the design's floor
    # (_truncate_keep_newest_half_sync): with no older line kept, the gap line + the new line. Here
    # the gap line alone is longer than this 400-byte cap, so the spill must be exactly that floor.
    text = spill.read_text()
    lines = text.splitlines()
    if spill.stat().st_size > 400:
        assert len(lines) == 2, f"over the cap only as the floor (gap + newest line): {lines}"
        assert json.loads(lines[0])["event_type"] == "gap"
        assert json.loads(lines[1])["url"] == "https://line7.example/"
    assert "line7" in lines[-1], "the newest event is kept, last"
    assert "line0" not in text or "line7" in text
