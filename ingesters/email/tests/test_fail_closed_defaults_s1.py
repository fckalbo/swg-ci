"""S1: email ingester fail-closed by default; explicit opt-in delivers on classify errors."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import settings as settings_mod
import processor


@pytest.fixture(autouse=True)
def _tmpdir_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    inbox = tmp_path / "in"
    delivery = tmp_path / "out"
    archive = tmp_path / "arch"
    for d in (inbox, delivery, archive):
        d.mkdir()
    monkeypatch.setattr(processor, "QUARANTINE_DIR", tmp_path / "q")
    monkeypatch.setattr(processor, "DEAD_LETTER_DIR", tmp_path / "dl")
    monkeypatch.setattr(processor, "DELIVERY_DIR", delivery)
    monkeypatch.setattr(processor, "ARCHIVE_DIR", archive)
    processor.CIRCUIT._failures = 0
    processor.CIRCUIT._open_until = 0.0
    processor.CIRCUIT._bypass_count = 0
    processor.CIRCUIT._bypass_since = None
    yield inbox, delivery


def _eml_with_url() -> bytes:
    return b"From: a@b.com\nSubject: t\n\nSee https://example.com/x\n"


@pytest.mark.asyncio
async def test_default_classify_exception_held_not_delivered(_tmpdir_paths, monkeypatch: pytest.MonkeyPatch) -> None:
    inbox, delivery = _tmpdir_paths
    monkeypatch.setattr(settings_mod, "FAIL_OPEN_ENABLED", False)
    monkeypatch.setattr(processor, "FAIL_OPEN_ENABLED", False)
    path = inbox / "msg.eml"
    path.write_bytes(_eml_with_url())

    with patch.object(processor, "classify_url", AsyncMock(side_effect=RuntimeError("boom"))):
        ok = await processor.process_eml_file(path, redis=None)

    assert ok is False
    assert path.is_file()
    assert list(delivery.glob("*.eml")) == []


@pytest.mark.asyncio
async def test_explicit_fail_open_delivers_on_classify_exception(_tmpdir_paths, monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    inbox, delivery = _tmpdir_paths
    monkeypatch.setattr(settings_mod, "FAIL_OPEN_ENABLED", True)
    monkeypatch.setattr(processor, "FAIL_OPEN_ENABLED", True)
    path = inbox / "msg.eml"
    path.write_bytes(_eml_with_url())

    with patch.object(processor, "classify_url", AsyncMock(side_effect=RuntimeError("boom"))):
        ok = await processor.process_eml_file(path, redis=None)

    assert ok is True
    assert not path.is_file()
    assert list(delivery.glob("*.eml"))
    assert any("EMAIL_BYPASS" in r.message for r in caplog.records)


def test_settings_fail_open_default_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EMAIL_FAIL_OPEN_ENABLED", raising=False)
    import importlib

    reloaded = importlib.reload(settings_mod)
    assert reloaded.FAIL_OPEN_ENABLED is False