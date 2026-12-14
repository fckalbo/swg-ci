"""Leader reconcile for system.selftest_failed."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import pytest

from sidecar.app import config
from sidecar.app.selftest import loop as selftest_loop


class _FakeSvc:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def publish(self, event_id: str, **fields):
        self.calls.append({"event_id": event_id, **fields})
        return None


def test_reconcile_raises_on_fail(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    last = tmp_path / "last.json"
    last.write_text(
        json.dumps({"summary": {"fail": 2, "pass": 1}, "layout": "standard"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "SELFTEST_LAST_JSON", str(last))
    fake = _FakeSvc()
    monkeypatch.setattr(selftest_loop, "get_notification_service", lambda: fake)
    selftest_loop._last_active = None

    asyncio.run(selftest_loop.reconcile_selftest_notification_once())

    assert len(fake.calls) == 1
    assert fake.calls[0]["event_id"] == "system.selftest_failed"
    assert fake.calls[0]["active"] is True
    assert fake.calls[0]["fail_count"] == 2


def test_reconcile_resolves_when_passing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    last = tmp_path / "last.json"
    last.write_text(json.dumps({"summary": {"fail": 0, "pass": 5}}), encoding="utf-8")
    monkeypatch.setattr(config, "SELFTEST_LAST_JSON", str(last))
    fake = _FakeSvc()
    monkeypatch.setattr(selftest_loop, "get_notification_service", lambda: fake)
    selftest_loop._last_active = True

    asyncio.run(selftest_loop.reconcile_selftest_notification_once())

    assert fake.calls[0]["active"] is False


def test_reconcile_no_publish_on_first_pass(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    last = tmp_path / "last.json"
    last.write_text(json.dumps({"summary": {"fail": 0, "pass": 3}}), encoding="utf-8")
    monkeypatch.setattr(config, "SELFTEST_LAST_JSON", str(last))
    fake = _FakeSvc()
    monkeypatch.setattr(selftest_loop, "get_notification_service", lambda: fake)
    selftest_loop._last_active = None

    asyncio.run(selftest_loop.reconcile_selftest_notification_once())

    assert fake.calls == []
    assert selftest_loop._last_active is False


def test_reconcile_no_publish_when_no_report(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSvc()
    monkeypatch.setattr(selftest_loop, "get_notification_service", lambda: fake)
    selftest_loop._last_active = None

    asyncio.run(selftest_loop.reconcile_selftest_notification_once())

    assert fake.calls == []


def test_reconcile_idempotent_when_unchanged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    last = tmp_path / "last.json"
    last.write_text(json.dumps({"summary": {"fail": 1}}), encoding="utf-8")
    monkeypatch.setattr(config, "SELFTEST_LAST_JSON", str(last))
    fake = _FakeSvc()
    monkeypatch.setattr(selftest_loop, "get_notification_service", lambda: fake)
    selftest_loop._last_active = True

    asyncio.run(selftest_loop.reconcile_selftest_notification_once())
    assert fake.calls == []
