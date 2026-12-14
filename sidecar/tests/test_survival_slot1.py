"""Tests for pilot SaaS whitelist seed and export spill buffer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sidecar.app.integrations import export_buffer
from sidecar.app.pilot_saas_seed import load_pilot_saas_seed_domains


def test_load_pilot_saas_seed_domains_includes_salesforce() -> None:
    domains = load_pilot_saas_seed_domains()
    assert "salesforce.com" in domains
    assert "zoom.us" in domains
    assert len(domains) >= 100


def test_load_pilot_saas_seed_domains_empty_when_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PILOT_SAAS_WHITELIST_SEED_PATH", str(tmp_path / "missing.txt"))
    assert load_pilot_saas_seed_domains() == []


@pytest.mark.asyncio
async def test_export_spill_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database as database_mod

    monkeypatch.setattr(database_mod, "redis_client", None)
    spill = tmp_path / "spill.jsonl"
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_PATH", str(spill))
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_MAX_BYTES", 4096)
    event = {"event_type": "block", "url": "https://evil.test/"}
    ok = await export_buffer.spill_export_event(event)
    assert ok is True
    assert spill.is_file()
    batch = await export_buffer.drain_spill_batch(max_lines=10)
    assert len(batch) == 1
    assert batch[0]["url"] == "https://evil.test/"


def test_export_noise_filter_in_siem_forwarder() -> None:
    from sidecar.app.workers.siem_forwarder import _is_customer_export_noise

    assert _is_customer_export_noise({"url": "http://localhost:9090/metrics"}) is True
    assert _is_customer_export_noise({"url": "https://salesforce.com/login"}) is False
