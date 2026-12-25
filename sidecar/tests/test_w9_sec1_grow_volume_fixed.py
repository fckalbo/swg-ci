"""W9-SEC1 R3 (RULING (CTO) W9-SEC1 R2): the disk card's grow volume is the fixed vg0/docker, the
volume amastan-grow-later and amastan-grow-root grow outside a disposable test VM. The sidecar no
longer takes it from AMASTAN_GROW_LV (nothing in compose sets it)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from sidecar.app import config, disk_usage

AGENT_REPORT = {"source": "host", "volumes": [], "by_category": {}}


@pytest.mark.asyncio
async def test_the_grow_volume_is_fixed_whatever_the_environment_says(monkeypatch):
    monkeypatch.setattr(config, "SWG_HOST_AGENT_PRESENT", True)
    monkeypatch.setenv("AMASTAN_GROW_LV", "test/other-volume")

    async def agent(method, path, json=None, *, timeout=None):
        return dict(AGENT_REPORT)

    monkeypatch.setattr(disk_usage, "host_agent_request", agent)
    out = await disk_usage.fetch_disk_usage()
    assert out["grow_volume"] == "vg0/docker"


def test_disk_usage_reads_no_amastan_name_from_the_environment():
    src = Path(disk_usage.__file__).read_text(encoding="utf-8")
    assert re.findall(r"""(?:getenv|environ(?:\.get)?)\s*[\(\[]\s*["'](AMASTAN_[A-Z0-9_]+)""", src) == []
