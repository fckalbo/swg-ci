"""W4-HW-d P2: disk 80/90 alerts use the real filesystem, never the category sum.

The filesystem is measured on the host by amastan-agent; the statvfs assertions (same block
counts: 1000 blocks, 100 free, 1 KiB -> 90%) live in appliance-cli/internal/diskusage/usage_test.go
(TestAlertUsesFilesystemNotCategorySum). Here: the sidecar passes the host's alert through and
never recomputes one from the categories.
"""

from __future__ import annotations

import pytest

from sidecar.app import config, disk_usage
from sidecar.app.disk_usage import CRIT_PERCENT, WARN_PERCENT


@pytest.mark.asyncio
async def test_alert_is_the_hosts_not_category_sum(monkeypatch):
    monkeypatch.setattr(config, "SWG_HOST_AGENT_PRESENT", True)
    total, used = 1000 * 1024, 900 * 1024
    report = {
        "source": "host",
        "volumes": [{"name": "root", "mount": "/", "total_bytes": total, "used_bytes": used,
                     "avail_bytes": total - used, "used_percent": 90, "alert": "crit"}],
        "total_bytes": total,
        "used_bytes": used,
        "used_percent": 90,
        "alert": "crit",
        "alert_volume": "/",
        "by_category": {"logs": 10, "activity": 0, "evidence": 0, "backups": 0, "images": 0},
    }

    async def agent(method, path, json=None, *, timeout=None):
        return dict(report)

    monkeypatch.setattr(disk_usage, "host_agent_request", agent)
    out = await disk_usage.fetch_disk_usage()
    assert out["total_bytes"] == total
    assert out["used_bytes"] == used
    assert out["used_percent"] == int((used * 100) / total)
    assert out["used_percent"] >= WARN_PERCENT
    assert out["alert"] in ("warn", "crit")
    # Categories remain a breakdown only.
    assert out["by_category"]["logs"] == 10
    assert sum(out["by_category"].values()) == 10
    assert sum(out["by_category"].values()) != out["used_bytes"]


def test_thresholds_unchanged():
    assert WARN_PERCENT == 80
    assert CRIT_PERCENT == 90
