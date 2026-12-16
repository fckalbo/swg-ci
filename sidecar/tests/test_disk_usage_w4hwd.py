"""W4-HW-d disk card: the appliance's disks are measured on the host (amastan-agent), not here.

The category and statvfs assertions that lived here moved with the measurement to
appliance-cli/internal/diskusage/usage_test.go (TestCategoriesOnApplianceVolumes and
TestAlertUsesFilesystemNotCategorySum: same sizes, real appliance paths). Before W4 exit the
sidecar walked and statvfs'ed its own container, so Health showed the container's numbers.
"""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import httpx
import pytest
from fastapi import HTTPException

from sidecar.app import config, disk_usage, metrics_api
from sidecar.app.disk_usage import CRIT_PERCENT, WARN_PERCENT

AGENT_REPORT = {
    "source": "host",
    "measured_at": "2026-12-16T10:00:00Z",
    "volumes": [
        {"name": "root", "mount": "/", "total_bytes": 10, "used_bytes": 3, "avail_bytes": 7, "used_percent": 30},
        {"name": "var", "mount": "/var", "total_bytes": 24, "used_bytes": 22, "avail_bytes": 2,
         "used_percent": 92, "alert": "crit"},
    ],
    "total_bytes": 24,
    "used_bytes": 22,
    "used_percent": 92,
    "alert": "crit",
    "alert_volume": "/var",
    "warn_percent": 80,
    "crit_percent": 90,
    "by_category": {"logs": 40, "activity": 20, "evidence": 10, "backups": 10, "images": 5},
    "grow": {"running": False},
}


def test_thresholds():
    assert WARN_PERCENT == 80
    assert CRIT_PERCENT == 90


@pytest.mark.asyncio
async def test_card_is_the_host_agent_report(monkeypatch):
    monkeypatch.setattr(config, "SWG_HOST_AGENT_PRESENT", True)
    monkeypatch.setenv("RETENTION_DISK_PERCENT", "50")
    calls = []

    async def agent(method, path, json=None, *, timeout=None):
        calls.append((method, path))
        return dict(AGENT_REPORT)

    monkeypatch.setattr(disk_usage, "host_agent_request", agent)
    out = await metrics_api.dashboard_disk_usage(principal=object())
    assert calls == [("GET", "/v1/disk/usage")]
    for k, v in AGENT_REPORT.items():
        assert out[k] == v, k
    # No disk-percent cap exists (nothing enforces one): the card must not report it, even when
    # a leftover RETENTION_DISK_PERCENT is in the environment.
    assert "retention_disk_percent" not in out
    assert out["grow_volume"] == "vg0/docker"


@pytest.mark.asyncio
async def test_sidecar_never_measures_its_own_container(monkeypatch):
    monkeypatch.setattr(config, "SWG_HOST_AGENT_PRESENT", True)

    async def agent(method, path, json=None, *, timeout=None):
        return dict(AGENT_REPORT)

    monkeypatch.setattr(disk_usage, "host_agent_request", agent)
    with mock.patch("os.statvfs", side_effect=AssertionError("statvfs in the sidecar")), mock.patch(
        "os.walk", side_effect=AssertionError("walk in the sidecar")
    ), mock.patch.object(Path, "rglob", side_effect=AssertionError("rglob in the sidecar")):
        out = await disk_usage.fetch_disk_usage()
    assert out["source"] == "host"
    src = Path(disk_usage.__file__).read_text(encoding="utf-8")
    for needle in ("statvfs(", "rglob(", "os.walk(", "unlink("):
        assert needle not in src, f"sidecar disk_usage must not call {needle}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "present,answer,why",
    [
        (False, None, "not present"),
        (True, httpx.ConnectError("no socket"), "unreachable"),
        (True, httpx.HTTPStatusError("503", request=httpx.Request("GET", "http://a/"),
                                     response=httpx.Response(503)), "unreachable"),
        (True, {"source": "container", "volumes": [], "by_category": {}}, "without a disk report"),
        (True, {"source": "host", "by_category": {}}, "without a disk report"),
        (True, ["not", "a", "dict"], "without a disk report"),
    ],
)
async def test_no_host_report_is_503_not_a_number(monkeypatch, present, answer, why):
    monkeypatch.setattr(config, "SWG_HOST_AGENT_PRESENT", present)

    async def agent(method, path, json=None, *, timeout=None):
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(disk_usage, "host_agent_request", agent)
    with pytest.raises(HTTPException) as ei:
        await metrics_api.dashboard_disk_usage(principal=object())
    assert ei.value.status_code == 503
    assert "not measured" in ei.value.detail and why in ei.value.detail


@pytest.mark.asyncio
async def test_grow_starts_on_the_agent_and_busy_is_409(monkeypatch):
    calls = []

    async def agent(method, path, json=None, *, timeout=None):
        calls.append((method, path))
        return {"accepted": True, "running": True}

    monkeypatch.setattr(metrics_api, "host_agent_request", agent)
    assert await metrics_api.dashboard_disk_grow(principal=object()) == {"accepted": True, "running": True}
    assert calls == [("POST", "/v1/priv/grow-root")]

    async def busy(method, path, json=None, *, timeout=None):
        raise httpx.HTTPStatusError(
            "409", request=httpx.Request("POST", "http://a/"), response=httpx.Response(409)
        )

    monkeypatch.setattr(metrics_api, "host_agent_request", busy)
    with pytest.raises(HTTPException) as ei:
        await metrics_api.dashboard_disk_grow(principal=object())
    assert ei.value.status_code == 409
