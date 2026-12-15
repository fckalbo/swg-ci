"""W4-HW-d: System › Health disk card (volumes, what fills them, 80/90% alerts).

The appliance's disks are measured on the host by amastan-agent (``GET /v1/disk/usage``,
``appliance-cli/internal/diskusage``). The sidecar never measures them itself: its filesystem
is its container overlay, so a statvfs here reads the Docker volume and a walk here finds the
container's own files, not the appliance's. When the agent cannot answer, the card says so
instead of showing a number.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from . import config
from .host_agent_client import host_agent_request

logger = logging.getLogger(__name__)

WARN_PERCENT = 80
CRIT_PERCENT = 90

_AGENT_TIMEOUT_S = 20.0


class DiskUsageUnavailable(Exception):
    """The host agent could not report the appliance's disks."""


def retention_disk_percent() -> int:
    """Keep-within X% of the disk for logs/activity (W4-HW-d). 0 = days-only."""
    raw = os.environ.get("RETENTION_DISK_PERCENT", "").strip()
    if not raw:
        return 0
    try:
        n = int(raw)
    except ValueError:
        return 0
    return n if n in (10, 20, 50, 80) else 0


def _valid_report(data: Any) -> bool:
    if not isinstance(data, dict) or data.get("source") != "host":
        return False
    vols = data.get("volumes")
    return isinstance(vols, list) and isinstance(data.get("by_category"), dict)


async def fetch_disk_usage() -> dict[str, Any]:
    """The host agent's disk report plus the sidecar's retention and grow settings."""
    if not config.SWG_HOST_AGENT_PRESENT:
        raise DiskUsageUnavailable("host agent not present on this install")
    try:
        data = await host_agent_request("GET", "/v1/disk/usage", timeout=_AGENT_TIMEOUT_S)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.warning("disk usage: host agent read failed: %s", type(exc).__name__)
        raise DiskUsageUnavailable("host agent unreachable") from exc
    if not _valid_report(data):
        raise DiskUsageUnavailable("host agent answered without a disk report")
    out = dict(data)
    out["retention_disk_percent"] = retention_disk_percent()
    out["grow_volume"] = os.environ.get("AMASTAN_GROW_LV", "vg0/docker")
    return out
