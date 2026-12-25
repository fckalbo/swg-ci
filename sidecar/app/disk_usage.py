"""W4-HW-d: System › Service status disk card (volumes, what fills them, 80/90% alerts).

The appliance's disks are measured on the host by amastan-agent (``GET /v1/disk/usage``,
``appliance-cli/internal/diskusage``). The sidecar never measures them itself: its filesystem
is its container overlay, so a statvfs here reads the Docker volume and a walk here finds the
container's own files, not the appliance's. When the agent cannot answer, the card says so
instead of showing a number.

There is no "keep logs/activity within X% of the disk" cap: nothing on the appliance enforced
RETENTION_DISK_PERCENT, so the card no longer reports one. Old data is removed by age only
(activity janitor and Mongo TTL indexes; System › Settings › Retention).
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from . import config
from .host_agent_client import host_agent_request

logger = logging.getLogger(__name__)

WARN_PERCENT = 80
CRIT_PERCENT = 90
# The volume amastan-grow-later / amastan-grow-root grow (W9-SEC1 R3: fixed, no AMASTAN_GROW_LV).
GROW_VOLUME = "vg0/docker"

_AGENT_TIMEOUT_S = 20.0


class DiskUsageUnavailable(Exception):
    """The host agent could not report the appliance's disks."""


def _valid_report(data: Any) -> bool:
    if not isinstance(data, dict) or data.get("source") != "host":
        return False
    vols = data.get("volumes")
    return isinstance(vols, list) and isinstance(data.get("by_category"), dict)


async def fetch_disk_usage() -> dict[str, Any]:
    """The host agent's disk report plus the grow volume name."""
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
    out["grow_volume"] = GROW_VOLUME
    return out
