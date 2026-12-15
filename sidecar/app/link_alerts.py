"""NIC link alerts from host-agent operstate (W4-OBS C18).

The sidecar never enters the host network namespace: it reads role link status
over the host-agent UDS and publishes catalog events via NotificationService.
"""

from __future__ import annotations

import logging
from typing import Any

from .host_agent_client import host_agent_request
from .notifications.service import get_notification_service

logger = logging.getLogger(__name__)

_ROLE_EVENTS = {
    "management": {
        "down": "network.management_link_down",
        "up": "network.management_link_up",
    },
    "data": {
        "down": "network.data_link_down",
        "up": "network.data_link_up",
    },
}

# Last known down/up per role so we do not republish every health poll.
_last_down: dict[str, bool] = {}


async def fetch_role_link_status() -> dict[str, Any]:
    try:
        payload = await host_agent_request("GET", "/v1/network/link-status")
        if isinstance(payload, dict):
            return payload
    except Exception:
        logger.warning("host-agent link-status read failed", exc_info=True)
    return {
        "management": {"interface": None, "operstate": None, "known": False},
        "data": {"interface": None, "operstate": None, "known": False},
    }


async def reconcile_nic_link_alerts() -> None:
    """Publish / clear catalog events from the latest host-agent link status."""
    status = await fetch_role_link_status()
    svc = get_notification_service()
    for role, events in _ROLE_EVENTS.items():
        row = status.get(role) if isinstance(status.get(role), dict) else {}
        known = bool(row.get("known"))
        if not known:
            continue
        oper = str(row.get("operstate") or "").lower()
        iface = row.get("interface") or "?"
        is_down = oper in ("down", "lowerlayerdown", "notpresent", "dormant")
        was_down = _last_down.get(role)
        if is_down:
            await svc.publish(events["down"], active=True, interface=iface, role=role)
            _last_down[role] = True
        else:
            if was_down:
                await svc.publish(events["down"], active=False, interface=iface, role=role)
                await svc.publish(events["up"], active=True, interface=iface, role=role)
            _last_down[role] = False
