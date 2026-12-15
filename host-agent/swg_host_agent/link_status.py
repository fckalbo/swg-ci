"""Link (carrier) state for management and data role interfaces (W4-OBS C18).

Reads ``/sys/class/net/<if>/operstate`` on the host. The sidecar must call this
via the host-agent UDS — it must not receive the host network namespace.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import state as st

SYS_CLASS_NET = Path("/sys/class/net")


def read_operstate(interface: str | None, *, sys_root: Path | None = None) -> str | None:
    if not interface:
        return None
    root = sys_root if sys_root is not None else SYS_CLASS_NET
    path = root / interface / "operstate"
    try:
        return path.read_text(encoding="utf-8").strip().lower() or None
    except OSError:
        return None


def applied_role_interfaces() -> dict[str, str | None]:
    """Interface names for management and data roles from the applied network doc."""
    doc = st.read_applied() or st.read_desired()
    if doc is None:
        return {"management": None, "data": None}
    mgmt = getattr(doc.management, "interface", None) if doc.management else None
    data = None
    if getattr(doc, "data", None) is not None:
        data = getattr(doc.data, "interface", None)
    return {
        "management": (str(mgmt).strip() or None) if mgmt else None,
        "data": (str(data).strip() or None) if data else None,
    }


def collect_role_link_status(*, sys_root: Path | None = None) -> dict[str, Any]:
    roles = applied_role_interfaces()
    out: dict[str, Any] = {}
    for role, iface in roles.items():
        oper = read_operstate(iface, sys_root=sys_root) if iface else None
        known = bool(iface) and oper is not None
        out[role] = {
            "interface": iface,
            "operstate": oper if known else None,
            "known": known,
        }
    return out
