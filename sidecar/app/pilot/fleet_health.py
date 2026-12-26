"""Fleet health of a Computers row, on the server (C-06 / AG-06).

Same rules as the console's ``admin-ui/src/features/computers/lib/fleetHealth.js`` (keep both in
step): the Computers page now pages on the server, so the tiles, the health filter, the search and
the "problems first" order must be computed over every PC here, not over the page the console holds.
Input rows are ``_serialize_endpoint`` output (``proxy_ok``, ``bypass_alert``, ``protection_state``,
``ca_trust``, ``telemetry``, ``desired_state_ack``, ISO ``last_heartbeat``, and the AG-07 fields
``refused``, ``needs_agent_update``, ``no_gateway``, ``desired_proxy_mode``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

SILENT_DAYS = 3
_DAY_S = 86400.0

ON_PATH = "onPath"
SILENT = "silent"
OFF_PATH = "offPath"
CONTROL_UNREACHABLE = "controlUnreachable"
OLD_CERT = "oldCert"
NEEDS_AGENT_UPDATE = "needsAgentUpdate"
REFUSING_ORDERS = "refusingOrders"
AGENT_REFUSING = "agentRefusing"
HEALTH_FILTERS = frozenset({ON_PATH, SILENT, OFF_PATH, CONTROL_UNREACHABLE, OLD_CERT, AGENT_REFUSING})
_RANK = {OFF_PATH: 0, CONTROL_UNREACHABLE: 1, SILENT: 2, NEEDS_AGENT_UPDATE: 3, REFUSING_ORDERS: 3, ON_PATH: 4}

# The Linux pack's system codes in the ack's refused list (admin-ui computers/lib/unsupportedOs.js):
# what the agent cannot do on this system, or should do and cannot right now. Not refusals. Anchored,
# two segments, matched whole (fullmatch: "$" alone would accept a trailing newline). Kept in step
# with the console by tests/fixtures/fleet-health/parity.json.
_UNSUPPORTED_RE = re.compile(r"[a-z][a-z0-9_]*:unsupported_[a-z0-9_]+")
_ERROR_RE = re.compile(r"[a-z][a-z0-9_]*:error_[a-z0-9_]+")
SEARCH_FIELDS = ("hostname", "device_id", "ad_computer_name", "user", "upn", "os_user", "last_ip", "client_ip")
# W7-LINUX row 24: the Computers OS filter (``?os=``), exact match on the normalised family.
OS_FILTERS = frozenset({"windows", "linux", "macos", "unknown"})


def _heartbeat_ts(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _bootstrap_only(doc: Any) -> bool:
    return isinstance(doc, dict) and doc.get("bootstrap_only") is True


def is_control_unreachable(row: dict[str, Any]) -> bool:
    return _bootstrap_only(row.get("telemetry")) or _bootstrap_only(row.get("desired_state_ack"))


def refused_code_class(code: str) -> str:
    """``unsupported`` | ``error`` | ``refusal``. Anything not a system code, known or not, is a refusal."""
    if _UNSUPPORTED_RE.fullmatch(code):
        return "unsupported"
    if _ERROR_RE.fullmatch(code):
        return "error"
    return "refusal"


def refused_orders(row: dict[str, Any]) -> list[str]:
    """AG-07: the orders the PC's last ack refused (``refused``), without the Linux pack's system codes."""
    refused = row.get("refused")
    if not isinstance(refused, list):
        return []
    return [c for c in refused if isinstance(c, str) and c and refused_code_class(c) == "refusal"]


def needs_agent_update(row: dict[str, Any]) -> bool:
    """AG-07: the agent has not pinned this appliance, so it refuses CA and package changes."""
    return row.get("needs_agent_update") is True


def is_agent_refusing(row: dict[str, Any]) -> bool:
    return needs_agent_update(row) or bool(refused_orders(row))


def refuses_network(row: dict[str, Any]) -> bool:
    """The agent refused the proxy order: proxy_ok=false then says nothing about a change on the PC."""
    return any(c.startswith("network:") for c in refused_orders(row))


def is_no_gateway(row: dict[str, Any]) -> bool:
    """The appliance has no client gateway address (proxy_mode "none"): the PC has no proxy."""
    return row.get("no_gateway") is True or row.get("desired_proxy_mode") == "none"


def is_off_path(row: dict[str, Any]) -> bool:
    if is_control_unreachable(row):
        return False
    if is_no_gateway(row):
        return True
    if refuses_network(row):
        return False
    return bool(row.get("bypass_alert")) or row.get("proxy_ok") is False or row.get("protection_state") == "endpoint_only"


def is_silent(row: dict[str, Any], now: float) -> bool:
    if is_off_path(row) or is_control_unreachable(row):
        return False
    hb = _heartbeat_ts(row.get("last_heartbeat"))
    if hb is None:
        return True
    return now - hb >= SILENT_DAYS * _DAY_S


def is_old_cert(row: dict[str, Any]) -> bool:
    return str(row.get("ca_trust") or "").lower() in ("stale", "old")


def path_status(row: dict[str, Any], now: float) -> str:
    if is_off_path(row):
        return OFF_PATH
    if is_control_unreachable(row):
        return CONTROL_UNREACHABLE
    if is_silent(row, now):
        return SILENT
    if needs_agent_update(row):
        return NEEDS_AGENT_UPDATE
    if is_agent_refusing(row):
        return REFUSING_ORDERS
    return ON_PATH


def matches_health(row: dict[str, Any], health: str, now: float) -> bool:
    if health == ON_PATH:
        return path_status(row, now) == ON_PATH and not is_old_cert(row)
    if health == SILENT:
        return is_silent(row, now)
    if health == OFF_PATH:
        return is_off_path(row)
    if health == CONTROL_UNREACHABLE:
        return is_control_unreachable(row)
    if health == OLD_CERT:
        return is_old_cert(row)
    if health == AGENT_REFUSING:
        return is_agent_refusing(row)
    return True


def os_family(row: dict[str, Any]) -> str:
    """The PC's OS family, by the console's rule (``ComputersFleetPage.jsx`` ``osLabel``).

    "windows" / "linux" anywhere in the reported value (enrolment, else heartbeat telemetry; the
    alert rule of ``browser_catalog/reachability.py``), "darwin" / "macos" for macOS. Anything
    else, or nothing, is "unknown": never guessed.
    """
    telem = row.get("telemetry") or {}
    value = str(row.get("os") or telem.get("os") or "").strip().lower()
    if "windows" in value:
        return "windows"
    if "linux" in value:
        return "linux"
    if "darwin" in value or "macos" in value:
        return "macos"
    return "unknown"


def matches_os(row: dict[str, Any], family: str) -> bool:
    return not family or os_family(row) == family


def matches_search(row: dict[str, Any], q: str) -> bool:
    needle = (q or "").strip().lower()
    if not needle:
        return True
    return any(needle in str(row.get(f) or "").lower() for f in SEARCH_FIELDS)


def problems_first_key(row: dict[str, Any], now: float) -> tuple[int, int, float]:
    hb = _heartbeat_ts(row.get("last_heartbeat")) or 0.0
    return (_RANK[path_status(row, now)], 0 if is_old_cert(row) else 1, -hb)


def _host(row: dict[str, Any]) -> str:
    return str(row.get("hostname") or row.get("device_id") or "")


def health_counts(rows: Iterable[dict[str, Any]], now: float, *, samples: int = 2) -> dict[str, Any]:
    """Tile counts over every row, with the first hostnames of the problem tiles."""
    keys = (ON_PATH, SILENT, OFF_PATH, CONTROL_UNREACHABLE, OLD_CERT, AGENT_REFUSING)
    out: dict[str, Any] = {"total": 0, **{key: 0 for key in keys}}
    names: dict[str, list[str]] = {SILENT: [], OFF_PATH: [], CONTROL_UNREACHABLE: [], AGENT_REFUSING: []}
    for row in rows:
        out["total"] += 1
        for key in keys:
            if matches_health(row, key, now):
                out[key] += 1
                if key in names and len(names[key]) < samples and _host(row):
                    names[key].append(_host(row))
    out["samples"] = names
    return out


def os_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    """PCs per OS family (``os_family``) over ``rows``: the console offers an OS filter only for a
    family with at least one PC (W7-LINUX round 6). Every family is present, 0 when none."""
    out = dict.fromkeys(("windows", "linux", "macos", "unknown"), 0)
    for row in rows:
        out[os_family(row)] += 1
    return out
