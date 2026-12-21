"""Fleet health of a Computers row, on the server (C-06 / AG-06).

Same rules as the console's ``admin-ui/src/features/computers/lib/fleetHealth.js`` (keep both in
step): the Computers page now pages on the server, so the tiles, the health filter, the search and
the "problems first" order must be computed over every PC here, not over the page the console holds.
Input rows are ``_serialize_endpoint`` output (``proxy_ok``, ``bypass_alert``, ``protection_state``,
``ca_trust``, ``telemetry``, ``desired_state_ack``, ISO ``last_heartbeat``).
"""

from __future__ import annotations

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
HEALTH_FILTERS = frozenset({ON_PATH, SILENT, OFF_PATH, CONTROL_UNREACHABLE, OLD_CERT})
_RANK = {OFF_PATH: 0, CONTROL_UNREACHABLE: 1, SILENT: 2, ON_PATH: 3}
SEARCH_FIELDS = ("hostname", "device_id", "ad_computer_name", "user", "upn", "os_user", "last_ip", "client_ip")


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


def is_off_path(row: dict[str, Any]) -> bool:
    if is_control_unreachable(row):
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
    return True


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
    out: dict[str, Any] = {"total": 0, ON_PATH: 0, SILENT: 0, OFF_PATH: 0, CONTROL_UNREACHABLE: 0, OLD_CERT: 0}
    names: dict[str, list[str]] = {SILENT: [], OFF_PATH: [], CONTROL_UNREACHABLE: []}
    for row in rows:
        out["total"] += 1
        for key in (ON_PATH, SILENT, OFF_PATH, CONTROL_UNREACHABLE, OLD_CERT):
            if matches_health(row, key, now):
                out[key] += 1
                if key in names and len(names[key]) < samples and _host(row):
                    names[key].append(_host(row))
    out["samples"] = names
    return out
