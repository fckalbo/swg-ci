"""Pure helpers for Admin DLP events list filters (Wave 1b)."""

from __future__ import annotations

from typing import Any

# Default Compliance view: not every ALLOW/log scan.
_VIOLATION_RISK = ("block", "justify", "alert")


def _ci_in(values: tuple[str, ...] | list[str]) -> dict[str, Any]:
    expanded: list[str] = []
    for v in values:
        s = str(v).strip()
        if not s:
            continue
        expanded.extend([s.lower(), s.upper(), s.capitalize()])
    # Preserve order, drop dups
    seen: set[str] = set()
    out: list[str] = []
    for x in expanded:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return {"$in": out}


def build_dlp_events_match(
    *,
    base: dict[str, Any] | None = None,
    view: str | None = "violations",
    verdict: str | None = None,
    channel: str | None = None,
    rule: str | None = None,
    scan_path: str | None = None,
    user_id: str | None = None,
    device_id: str | None = None,
    dest_class: str | None = None,
    sensitivity_class: str | None = None,
    risk_action: str | None = None,
) -> dict[str, Any]:
    """Build a Mongo match dict for GET /api/v1/admin/dlp/events.

    ``view=violations`` (default) keeps block/justify/alert (+ BLOCK verdict).
    ``view=all`` returns the full ledger for the time window.
    """
    q: dict[str, Any] = dict(base or {})

    v = (view or "violations").strip().lower()
    if v in ("violations", "violation", ""):
        q["$or"] = [
            {"risk_action": _ci_in(_VIOLATION_RISK)},
            {"verdict": _ci_in(("block",))},
        ]
    # view=all → no risk/verdict constraint unless explicit filters below

    if verdict and verdict.strip().lower() not in ("all", ""):
        q["verdict"] = _ci_in((verdict.strip(),))
    if channel and channel.strip().lower() not in ("all", ""):
        q["channel"] = channel.strip().lower()
    if rule and rule.strip():
        q["triggered_rule"] = rule.strip()
    if scan_path and scan_path.strip().lower() not in ("all", ""):
        q["scan_path"] = scan_path.strip()
    if user_id and user_id.strip():
        q["user_id"] = user_id.strip()
    if device_id and device_id.strip():
        q["device_id"] = device_id.strip()
    if dest_class and dest_class.strip().lower() not in ("all", ""):
        q["dest_class"] = dest_class.strip().lower()
    if sensitivity_class and sensitivity_class.strip().lower() not in ("all", ""):
        q["sensitivity_class"] = sensitivity_class.strip()
    if risk_action and risk_action.strip().lower() not in ("all", ""):
        q["risk_action"] = _ci_in((risk_action.strip(),))

    return q
