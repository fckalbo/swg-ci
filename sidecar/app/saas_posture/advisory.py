"""Read-only Access Outside advisory for SharePoint-ish hosts (never writes grants)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from ..access import store as access_store

SHAREPOINT_HINTS = ("sharepoint.com", "onedrive.com", "office.com", "microsoftonline.com")


def _host(url_or_host: str | None) -> str | None:
    if not url_or_host:
        return None
    raw = str(url_or_host).strip().lower()
    if "://" in raw:
        try:
            raw = (urlparse(raw).hostname or "").lower()
        except Exception:
            return None
    return raw.rstrip(".") or None


def _is_m365_host(host: str | None) -> bool:
    if not host:
        return False
    return any(host == h or host.endswith("." + h) for h in SHAREPOINT_HINTS)


async def outside_allow_for_finding(
    tenant_id: str,
    *,
    web_url: str | None = None,
    host: str | None = None,
) -> dict[str, Any]:
    """Advisory: whether Access Outside has an allow grant touching this M365 host."""
    h = _host(host) or _host(web_url)
    honesty = (
        "Read-only advisory from access_grants (Outside). "
        "Does not write grants, does not call Graph, does not remediate."
    )
    if not _is_m365_host(h):
        return {
            "host": h,
            "outside_allow": False,
            "matched_grants": [],
            "honesty": honesty,
            "detail": "host is not a known M365/SharePoint pattern",
        }
    try:
        grants = await access_store.list_grants(tenant_id, limit=500)
    except Exception:
        grants = []
    matched: list[dict[str, Any]] = []
    for g in grants:
        d = g.to_dict() if hasattr(g, "to_dict") else (g if isinstance(g, dict) else {})
        if not d.get("enabled", True):
            continue
        if str(d.get("effect") or "allow").lower() != "allow":
            continue
        ref = d.get("system_ref") or {}
        kind = str(ref.get("kind") or "").lower()
        sid = str(ref.get("id") or "").lower()
        name = str(d.get("system_name") or "").lower()
        blob = f"{kind} {sid} {name}"
        if h and (h in sid or h in name or "sharepoint" in blob or "onedrive" in blob or "m365" in blob):
            matched.append(
                {
                    "grant_id": d.get("grant_id"),
                    "system_ref": ref,
                    "system_name": d.get("system_name"),
                    "group_ref": d.get("group_ref"),
                }
            )
    return {
        "host": h,
        "outside_allow": bool(matched),
        "matched_grants": matched[:10],
        "honesty": honesty,
        "detail": (
            f"{len(matched)} Outside allow grant(s) touch this host pattern"
            if matched
            else "No Outside allow grant matched — advisory only"
        ),
    }
