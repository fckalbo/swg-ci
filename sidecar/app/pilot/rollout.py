"""Per-PC roll-out view: enrolled, refused, never_seen (directory union)."""

from __future__ import annotations

import logging
from typing import Any

from . import store
from .hostname_match import normalize_hostname

logger = logging.getLogger(__name__)

ROLLOUT_MAX_PAGE_SIZE = 100
_ROLLOUT_STATES = frozenset({"enrolled", "refused", "never_seen"})


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


async def load_directory_computers(*, tenant_id: str = "global") -> dict[str, Any]:
    """Load AD/LDAP computer rows when available. Never invent enrolment state."""
    try:
        from ..directory_sync.store import PolicyUnreadable, load_policy, load_snapshot

        snapshot = await load_snapshot(tenant_id)
        if snapshot is not None and snapshot.computers:
            bases = snapshot.selected_ou_dns
            if not bases:
                # W11 round 6: the policy only labels a snapshot without its own OUs. Unreadable fails closed
                # (enrolled and refused only, a named error), never the default policy or a live read instead.
                try:
                    bases = (await load_policy(tenant_id)).selected_ou_dns
                except PolicyUnreadable as exc:
                    logger.warning("rollout directory: %s", exc)
                    return {"ok": False, "error": "directory_policy_unreadable", "detail": str(exc)[:200],
                            "computers": []}
            computers = [
                {
                    "name": rec.name,
                    "dns_hostname": rec.dns_hostname,
                    "ou": ",".join(bases) if bases else "",
                    "operating_system": getattr(rec, "operating_system", "") or "",
                }
                for rec in snapshot.computers
            ]
            return {"ok": True, "computers": computers, "source": "snapshot"}
    except Exception:
        logger.info("rollout directory snapshot unavailable", exc_info=True)

    try:
        from ..admin_directory_computers import _fetch_ldap_computers

        query, _last_sync = await _fetch_ldap_computers(search="")
        computers = [
            {
                "name": str(c.get("name") or ""),
                "dns_hostname": str(c.get("dns_hostname") or ""),
                "ou": str(getattr(query, "computers_dn", "") or ""),
                "operating_system": str(c.get("operating_system") or ""),
            }
            for c in (query.rows or [])
        ]
        return {"ok": True, "computers": computers, "source": "ldap"}
    except Exception as exc:
        detail = str(getattr(exc, "detail", None) or exc)
        code = "directory_unreachable"
        status = getattr(exc, "status_code", None)
        if status in (409, 404) or "not configured" in detail.lower() or "sso" in detail.lower():
            code = "directory_not_configured"
        logger.info("rollout directory load failed: %s", code)
        return {"ok": False, "error": code, "detail": detail[:200], "computers": []}


def _host_keys_for_computer(computer: dict[str, Any]) -> set[str]:
    keys = {
        normalize_hostname(str(computer.get("name") or "")),
        normalize_hostname(str(computer.get("dns_hostname") or "")),
    }
    keys.discard("")
    return keys


async def build_rollout_page(
    *,
    tenant_id: str = "global",
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """Union of directory computers, enrolled registry and latest refusals."""
    size = max(1, min(int(page_size or 50), ROLLOUT_MAX_PAGE_SIZE))
    page_n = max(1, int(page or 1))

    directory = await load_directory_computers(tenant_id=tenant_id)
    endpoints = await store.list_endpoints(tenant_id=tenant_id, skip=0, limit=5000, status="all")
    refusals = await store.latest_refusals_by_hostname(tenant_id=tenant_id)

    enrolled_by_host: dict[str, dict[str, Any]] = {}
    for ep in endpoints:
        if str(ep.get("status") or "") not in ("active", "inactive", "replaced"):
            # Still show active seats; archive-only revoked stay out of roll-out progress.
            pass
        if str(ep.get("status") or "") != "active":
            continue
        key = normalize_hostname(str(ep.get("hostname") or ""))
        if key and key not in enrolled_by_host:
            enrolled_by_host[key] = ep

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    if directory.get("ok"):
        for computer in directory.get("computers") or []:
            keys = _host_keys_for_computer(computer)
            if not keys:
                continue
            primary = next(iter(keys))
            if primary in seen:
                continue
            seen.add(primary)
            ep = next((enrolled_by_host[k] for k in keys if k in enrolled_by_host), None)
            refusal = next((refusals[k] for k in keys if k in refusals), None)
            ou = str(computer.get("ou") or "")
            display = normalize_hostname(str(computer.get("dns_hostname") or computer.get("name") or primary))
            if ep is not None:
                rows.append(
                    {
                        "hostname": display or primary,
                        "ou": ou,
                        "state": "enrolled",
                        "last_seen": _iso(ep.get("last_heartbeat")),
                        "device_id": ep.get("device_id"),
                        "reason": None,
                        "since": _iso(ep.get("enrolled_at") or ep.get("last_heartbeat")),
                    }
                )
            elif refusal is not None:
                rows.append(
                    {
                        "hostname": display or primary,
                        "ou": ou,
                        "state": "refused",
                        "reason": refusal.get("reason"),
                        "since": _iso(refusal.get("ts")),
                        "last_seen": None,
                        "device_id": None,
                    }
                )
            else:
                rows.append(
                    {
                        "hostname": display or primary,
                        "ou": ou,
                        "state": "never_seen",
                        "reason": None,
                        "since": None,
                        "last_seen": None,
                        "device_id": None,
                    }
                )
    else:
        # Directory missing: enrolled + refused only — never treat as all enrolled.
        for key, ep in enrolled_by_host.items():
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "hostname": key,
                    "ou": "",
                    "state": "enrolled",
                    "last_seen": _iso(ep.get("last_heartbeat")),
                    "device_id": ep.get("device_id"),
                    "reason": None,
                    "since": _iso(ep.get("enrolled_at") or ep.get("last_heartbeat")),
                }
            )
        for key, refusal in refusals.items():
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "hostname": key,
                    "ou": "",
                    "state": "refused",
                    "reason": refusal.get("reason"),
                    "since": _iso(refusal.get("ts")),
                    "last_seen": None,
                    "device_id": None,
                }
            )

    # Enrolled hosts not in the directory list still appear.
    for key, ep in enrolled_by_host.items():
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "hostname": key,
                "ou": "",
                "state": "enrolled",
                "last_seen": _iso(ep.get("last_heartbeat")),
                "device_id": ep.get("device_id"),
                "reason": None,
                "since": _iso(ep.get("enrolled_at") or ep.get("last_heartbeat")),
            }
        )

    for row in rows:
        if row["state"] not in _ROLLOUT_STATES:
            row["state"] = "never_seen"

    rows.sort(key=lambda r: (r["state"] != "refused", r["state"] != "never_seen", r["hostname"]))
    total = len(rows)
    start = (page_n - 1) * size
    page_rows = rows[start : start + size]
    enrolled_n = sum(1 for r in rows if r["state"] == "enrolled")
    refused_n = sum(1 for r in rows if r["state"] == "refused")
    waiting_n = sum(1 for r in rows if r["state"] == "never_seen")
    directory_total = len(directory.get("computers") or []) if directory.get("ok") else None

    return {
        "directory": {
            "ok": bool(directory.get("ok")),
            "error": directory.get("error"),
            "source": directory.get("source"),
        },
        "summary": {
            "enrolled": enrolled_n,
            "refused": refused_n,
            "never_seen": waiting_n,
            "directory_total": directory_total,
        },
        "items": page_rows,
        "page": page_n,
        "page_size": size,
        "total": total,
    }
