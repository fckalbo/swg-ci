"""Global search for console command palette."""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query

from . import database
from .auth import Identity, get_tenant_key
from .policy_set_scan import iter_set_members
from .rbac import principal_has_required_role, require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["search"])


def _safe_regex_fragment(q: str) -> str:
    """Escape user query text for safe use in MongoDB regex filters."""
    return re.escape(q.strip())[:200]


def _activity_href(term: str) -> str:
    """Activity filtered to ``term`` (C-03): Activity reads ``?q=`` (admin-ui activityLinks.js)."""
    return f"/activity?{urlencode({'q': term})}"


def _helpdesk_only(principal: Identity) -> bool:
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if roles & {"superadmin", "admin", "auditor", "policy_editor", "soc_analyst"}:
        return False
    return "helpdesk" in roles


async def _people_results(frag: str, pattern: re.Pattern[str], tenant: str) -> list[dict[str, Any]]:
    """Console / directory people matches (best-effort; empty when store unavailable)."""
    out: list[dict[str, Any]] = []
    coll = getattr(database, "admin_users_collection", None)
    if coll is not None:
        try:
            cursor = coll.find(
                {
                    "$or": [
                        {"username": {"$regex": frag, "$options": "i"}},
                        {"email": {"$regex": frag, "$options": "i"}},
                        {"display_name": {"$regex": frag, "$options": "i"}},
                    ]
                }
            ).limit(20)
            async for doc in cursor:
                name = str(doc.get("username") or doc.get("email") or "")
                if not name:
                    continue
                out.append(
                    {
                        "kind": "person",
                        "value": name,
                        "href": _activity_href(name),
                    }
                )
        except Exception:
            pass
    return out[:20]


async def _pc_results(q: str, tenant: str) -> list[dict[str, Any]]:
    """Enrolled PC / endpoint matches, through the Computers endpoint search (every PC, no scan cap)."""
    out: list[dict[str, Any]] = []
    try:
        from .pilot.admin_routes import query_endpoints

        page = await query_endpoints(tenant_id=tenant, status="all", q=q, limit=20)
        items = page.get("items") or []
    except Exception:
        logger.warning("global search: PC lookup failed", exc_info=True)
        items = []
    for doc in items:
        hostname = str(doc.get("hostname") or "")
        device_id = str(doc.get("device_id") or doc.get("_id") or "")
        label = hostname or device_id
        out.append(
            {
                "kind": "pc",
                "value": label,
                "href": f"/computers/{device_id}" if device_id else _activity_href(label),
            }
        )
    return out


async def _ip_activity_results(frag: str, pattern: re.Pattern[str], tenant: str, roles: set[str]) -> list[dict[str, Any]]:
    """IP / person activity and why-blocked snippets (no policy / audit / scripts)."""
    out: list[dict[str, Any]] = []
    coll = getattr(database, "mongo_collection", None)
    if coll is None:
        return out
    mongo_q: dict[str, Any] = {
        "$or": [
            {"user_id": {"$regex": frag, "$options": "i"}},
            {"client_ip": {"$regex": frag, "$options": "i"}},
            {"source_hostname": {"$regex": frag, "$options": "i"}},
            {"os_user": {"$regex": frag, "$options": "i"}},
            {"device_id": {"$regex": frag, "$options": "i"}},
        ]
    }
    if "superadmin" not in roles:
        mongo_q["tenant_id"] = tenant
    try:
        cursor = coll.find(mongo_q).sort("_id", -1).limit(20)
        async for doc in cursor:
            user = str(doc.get("user_id") or "").strip()
            ip = str(doc.get("client_ip") or "").strip()
            host = str(doc.get("source_hostname") or "").strip()
            verdict = str(doc.get("verdict") or "").strip()
            reason = str(doc.get("reason") or doc.get("decided_by") or "").strip()
            label = user or ip or host or "activity"
            snippet = " · ".join(p for p in (verdict, reason, ip) if p)[:120]
            kind = "ip" if ip and pattern.search(ip) and not (user and pattern.search(user)) else "activity"
            out.append(
                {
                    "kind": kind,
                    "value": label,
                    "snippet": snippet,
                    "why_blocked": reason if verdict.lower() in {"block", "blocked"} else "",
                    "href": _activity_href(label),
                }
            )
    except Exception:
        pass
    return out[:20]


@router.get("/search")
async def global_search(
    q: str = Query("", min_length=1, max_length=200),
    principal: Identity = Depends(require_role("search_read")),
):
    """Global command-palette search.

    W4-H: ``helpdesk`` may search for a person / PC / IP (and their activity /
    why-blocked) only — never policy lists, overrides, audit, or scripts.
    Helpdesk queries need ≥ 3 characters (same rule as Activity).
    """
    from .admin_scripts import SCRIPT_REGISTRY

    helpdesk = _helpdesk_only(principal)
    if helpdesk and len((q or "").strip()) < 3:
        raise HTTPException(
            status_code=400,
            detail="search must be at least 3 characters",
        )

    tenant = (principal.tenant_id or "global").strip() or "global"
    frag = _safe_regex_fragment(q)
    pattern = re.compile(frag, re.IGNORECASE)
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}

    # People are console accounts only; GET /admin/users is require_role("admin").
    people = (
        await _people_results(frag, pattern, tenant)
        if principal_has_required_role(principal, "admin")
        else []
    )
    # PCs follow the Computers list rule (endpoint_reader), which is narrower than search_read:
    # policy_editor / soc_analyst may search but cannot list Computers, so they get no PCs.
    pcs = (
        await _pc_results((q or "").strip(), tenant)
        if principal_has_required_role(principal, "endpoint_reader")
        else []
    )
    activity = await _ip_activity_results(frag, pattern, tenant, roles)

    if helpdesk:
        return {
            "query": q,
            "groups": [
                {"id": "people", "label": "People", "items": people},
                {"id": "pcs", "label": "PCs", "items": pcs},
                {"id": "activity", "label": "Activity / IPs", "items": activity},
            ],
        }

    # Each group below follows the role of its list API, never only search_read: a row the
    # caller could not get from that list must not appear here either.
    policies: list[dict[str, Any]] = []

    # Allow / block lists and overrides list under require_role("auditor").
    if principal_has_required_role(principal, "auditor"):
        wl_key = get_tenant_key("swg:whitelist", tenant_id=tenant)
        async for d in iter_set_members(wl_key):
            if pattern.search(d):
                policies.append({"kind": "whitelist", "value": d, "href": "/policies?q=" + q})

        bl_key = get_tenant_key("swg:blocklist", tenant_id=tenant)
        async for d in iter_set_members(bl_key):
            if pattern.search(d):
                policies.append({"kind": "blocklist", "value": d, "href": "/policies?q=" + q})

        ov = await database.redis_client.hgetall(get_tenant_key("swg:overrides", tenant_id=tenant))
        for domain, verdict in ov.items():
            if pattern.search(domain) or pattern.search(verdict):
                policies.append({"kind": "override", "value": f"{domain} → {verdict}", "href": "/policies?q=" + q})

    policies = policies[:30]

    # GET /admin/audit is require_role("audit_reader").
    audit_results: list[dict[str, Any]] = []
    if principal_has_required_role(principal, "audit_reader"):
        mongo_q = {
            "$or": [
                {"action": {"$regex": frag, "$options": "i"}},
                {"user_id": {"$regex": frag, "$options": "i"}},
                {"details.domain": {"$regex": frag, "$options": "i"}},
                {"details.raw_url": {"$regex": frag, "$options": "i"}},
                {"details.url": {"$regex": frag, "$options": "i"}},
            ]
        }
        if "superadmin" not in roles:
            mongo_q["tenant_id"] = tenant

        cursor = database.admin_audit_collection.find(mongo_q).sort("timestamp", -1).limit(20)
        async for doc in cursor:
            audit_results.append(
                {
                    "seq": doc.get("seq"),
                    "action": doc.get("action"),
                    "user_id": doc.get("user_id"),
                    "snippet": str(doc.get("details", {}))[:120],
                    "href": f"/audit?q={q}",
                }
            )

    # GET /admin/scripts/registry is require_role("superadmin").
    script_results: list[dict[str, Any]] = []
    if principal_has_required_role(principal, "superadmin"):
        for name, meta in SCRIPT_REGISTRY.items():
            if pattern.search(name) or pattern.search(meta.get("description", "")):
                script_results.append(
                    {
                        "name": name,
                        "description": meta.get("description", ""),
                        "href": f"/scripts?q={q}",
                    }
                )

    return {
        "query": q,
        "groups": [
            {"id": "people", "label": "People", "items": people},
            {"id": "pcs", "label": "PCs", "items": pcs},
            {"id": "activity", "label": "Activity / IPs", "items": activity},
            {"id": "policies", "label": "Policies", "items": policies},
            {"id": "audit", "label": "Audit", "items": audit_results},
            {"id": "scripts", "label": "Scripts", "items": script_results},
        ],
    }
