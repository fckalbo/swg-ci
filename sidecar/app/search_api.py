"""Global search for console command palette."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Query

from . import database
from .auth import Identity, get_tenant_key
from .policy_set_scan import iter_set_members
from .rbac import require_role

router = APIRouter(prefix="/api", tags=["search"])


def _safe_regex_fragment(q: str) -> str:
    """Escape user query text for safe use in MongoDB regex filters."""
    return re.escape(q.strip())[:200]


@router.get("/search")
async def global_search(
    q: str = Query("", min_length=1, max_length=200),
    principal: Identity = Depends(require_role("auditor")),
):
    """Global command-palette search across policies, audit, and scripts."""
    from .admin_scripts import SCRIPT_REGISTRY

    tenant = (principal.tenant_id or "global").strip() or "global"
    frag = _safe_regex_fragment(q)
    pattern = re.compile(frag, re.IGNORECASE)

    policies: list[dict[str, Any]] = []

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

    audit_results: list[dict[str, Any]] = []
    mongo_q = {
        "$or": [
            {"action": {"$regex": frag, "$options": "i"}},
            {"user_id": {"$regex": frag, "$options": "i"}},
            {"details.domain": {"$regex": frag, "$options": "i"}},
            {"details.raw_url": {"$regex": frag, "$options": "i"}},
            {"details.url": {"$regex": frag, "$options": "i"}},
        ]
    }
    roles = set(principal.roles or [])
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

    script_results: list[dict[str, Any]] = []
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
            {"id": "policies", "label": "Policies", "items": policies},
            {"id": "audit", "label": "Audit", "items": audit_results},
            {"id": "scripts", "label": "Scripts", "items": script_results},
        ],
    }
