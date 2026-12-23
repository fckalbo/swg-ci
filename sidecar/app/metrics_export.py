"""W9-2: metrics for the customer's Prometheus (design §1, §2.1, §5).

* ``GET /metrics-export/federate-check``: the check nginx's ``auth_request`` asks before ``/federate``
  (TLS management listener only). A live ``metrics_read`` token gets 200 and the header
  ``X-Amastan-Federate-Query``: one exact ``match[]={__name__="<name>"}`` per series of the token's pull
  profile, nothing else. Anything else gets 401. A control route: 404 on the data ports.
* ``GET /admin/metrics-export/owner-tokens/{username}``: how many customer metrics feeds stop when that
  owner's password is reset (ruling Q2).
* ``GET /admin/metrics-export/destinations``: one status list (§2.1, §4.6): pull tokens with their last
  use and last refusal, and the push destinations with their delivery (``metrics_push.push_status``).

What may be exported is ``metrics_profiles`` (the closed table, §5.1).
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from . import api_tokens, database
from .auth import Identity
from .enrol_jwt_guard import _METRIC_PREFIXES
from .metrics_profiles import EXPORT_LABELS, FEDERATE_PROFILES, PUSH_PROFILES
from .rbac import require_role

router = APIRouter()

CHECK_PATH = "/metrics-export/federate-check"
FEDERATE_QUERY_HEADER = "X-Amastan-Federate-Query"
_WWW_AUTH = {"WWW-Authenticate": 'Bearer realm="Amastan metrics"'}

# Push (remote_write) and pull (/federate) series per profile; allowed label names per series.
EXPORT_PROFILES = PUSH_PROFILES
__all__ = ["EXPORT_LABELS", "EXPORT_PROFILES", "FEDERATE_PROFILES", "FORBIDDEN_LABEL_NAMES", "PATH_LABEL_VALUES"]

# No exported series may carry one of these label names (R4).
FORBIDDEN_LABEL_NAMES = frozenset(
    {
        "user",
        "username",
        "user_id",
        "upn",
        "email",
        "principal",
        "sub",
        "owner",
        "url",
        "uri",
        "path_full",
        "query",
        "host_path",
        "client_ip",
        "src_ip",
        "device_name",
        "hostname",
        "computer",
    }
)

# `path` is allowed because every value is bounded; each family's values are pinned (ruling Q7).
PATH_LABEL_VALUES: dict[str, frozenset[str]] = {
    "swg_classify_path": frozenset({"policy_hit", "cache_hit", "ml_path"}),
    "swg_classify_channel": frozenset({"policy_hit", "fast_path", "no_ai_unknown", "ml_path"}),
    "swg_triage_path": frozenset({"milvus_only", "full_parallel", "direct_allow", "direct_block"}),
    "swg_pilot_device_jwt_requests": frozenset({*_METRIC_PREFIXES, "/pilot/other", "other"}),
}


def federate_query(profile: str) -> str:
    """URL-encoded ``match[]`` list for a pull profile: exact ``__name__`` selectors only."""
    names = FEDERATE_PROFILES.get(profile) or FEDERATE_PROFILES["operations"]
    return urlencode([("match[]", f'{{__name__="{name}"}}') for name in names])


def _bearer(request: Request) -> str:
    raw = (request.headers.get("authorization") or "").strip()
    if raw[:7].lower() != "bearer ":
        return ""
    return raw[7:].strip()


@router.get(CHECK_PATH, include_in_schema=False)
async def federate_check(request: Request) -> Response:
    token = _bearer(request)
    principal = await api_tokens.resolve_metrics_token(request, token) if token else None
    if principal is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="metrics token required", headers=_WWW_AUTH)
    profile = str(principal.claims.get("privacy_profile") or "operations")
    return Response(status_code=200, headers={FEDERATE_QUERY_HEADER: federate_query(profile)})


async def _live_metrics_tokens(owner: str | None = None, *, include_expired: bool = False) -> list[dict[str, Any]]:
    coll = database.authenticated_collection("api_tokens")
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    now = time.time()
    query: dict[str, Any] = {"scope": api_tokens.SCOPE_METRICS, "revoked_at": None}
    if owner is not None:
        query["username"] = owner
    rows = []
    async for doc in coll.find(query):
        if api_tokens.token_scope(doc) != api_tokens.SCOPE_METRICS or doc.get("revoked_at") is not None:
            continue
        if float(doc.get("expires_at") or 0) <= now and not include_expired:
            continue
        if owner is not None and doc.get("username") != owner:
            continue
        rows.append(doc)
    return rows


@router.get("/admin/metrics-export/owner-tokens/{username}")
async def owner_metrics_tokens(username: str, principal: Identity = Depends(require_role("admin"))) -> dict:
    """Live customer metrics tokens of one owner (console tokens do not count)."""
    del principal
    return {"username": username, "metrics_tokens": len(await _live_metrics_tokens(username))}


@router.get("/admin/metrics-export/destinations")
async def metrics_destinations(principal: Identity = Depends(require_role("superadmin"))) -> dict:
    """Pull tokens (unrevoked, expired ones flagged) with last use and last refusal, and push (§4.5)."""
    from .metrics_push import push_status

    api_tokens.require_interactive_session(principal)
    now = time.time()
    pull = [
        {
            "token_id": d.get("token_id"),
            "name": d.get("name"),
            "prefix": d.get("prefix"),
            "privacy_profile": d.get("privacy_profile") or "operations",
            "username": d.get("username"),
            "expires_at": d.get("expires_at"),
            "last_used_at": d.get("last_used_at"),
            "last_used_ip": d.get("last_used_ip"),
            "last_refused_at": d.get("last_refused_at"),
            "last_refused_reason": d.get("last_refused_reason"),
            "expired": float(d.get("expires_at") or 0) <= now,
        }
        for d in await _live_metrics_tokens(include_expired=True)
    ]
    try:
        push: dict[str, Any] = await push_status()
    except HTTPException:
        push = {"available": False, "destinations": []}
    return {"pull": pull, "push": push}
