"""Revocable console API tokens (F-057): ``Authorization: Bearer amst_<...>``.

A token is for automation, not for administering people. Creating, listing and
revoking tokens — and every account / role / password / second-step / console-security
route — requires an interactive session that has passed the second step when one
is required. Effective role at each use is the lower of the token's role and its
creator's **current** role; the token stops when the creator is disabled, deleted,
demoted below it, password-reset, or has its second step reset or turned on.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from starlette.routing import compile_path

from . import admin_audit_chain, database, login_throttle
from .admin_rate_limit import with_write_limit
from .audit_chain import write_audit_entry
from .auth import Identity
from .http_client_ip import _parse_ip, console_client_ip
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter()
_TOKEN_PREFIX = "amst_"
_DEFAULT_TTL_DAYS = 90
_MAX_TTL_DAYS = 365
_ROLE_RANK = {"auditor": 1, "policy_editor": 1, "admin": 2, "superadmin": 3}
# W9-2: a token has a scope. "console" (the default; an absent field means console) works on /admin and
# /api as before. "metrics_read" has no role and works only on the federate check route
# (resolve_metrics_token). One store, one revoke list (ruling Q2).
SCOPE_CONSOLE = "console"
SCOPE_METRICS = "metrics_read"
PRIVACY_PROFILES = ("operations", "blocks_incidents")

# Interactive-session-only prefixes (P1-1). Tokens never call these, whatever their role.
# The walk-the-routes test fails when a new mutating route under these prefixes is
# reachable with a token (deny is enforced in admin_identity / require_interactive_session).
TOKEN_INTERACTIVE_ONLY_PREFIXES: tuple[str, ...] = (
    "/admin/users",
    "/admin/console-security",
    "/admin/api-tokens",
    "/api/auth/totp",
    "/api/auth/forced-password-change",
    "/api/user/change-password",
    # W2-G: acknowledging unfinished changes in the admin trail is a superadmin's own act.
    "/admin/audit/incomplete",
    # W4-U (CTO ruling): uploading, checking, installing or rolling back appliance software is
    # a superadmin's own act at the console. GET /api/update/status stays token-readable.
    "/api/update/upload",
    "/api/update/verify",
    "/api/update/start",
    "/api/update/rollback",
    # W11 A38 (B-160), same ruling as W4-U: making, downloading, uploading, checking or restoring a
    # configuration backup is a superadmin's own act at the console: every route under /api/backup/
    # (verify reads the backup content and writes trail rows). GET /api/backups (metadata only) stays
    # token-readable: the trailing slash keeps it out of the match.
    "/api/backup/",
)

# W11 A38b (CTO ruling W11 role table #10): a superadmin write changes trust, the network, the licence or
# identity, or destroys evidence: a superadmin's own act at the console, so tokens never call these, whatever
# their role. Exact (method, path template) pairs, not prefixes: the GET on the same path, and every other
# route, keep their own rule. Templates use the router's syntax (``compile_path``): ``{name}`` is one segment,
# ``{name:path}`` the rest; a trailing slash matches as the router matches it (the router redirects to the
# exact path, which is checked, or answers 405). role_table fails on a token-allowed superadmin write that is neither here nor in
# role_table.SUPERADMIN_WRITE_TOKEN_ALLOWED.
TOKEN_INTERACTIVE_ONLY_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("PUT", "/admin/email/config"),
        ("PUT", "/admin/identity/broker"),
        ("DELETE", "/admin/identity/broker"),
        ("POST", "/admin/identity/broker/apply"),
        ("POST", "/admin/identity/broker/disable"),
        ("POST", "/admin/identity/broker/enable"),
        ("POST", "/admin/identity/broker/test"),
        ("POST", "/admin/identity/kerberos/configure"),
        ("POST", "/admin/identity/kerberos/keytab"),
        ("DELETE", "/admin/identity/kerberos/keytab"),
        ("POST", "/admin/identity/kerberos/rotate"),
        ("POST", "/admin/identity/kerberos/spnego-probe"),
        ("PUT", "/admin/license/activate"),
        ("DELETE", "/admin/license/activate"),
        ("POST", "/admin/license/clock/reset"),
        ("POST", "/admin/mail/chat"),
        ("DELETE", "/admin/mail/chat/{index}"),
        ("PUT", "/admin/mail/chat/{index}"),
        ("PUT", "/admin/mail/chat/{index}/privacy"),
        ("PUT", "/admin/mail/pagerduty"),
        ("DELETE", "/admin/mail/pagerduty"),
        ("POST", "/admin/mail/pagerduty/test"),
        ("PUT", "/admin/mail/settings"),
        ("PUT", "/admin/mail/snmp"),
        ("PUT", "/admin/mail/sync"),
        ("POST", "/admin/models/{model_name}/import"),
        ("POST", "/admin/models/{model_name}/reload"),
        ("POST", "/admin/network/apply"),
        ("POST", "/admin/network/confirm"),
        ("POST", "/admin/network/rollback"),
        ("PUT", "/admin/network/client-gateway"),
        ("PUT", "/admin/network/desired"),
        ("PUT", "/admin/network/internet-check"),
        ("DELETE", "/admin/network/internet-check"),
        ("POST", "/admin/network/internet-check/test"),
        ("PUT", "/admin/network/intranet-cidrs"),
        ("PUT", "/admin/notifications/shared"),
        ("DELETE", "/admin/notifications/shared/{doc_id:path}"),
        ("PUT", "/admin/preferences/admin-ui/name"),
        ("POST", "/admin/preferences/ssh/bundle"),
        ("POST", "/admin/scripts/{script_name}"),
        ("POST", "/admin/scripts/{script_name}/run"),
        ("POST", "/admin/selftest/run"),
        ("PUT", "/api/admin/dashboard/defaults/{role}"),
        ("POST", "/api/dashboard/disk-grow"),
        ("POST", "/api/logs/delete"),
        ("POST", "/api/logs/loki/purge"),
        ("PUT", "/api/v1/admin/identity/console-role-map"),
        ("DELETE", "/api/v1/admin/identity/console-role-map"),
        ("PUT", "/api/v1/admin/scan/settings"),
        ("PUT", "/api/v1/security/casb/access-mode"),
        # W11 slice 4 (D9, E-25, T-R-02): person and group web rules are written at the console only
        # (policy_editor gate). The reads stay token-readable.
        ("POST", "/api/v1/identity/rules"),
        ("PATCH", "/api/v1/identity/rules/{rule_id}"),
        ("DELETE", "/api/v1/identity/rules/{rule_id}"),
        # Round 2b (D1): who accepted a person rule that gives more than the person's groups (admin gate).
        ("POST", "/api/v1/identity/rules/{rule_id}/acknowledge"),
        # W10 A9 (B-124): staging, confirming or aborting a new CA changes trust: a superadmin's own act
        # at the console (the gate is superadmin since W10 ca-certs). The CA reads stay token-readable.
        ("POST", "/admin/certificates/ca/rotate/start"),
        ("POST", "/admin/certificates/ca/rotate/confirm"),
        ("POST", "/admin/certificates/ca/rotate/abort"),
    }
)
_INTERACTIVE_ONLY_ROUTE_PATTERNS: tuple[tuple[str, Any], ...] = tuple(
    (method, compile_path(template)[0]) for method, template in sorted(TOKEN_INTERACTIVE_ONLY_ROUTES)
)

_ALLOWED_PATH_PREFIXES = ("/admin/", "/api/")
_FORBIDDEN_PREFIXES = ("/classify", "/pilot")


def _role_rank(roles) -> int:
    return max((_ROLE_RANK.get(str(r).strip(), 0) for r in (roles or [])), default=0)


def _tokens_coll():
    return database.authenticated_collection("api_tokens")


def path_requires_interactive_session(path: str) -> bool:
    p = path or ""
    for prefix in TOKEN_INTERACTIVE_ONLY_PREFIXES:
        if p == prefix or p.startswith(prefix + "/") or p.startswith(prefix + "?"):
            return True
        # Exact prefix match for paths like /admin/users/{username}/password
        if p.startswith(prefix):
            return True
    return False


def route_requires_interactive_session(method: str, path: str) -> bool:
    """The prefixes above (any method), or an exact TOKEN_INTERACTIVE_ONLY_ROUTES entry (same method)."""
    if path_requires_interactive_session(path):
        return True
    return any(method == m and pattern.match(path or "") for m, pattern in _INTERACTIVE_ONLY_ROUTE_PATTERNS)


def is_api_token_identity(principal: Identity | None) -> bool:
    if principal is None:
        return False
    claims = principal.claims or {}
    if claims.get("api_token_id"):
        return True
    return str(principal.user_id or "").startswith("token:")


def require_interactive_session(principal: Identity) -> Identity:
    """Refuse API-token principals (account / security / token administration)."""
    if is_api_token_identity(principal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This action requires an interactive console session",
        )
    return principal


async def _write_audit(principal: Identity, event: str, payload: dict[str, Any]) -> None:
    try:
        await write_audit_entry(
            database.admin_audit_collection,
            database.admin_audit_meta_collection,
            {
                "user_id": principal.user_id,
                "tenant_id": principal.tenant_id or "global",
                "action": event,
                "details": payload,
            },
        )
    except Exception as exc:
        logger.warning("api_token audit write failed: %s", exc, exc_info=True)


class ApiTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    # Required for scope=console, refused for scope=metrics_read (checked in the route: 400).
    role: str | None = Field(default=None, min_length=1, max_length=64)
    scope: Literal["console", "metrics_read"] = SCOPE_CONSOLE
    privacy_profile: Literal["operations", "blocks_incidents"] | None = None
    expires_in_days: int = Field(default=_DEFAULT_TTL_DAYS, ge=1, le=_MAX_TTL_DAYS)


class ApiTokenRevokeRequest(BaseModel):
    token_id: str = Field(..., min_length=8, max_length=64)


def _mint_token() -> tuple[str, str, str]:
    """Return (full token, sha256 hex, display prefix)."""
    body = secrets.token_urlsafe(32)
    full = _TOKEN_PREFIX + body
    digest = hashlib.sha256(full.encode("utf-8")).hexdigest()
    return full, digest, full[len(_TOKEN_PREFIX) : len(_TOKEN_PREFIX) + 8]


_console_ip_fault_logged = False


def _tcp_peer(request: Request) -> str:
    """The TCP peer, never a header: what client_ip_for_rate_limit gives with proxy trust off."""
    try:
        peer = str(request.client.host) if request.client and request.client.host else ""
    except Exception:
        peer = ""
    return (_parse_ip(peer) or peer or "unknown")[:64]


def _log_console_ip_fault(exc: Exception) -> None:
    """Once per process: the exception type and message only (no token, no request header)."""
    global _console_ip_fault_logged
    if not _console_ip_fault_logged:
        _console_ip_fault_logged = True
        logger.warning(
            "API token: client address lookup failed (%s: %.120s); using the TCP peer, not X-Forwarded-For "
            "(check ADMIN_UI_PROXY_HOSTS; logged once)",
            type(exc).__name__,
            str(exc),
        )


def is_api_token_string(token: str) -> bool:
    return (token or "").startswith(_TOKEN_PREFIX) and len(token) > len(_TOKEN_PREFIX) + 8


def token_scope(doc: dict | None) -> str:
    return str((doc or {}).get("scope") or SCOPE_CONSOLE)


async def revoke_tokens_for_user(username: str) -> int:
    coll = _tokens_coll()
    if coll is None:
        return 0
    result = await coll.update_many(
        {"username": username, "revoked_at": None},
        {"$set": {"revoked_at": time.time()}},
    )
    return int(getattr(result, "modified_count", 0) or 0)


async def revoke_tokens_for_totp_roles() -> int:
    """Revoke every token whose owner has admin/superadmin (two-step enablement)."""
    coll = _tokens_coll()
    if coll is None or database.admin_users_collection is None:
        return 0
    n = 0
    owners: set[str] = set()
    async for doc in database.admin_users_collection.find({}):
        roles = {str(r).strip() for r in (doc.get("roles") or [])}
        if roles & {"admin", "superadmin"}:
            owners.add(str(doc.get("username") or ""))
    for uname in owners:
        if uname:
            n += await revoke_tokens_for_user(uname)
    return n


async def resolve_api_token(request: Request, token: str) -> Identity | None:
    """Resolve a bearer API token to an Identity, or None when invalid."""
    if not is_api_token_string(token):
        return None
    # client_ip feeds the failed-guess throttle (429), the refused-use and new-address audits and
    # last_used_ip. On a fault it is the TCP peer, never X-Forwarded-For from any peer (W6F-P4 r2).
    try:
        client_ip = await console_client_ip(request)
    except Exception as exc:
        client_ip = _tcp_peer(request)
        _log_console_ip_fault(exc)

    path = request.url.path or ""
    if path.startswith(_FORBIDDEN_PREFIXES) or not any(path.startswith(p) for p in _ALLOWED_PATH_PREFIXES):
        return None
    if route_requires_interactive_session(request.method, path):
        await _audit_refused_use(token, client_ip, reason="interactive_only_route", path=path)
        return None

    coll = _tokens_coll()
    if coll is None:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    doc = await coll.find_one({"token_hash": digest, "revoked_at": None})
    if not doc:
        await _throttle_failed_guess(client_ip)
        await _audit_refused_use(token, client_ip, reason="unknown_or_revoked", path=path)
        return None

    exp = float(doc.get("expires_at") or 0)
    if exp and time.time() > exp:
        await _audit_refused_use(token, client_ip, reason="expired", path=path, token_id=doc.get("token_id"))
        return None
    if token_scope(doc) != SCOPE_CONSOLE:
        # W9-2: a customer metrics token never reaches /admin or /api (its lane is the federate check).
        await _audit_refused_use(token, client_ip, reason="wrong_scope", path=path, token_id=doc.get("token_id"))
        await _note_metrics_refusal(coll, doc, "wrong_scope")
        return None

    owner_name = str(doc.get("username") or "")
    user = await database.admin_users_collection.find_one({"username": owner_name})
    if not user or user.get("disabled"):
        await _audit_refused_use(token, client_ip, reason="owner_disabled_or_missing", path=path, token_id=doc.get("token_id"))
        return None

    token_role = str(doc.get("role") or "auditor").strip()
    owner_roles = [str(r) for r in (user.get("roles") or [])]
    if _role_rank(owner_roles) < _role_rank([token_role]):
        # Creator demoted below the token's role: token stops (P1-5).
        await _audit_refused_use(token, client_ip, reason="owner_demoted_below_token", path=path, token_id=doc.get("token_id"))
        return None
    # Effective role = lower of token role and creator's current best role.
    effective = token_role
    if _role_rank([token_role]) > _role_rank(owner_roles):
        # Pick the owner's highest role name.
        effective = max(owner_roles, key=lambda r: _role_rank([r]), default="auditor")
    elif _role_rank([token_role]) == _role_rank(owner_roles) and token_role not in owner_roles:
        effective = max(owner_roles, key=lambda r: _role_rank([r]), default=token_role)

    last_ip = (doc.get("last_used_ip") or "").strip()
    if client_ip and last_ip and client_ip != last_ip:
        await _write_audit(
            Identity(tenant_id="global", user_id=owner_name, claims={}, roles=[effective]),
            "api_token_used_new_address",
            {"token_id": doc.get("token_id"), "name": doc.get("name"), "client_ip": client_ip},
        )
    await coll.update_one(
        {"_id": doc["_id"]},
        {"$set": {"last_used_at": time.time(), "last_used_ip": client_ip or last_ip}},
    )
    return Identity(
        tenant_id="global",
        user_id=f"token:{doc.get('token_id')}",
        claims={
            "api_token_id": doc.get("token_id"),
            "api_token_name": doc.get("name"),
            "token_owner": owner_name,
        },
        roles=[effective],
    )


async def _note_metrics_refusal(coll, doc: dict, reason: str) -> None:
    """W9-2 (§2.1): a metrics token keeps its last refusal (reason, time) for the destinations list."""
    if token_scope(doc) != SCOPE_METRICS:
        return
    try:
        await coll.update_one(
            {"_id": doc["_id"]}, {"$set": {"last_refused_at": time.time(), "last_refused_reason": reason}}
        )
    except Exception:  # noqa: BLE001 - status only; the refusal itself is already decided and audited
        logger.warning("metrics token: could not record the refusal", exc_info=True)


async def _throttle_failed_guess(client_ip: str) -> None:
    """Failed guess: throttle per address like sign-in (P3-2). Raises 429, or 503 when the throttle is down."""
    try:
        await login_throttle.before_attempt(client_ip=client_ip or "0.0.0.0", username=None)
        await login_throttle.record_failure(client_ip=client_ip or "0.0.0.0", username=None)
    except login_throttle.AddressThrottled as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed sign-ins from this address; try again later",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except HTTPException:
        raise
    except Exception:
        logger.warning("API token guess throttle failed closed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication rate limit temporarily unavailable",
        )


async def resolve_metrics_token(request: Request, token: str) -> Identity | None:
    """W9-2: resolve a customer ``metrics_read`` token for the federate check, or None.

    The same steps as ``resolve_api_token`` (throttle on a failed guess, expiry, owner present and
    enabled, refused-use audit, last use) without the path gate: the only caller is the check route.
    The identity has no role; a console token is refused here (``wrong_scope``).
    """
    if not is_api_token_string(token):
        return None
    try:
        client_ip = await console_client_ip(request)
    except Exception as exc:
        client_ip = _tcp_peer(request)
        _log_console_ip_fault(exc)
    path = request.url.path or ""
    coll = _tokens_coll()
    if coll is None:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    doc = await coll.find_one({"token_hash": digest, "revoked_at": None})
    if not doc:
        await _throttle_failed_guess(client_ip)
        await _audit_refused_use(token, client_ip, reason="unknown_or_revoked", path=path)
        return None
    token_id = doc.get("token_id")
    exp = float(doc.get("expires_at") or 0)
    if exp and time.time() > exp:
        await _audit_refused_use(token, client_ip, reason="expired", path=path, token_id=token_id)
        await _note_metrics_refusal(coll, doc, "expired")
        return None
    if token_scope(doc) != SCOPE_METRICS:
        await _audit_refused_use(token, client_ip, reason="wrong_scope", path=path, token_id=token_id)
        return None
    owner_name = str(doc.get("username") or "")
    user = await database.admin_users_collection.find_one({"username": owner_name})
    if not user or user.get("disabled"):
        await _audit_refused_use(token, client_ip, reason="owner_disabled_or_missing", path=path, token_id=token_id)
        await _note_metrics_refusal(coll, doc, "owner_disabled_or_missing")
        return None
    last_ip = (doc.get("last_used_ip") or "").strip()
    if client_ip and last_ip and client_ip != last_ip:
        await _write_audit(
            Identity(tenant_id="global", user_id=owner_name, claims={}, roles=[]),
            "api_token_used_new_address",
            {"token_id": token_id, "name": doc.get("name"), "client_ip": client_ip},
        )
    await coll.update_one(
        {"_id": doc["_id"]},
        {"$set": {"last_used_at": time.time(), "last_used_ip": client_ip or last_ip}},
    )
    profile = str(doc.get("privacy_profile") or PRIVACY_PROFILES[0])
    return Identity(
        tenant_id="global",
        user_id=f"token:{token_id}",
        claims={
            "api_token_id": token_id,
            "api_token_name": doc.get("name"),
            "api_token_scope": SCOPE_METRICS,
            "privacy_profile": profile if profile in PRIVACY_PROFILES else PRIVACY_PROFILES[0],
            "token_owner": owner_name,
        },
        roles=[],
    )


async def _audit_refused_use(
    token: str,
    client_ip: str,
    *,
    reason: str,
    path: str,
    token_id: str | None = None,
) -> None:
    prefix = token[len(_TOKEN_PREFIX) : len(_TOKEN_PREFIX) + 8] if is_api_token_string(token) else ""
    try:
        await write_audit_entry(
            database.admin_audit_collection,
            database.admin_audit_meta_collection,
            {
                "user_id": "api_token",
                "tenant_id": "global",
                "action": "api_token_refused",
                "details": {
                    "reason": reason,
                    "path": path,
                    "client_ip": client_ip,
                    "prefix": prefix,
                    "token_id": token_id,
                },
            },
        )
    except Exception:
        logger.warning("api_token refused-use audit failed", exc_info=True)


@router.get("/admin/api-tokens")
async def list_api_tokens(principal: Identity = Depends(require_role("superadmin"))):
    require_interactive_session(principal)
    coll = _tokens_coll()
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    filt = {"revoked_at": None, "expires_at": {"$gt": time.time()}}
    rows: list[dict[str, Any]] = []
    async for doc in coll.find(filt).sort("created_at", -1).limit(200):
        rows.append(
            {
                "token_id": doc.get("token_id"),
                "name": doc.get("name"),
                "role": doc.get("role"),
                "scope": token_scope(doc),
                "privacy_profile": doc.get("privacy_profile"),
                "prefix": doc.get("prefix"),
                "username": doc.get("username"),
                "created_at": doc.get("created_at"),
                "expires_at": doc.get("expires_at"),
                "last_used_at": doc.get("last_used_at"),
                "last_used_ip": doc.get("last_used_ip"),
            }
        )
    return {"tokens": rows}


async def _live_metrics_token_named(coll, name: str) -> bool:
    doc = await coll.find_one(
        {"scope": SCOPE_METRICS, "name": name, "revoked_at": None, "expires_at": {"$gt": time.time()}}
    )
    return doc is not None


@router.post("/admin/api-tokens")
async def create_api_token(
    body: ApiTokenCreateRequest,
    request: Request,
    principal: Identity = Depends(with_write_limit("superadmin")),
):
    require_interactive_session(principal)
    name = body.name.strip()
    scope = body.scope
    profile: str | None = None
    if scope == SCOPE_METRICS:
        if body.role is not None:
            raise HTTPException(status_code=400, detail="A metrics token has no role")
        role = None
        profile = body.privacy_profile or PRIVACY_PROFILES[0]
    else:
        if body.role is None:
            raise HTTPException(status_code=400, detail="A console token needs a role")
        if body.privacy_profile is not None:
            raise HTTPException(status_code=400, detail="Only a metrics token has a privacy profile")
        role = body.role.strip()
        if role not in _ROLE_RANK:
            raise HTTPException(status_code=400, detail=f"Invalid role: {role}")
        if _role_rank([role]) > _role_rank(principal.roles):
            raise HTTPException(status_code=403, detail="Cannot create a token above your own role")
    coll = _tokens_coll()
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    if scope == SCOPE_METRICS and await _live_metrics_token_named(coll, name):
        # One token per destination: revoke the old one first.
        raise HTTPException(status_code=409, detail="A live metrics token already has this name")
    full, digest, prefix = _mint_token()
    token_id = secrets.token_hex(8)
    now = time.time()
    expires = now + body.expires_in_days * 86400
    doc = {
        "token_id": token_id,
        "name": name,
        "role": role,
        "scope": scope,
        "username": principal.user_id,
        "prefix": prefix,
        "token_hash": digest,
        "created_at": datetime.now(timezone.utc),
        "expires_at": expires,
        "revoked_at": None,
        "last_used_at": None,
        "last_used_ip": None,
    }
    if profile is not None:
        doc["privacy_profile"] = profile

    async def perform() -> None:
        await coll.insert_one(doc)

    # W9-2 (R2): no trail, no token. Names and ids only, never the token.
    await admin_audit_chain.guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="api_token_create",
        started_details={
            "token_id": token_id,
            "name": name,
            "role": role,
            "scope": scope,
            "privacy_profile": profile,
            "prefix": prefix,
        },
        perform=perform,
    )
    out: dict[str, Any] = {
        "token": full,
        "token_id": token_id,
        "prefix": prefix,
        "expires_at": expires,
        "role": role,
        "scope": scope,
    }
    if profile is not None:
        out["privacy_profile"] = profile
    return out


@router.post("/admin/api-tokens/revoke")
async def revoke_api_token(
    body: ApiTokenRevokeRequest,
    request: Request,
    principal: Identity = Depends(with_write_limit("superadmin")),
):
    require_interactive_session(principal)
    coll = _tokens_coll()
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    token_id = body.token_id.strip()
    doc = await coll.find_one({"token_id": token_id, "revoked_at": None})
    if not doc:
        raise HTTPException(status_code=404, detail="Token not found")

    async def perform() -> None:
        await coll.update_one({"_id": doc["_id"]}, {"$set": {"revoked_at": time.time()}})

    await admin_audit_chain.guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="api_token_revoke",
        started_details={"token_id": token_id, "name": doc.get("name"), "scope": token_scope(doc)},
        perform=perform,
    )
    return {"status": "revoked", "token_id": token_id}
