"""Directory sync operations: browse OUs, persist policy, import snapshot, drift notify."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status

from .. import config, database
from ..admin_audit_chain import append_admin_audit_entry
from ..admin_keycloak_ldap import (
    _cfg_first,
    _kc_configured,
    _list_user_storage_components,
    _master_token,
    _pick_ldap_component,
    _resolve_ldap_bind_password,
    require_sso_on,
)
from ..async_runtime import run_blocking
from ..ldap_connect import LDAP_TLS_UNVERIFIED_DETAIL, LdapTlsUnverified
from ..auth import Identity
from . import store
from .drift import compute_drift
from .ldap_browse import browse_ous_sync, list_groups_sync, list_inventory_sync
from .models import (
    DriftReport,
    InventoryRecord,
    InventorySnapshot,
    OuNode,
    PolicyValidationError,
    SyncPolicy,
    SyncResult,
    validate_selected_ous,
)

logger = logging.getLogger(__name__)


def _tenant(principal: Identity | None = None, tenant_id: str | None = None) -> str:
    raw = tenant_id if tenant_id is not None else (principal.tenant_id if principal else None)
    return (raw or "global").strip() or "global"


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


async def _publish(event_id: str, **fields: Any) -> None:
    from ..notifications.service import get_notification_service

    await get_notification_service().publish(event_id, **fields)


async def _load_federation_bind() -> dict[str, Any]:
    """Read Keycloak LDAP federation bind settings (no second password store). 409 when SSO is off."""
    require_sso_on()
    if not _kc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak admin not configured",
        )
    import httpx

    async with httpx.AsyncClient() as client:
        token = await _master_token(client)
        comps = await _list_user_storage_components(client, token)
        ldap = _pick_ldap_component(comps)
    if not ldap:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No LDAP user storage provider found for this realm.",
        )
    cfg = ldap.get("config") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    bind_pw = _cfg_first(cfg, "bindCredential")
    if not bind_pw or set(bind_pw) <= {"*"} or bind_pw.startswith("***"):
        bind_pw = await _resolve_ldap_bind_password(cfg)
    if not bind_pw:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="LDAP bind password unavailable — re-save LDAP settings with bind password.",
        )
    return {
        "connection_url": _cfg_first(cfg, "connectionUrl"),
        "bind_dn": _cfg_first(cfg, "bindDn"),
        "bind_password": bind_pw,
        "users_dn": _cfg_first(cfg, "usersDn"),
        "use_start_tls": _cfg_first(cfg, "startTls").lower() in ("true", "1", "yes"),
        "component": ldap,
    }


async def browse_ous() -> list[OuNode]:
    bind = await _load_federation_bind()
    try:
        tree = await run_blocking(
            browse_ous_sync,
            connection_url=bind["connection_url"],
            bind_dn=bind["bind_dn"],
            bind_password=bind["bind_password"],
            users_dn=bind["users_dn"],
            use_start_tls=bind["use_start_tls"],
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.info("directory OU browse failed: %s", exc)
        try:
            await _publish("identity.ldap_unreachable", active=True, detail=str(exc)[:200])
        except Exception:
            logger.warning("directory OU browse notification failed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=LDAP_TLS_UNVERIFIED_DETAIL
            if isinstance(exc, LdapTlsUnverified)
            else "Could not list organizational units from the directory.",
        ) from exc
    try:
        await _publish("identity.ldap_unreachable", active=False, detail="ldap_ok")
    except Exception:
        logger.warning("directory OU browse clear notification failed", exc_info=True)
    return tree


async def get_policy(tenant: str) -> SyncPolicy:
    return await store.load_policy(tenant)


async def save_policy(tenant: str, policy: SyncPolicy, *, bind_dn: str = "") -> SyncPolicy:
    try:
        selected = validate_selected_ous(policy.selected_ou_dns, bind_dn=bind_dn)
    except PolicyValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    saved = SyncPolicy(
        selected_ou_dns=selected,
        include_users=policy.include_users,
        include_computers=policy.include_computers,
        include_groups=policy.include_groups,
    )
    return await store.save_policy(tenant, saved)


async def _import_live(bind: dict[str, Any], policy: SyncPolicy, last_seen: str) -> tuple[list[InventoryRecord], list[InventoryRecord]]:
    return await run_blocking(
        list_inventory_sync,
        connection_url=bind["connection_url"],
        bind_dn=bind["bind_dn"],
        bind_password=bind["bind_password"],
        use_start_tls=bind["use_start_tls"],
        selected_ou_dns=policy.selected_ou_dns,
        include_users=policy.include_users,
        include_computers=policy.include_computers,
        last_seen=last_seen,
    )


async def _publish_drift(drift: DriftReport, *, applied: bool = False) -> None:
    """``applied``: the sync has just saved this change, so nothing is pending (W8 R3: "sync finished,
    3 added" is an event for Activity, not an open "Directory changed since last sync" problem)."""
    active = (drift.added + drift.removed) > 0 and not applied
    await _publish(
        "identity.directory_drift",
        active=active,
        added=drift.added,
        removed=drift.removed,
        added_users=drift.added_users,
        removed_users=drift.removed_users,
        added_computers=drift.added_computers,
        removed_computers=drift.removed_computers,
    )


async def sync_now(
    principal: Identity,
    *,
    selected_ou_dns: list[str] | None = None,
    include_users: bool = True,
    include_computers: bool = True,
    include_groups: bool | None = None,
    auto: bool = False,
) -> SyncResult:
    """Import the selected OUs, save the snapshot and rebuild access.

    ``auto=True`` (periodic reconciler, P5): keep the saved policy as is, refuse to apply a cycle that
    would remove too many users at once (held for an admin; a manual "Sync now" applies it), and do
    not trigger the Keycloak full sync (it has its own schedule).
    """
    tenant = _tenant(principal)
    bind = await _load_federation_bind()
    prior = await store.load_policy(tenant)
    if auto:
        policy = prior
    else:
        incoming = SyncPolicy(
            selected_ou_dns=list(selected_ou_dns) if selected_ou_dns is not None else prior.selected_ou_dns,
            include_users=include_users,
            include_computers=include_computers,
            include_groups=bool(include_groups) if include_groups is not None else prior.include_groups,
        )
        policy = await save_policy(tenant, incoming, bind_dn=str(bind.get("bind_dn") or ""))
    if not policy.selected_ou_dns:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Select at least one organizational unit to import.",
        )
    previous = await store.load_snapshot(tenant)
    last_seen = _now_iso()
    try:
        users, computers = await _import_live(bind, policy, last_seen)
    except HTTPException:
        raise
    except Exception as exc:
        logger.info("directory sync import failed: %s", exc)
        try:
            await _publish("identity.ldap_unreachable", active=True, detail=str(exc)[:200])
            await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
        except Exception:
            logger.warning("directory sync failure notification failed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=LDAP_TLS_UNVERIFIED_DETAIL
            if isinstance(exc, LdapTlsUnverified)
            else "Could not import directory objects from the selected OUs.",
        ) from exc

    if auto and previous and policy.include_users:
        prev_users = len(previous.users)
        removed = len({u.identity_key() for u in previous.users} - {u.identity_key() for u in users})
        if removed > max(5, prev_users * config.DIRECTORY_MASS_REMOVAL_PCT / 100):
            logger.warning("directory reconcile held: would remove %d of %d users", removed, prev_users)
            await _publish("identity.sync_held", active=True, removed_users=removed, previous_users=prev_users)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Sync held: it would remove {removed} of {prev_users} users. Review, then Sync now.",
            )
    if not auto:
        try:
            await _publish("identity.sync_held", active=False, removed_users=0, previous_users=0)
        except Exception:
            logger.warning("directory sync_held clear failed", exc_info=True)

    groups_imported = 0
    if policy.include_groups:
        try:
            groups = await run_blocking(
                list_groups_sync,
                connection_url=bind["connection_url"],
                bind_dn=bind["bind_dn"],
                bind_password=bind["bind_password"],
                use_start_tls=bind["use_start_tls"],
                selected_ou_dns=policy.selected_ou_dns,
                synced_at=last_seen,
                tenant_id=tenant,
            )
            groups_imported = await store.replace_groups(tenant, groups, synced_at=last_seen)
        except Exception as exc:
            logger.info("directory sync group pull failed: %s", exc)
            # Users/computers still saved; surface group failure without aborting whole sync.
            if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
                try:
                    await append_admin_audit_entry(
                        database.admin_audit_collection,
                        meta_coll=database.admin_audit_meta_collection,
                        user_id=principal.user_id,
                        tenant_id=tenant,
                        action="directory_groups_sync_failed",
                        details={"detail": str(exc)[:200]},
                    )
                except Exception:
                    pass

    live = (users if policy.include_users else []) + (computers if policy.include_computers else [])
    previous_records = []
    if previous:
        previous_records = list(previous.users) + list(previous.computers)
    drift = compute_drift(previous_records, live)
    snapshot = InventorySnapshot(
        users=users if policy.include_users else [],
        computers=computers if policy.include_computers else [],
        synced_at=last_seen,
        selected_ou_dns=list(policy.selected_ou_dns),
    )
    await store.save_snapshot(tenant, snapshot)
    await store.save_last_drift(tenant, drift)

    access_recompiled = False
    try:
        # Group membership changed → rebuild ZTNA allowed_users / CASB allowlists now, not at the
        # next grant edit (P5: a user removed from an AD group loses access in the same cycle).
        from ..access.compile import compile_tenant

        await compile_tenant(tenant, dry_run=False)
        access_recompiled = True
    except Exception:
        logger.warning("directory sync: access recompile failed", exc_info=True)

    keycloak_triggered = False
    try:
        if auto:
            raise _SkipKeycloak()
        from ..admin_directory_users import trigger_keycloak_ldap_full_sync

        await trigger_keycloak_ldap_full_sync(tenant=tenant)
        keycloak_triggered = True
    except _SkipKeycloak:
        pass
    except HTTPException as exc:
        if exc.status_code == status.HTTP_429_TOO_MANY_REQUESTS:
            logger.info("directory sync: Keycloak full sync on cooldown")
        else:
            logger.warning("directory sync: Keycloak full sync failed: %s", exc.detail)
            try:
                await _publish("identity.sync_failed", active=True, detail=str(exc.detail)[:200])
            except Exception:
                logger.warning("directory sync Keycloak notify failed", exc_info=True)
    except Exception as exc:
        logger.warning("directory sync: Keycloak full sync failed: %s", exc)
        try:
            await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
        except Exception:
            logger.warning("directory sync Keycloak notify failed", exc_info=True)

    try:
        await _publish("identity.ldap_unreachable", active=False, detail="ldap_ok")
        if keycloak_triggered:
            await _publish("identity.sync_failed", active=False, detail="sync_ok")
        await _publish_drift(drift, applied=True)
    except Exception:
        logger.warning("directory sync notification failed", exc_info=True)

    if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
        try:
            await append_admin_audit_entry(
                database.admin_audit_collection,
                meta_coll=database.admin_audit_meta_collection,
                user_id=principal.user_id,
                tenant_id=tenant,
                action="directory_auto_sync" if auto else "directory_ou_sync",
                details={
                    "access_recompiled": access_recompiled,
                    "selected_ou_count": len(policy.selected_ou_dns),
                    "users_imported": len(snapshot.users),
                    "computers_imported": len(snapshot.computers),
                    "groups_imported": groups_imported,
                    "include_groups": bool(policy.include_groups),
                },
            )
        except Exception:
            logger.warning("directory sync audit write failed", exc_info=True)
    return SyncResult(
        users_imported=len(snapshot.users),
        computers_imported=len(snapshot.computers),
        groups_imported=groups_imported,
        keycloak_triggered=keycloak_triggered,
        last_sync=last_seen,
        drift=drift,
    )


async def list_directory_groups(tenant: str, *, limit: int = 500) -> list[dict[str, Any]]:
    rows = await store.list_groups(tenant, include_deleted=False, limit=limit)
    return [r.to_dict() for r in rows]


async def status_extras(tenant: str) -> dict[str, Any]:
    policy = await store.load_policy(tenant)
    snapshot = await store.load_snapshot(tenant)
    drift = await store.load_last_drift(tenant)
    groups_synced = await store.groups_count(tenant)
    last_group_sync = None
    groups = await store.list_groups(tenant, limit=1)
    if groups:
        last_group_sync = groups[0].synced_at or None
    attribution: dict[str, Any] = {}
    try:
        from ..access.principal import attribution_pct

        attribution = await attribution_pct(tenant_id=tenant)
    except Exception:
        attribution = {"with_principal_pct": None, "honesty": "attribution unmeasured"}
    return {
        "policy": policy.to_dict(),
        "last_drift": drift.to_dict() if drift else None,
        "snapshot_synced_at": snapshot.synced_at if snapshot else None,
        "groups_synced": groups_synced,
        "last_group_sync": last_group_sync,
        "attribution": attribution,
    }


class _SkipKeycloak(Exception):
    """Internal: the periodic reconciler leaves the Keycloak full sync to its own schedule."""


async def reconcile_periodic(*, tenant: str = "global") -> SyncResult | DriftReport | None:
    """Periodic job: apply AD changes (DIRECTORY_AUTO_SYNC, default on) or only report drift."""
    if not config.DIRECTORY_AUTO_SYNC:
        return await check_drift_periodic(tenant=tenant)
    policy = await store.load_policy(tenant)
    if not policy.selected_ou_dns or await store.load_snapshot(tenant) is None:
        return None  # nothing imported yet: the first import is a deliberate admin action
    reconciler = Identity(tenant_id=tenant, user_id="directory-reconciler", claims={})
    try:
        return await sync_now(reconciler, auto=True)
    except HTTPException as exc:
        logger.info("directory reconcile not applied: %s", exc.detail)
        return None


async def check_drift_periodic(*, tenant: str = "global") -> DriftReport | None:
    """Compare live AD under the saved policy to the snapshot; notify on drift or failure."""
    policy = await store.load_policy(tenant)
    if not policy.selected_ou_dns:
        return None
    snapshot = await store.load_snapshot(tenant)
    if snapshot is None:
        return None
    try:
        bind = await _load_federation_bind()
        users, computers = await _import_live(bind, policy, _now_iso())
    except Exception as exc:
        logger.info("directory periodic drift check failed: %s", exc)
        try:
            await _publish("identity.ldap_unreachable", active=True, detail=str(exc)[:200])
            await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
        except Exception:
            logger.warning("directory periodic failure notification failed", exc_info=True)
        return None
    live = (users if policy.include_users else []) + (computers if policy.include_computers else [])
    previous = list(snapshot.users) + list(snapshot.computers)
    drift = compute_drift(previous, live)
    await store.save_last_drift(tenant, drift)
    try:
        await _publish("identity.ldap_unreachable", active=False, detail="ldap_ok")
        await _publish("identity.sync_failed", active=False, detail="sync_ok")
        await _publish_drift(drift)
    except Exception:
        logger.warning("directory periodic drift notification failed", exc_info=True)
    return drift
