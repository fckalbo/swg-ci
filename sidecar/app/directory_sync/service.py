"""Directory sync operations: browse OUs, persist policy, import snapshot, drift notify."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status

from .. import config, database
from ..admin_audit_chain import append_admin_audit_entry, guarded_admin_change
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
from .ldap_browse import (
    LDAP_RESULT_NAMES,
    DirectoryReadIncomplete,
    browse_ous_sync,
    list_groups_sync,
    list_inventory_sync,
)
from .models import (
    DriftReport,
    InventoryRecord,
    InventorySnapshot,
    OuNode,
    PolicyValidationError,
    SyncPolicy,
    SyncPreview,
    SyncResult,
    validate_selected_groups,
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


def policy_unreadable_error(exc: store.PolicyUnreadable) -> HTTPException:
    """W11 round 6: the sync policy cannot be read (Mongo absent or failing; since round 6b no copy is read
    then). 503; the caller changes nothing and never goes on with the default policy."""
    logger.error("directory sync policy unreadable: %s", exc)
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "code": "directory_policy_unreadable",
            "message": "The directory sync settings could not be read from the database. "
                       "Check the database on Service status, then try again.",
        },
    )


def _policy_not_saved(exc: store.PolicyNotSaved) -> HTTPException:
    """W11 round 6, PUT and (round 6b) a manual sync: the policy did not reach Mongo, so nothing changed (the
    trail row is ``failed``)."""
    logger.error("directory sync policy not saved: %s", exc)
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "code": "directory_policy_not_saved",
            "message": "The directory sync settings could not be saved to the database, so nothing was changed. "
                       "Check the database on Service status, then try again.",
        },
    )


async def get_policy(tenant: str) -> SyncPolicy:
    """``GET /admin/directory/sync-policy``. W11 round 6: unreadable is a 503, never the default policy."""
    try:
        return await store.load_policy(tenant)
    except store.PolicyUnreadable as exc:
        raise policy_unreadable_error(exc) from exc


def validated_policy(policy: SyncPolicy, *, bind_dn: str = "") -> SyncPolicy:
    """Cleaned copy of ``policy`` (OUs and picked groups); 422 with the reason when it cannot be stored."""
    try:
        selected = validate_selected_ous(policy.selected_ou_dns, bind_dn=bind_dn)
        groups = validate_selected_groups(policy.selected_group_dns, bind_dn=bind_dn)
    except PolicyValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    return SyncPolicy(
        selected_ou_dns=selected,
        include_users=policy.include_users,
        include_computers=policy.include_computers,
        include_groups=policy.include_groups,
        selected_group_dns=groups,
    )


async def save_policy(tenant: str, policy: SyncPolicy, *, bind_dn: str = "") -> SyncPolicy:
    """Validated save with no trail row (the routes use ``update_policy``). ``store.PolicyNotSaved`` propagates."""
    return await store.save_policy(tenant, validated_policy(policy, bind_dn=bind_dn))


def _dn_changes(before: list[str], after: list[str]) -> tuple[list[str], list[str]]:
    old = {dn.casefold() for dn in before}
    new = {dn.casefold() for dn in after}
    return [dn for dn in after if dn.casefold() not in old], [dn for dn in before if dn.casefold() not in new]


def _include_flags(policy: SyncPolicy) -> dict[str, bool]:
    return {"users": bool(policy.include_users), "computers": bool(policy.include_computers),
            "groups": bool(policy.include_groups)}


def _policy_change(before: SyncPolicy, after: SyncPolicy) -> dict[str, Any]:
    """``directory_sync_policy.updated`` details: OU and group DNs added and removed, include flags."""
    ou_added, ou_removed = _dn_changes(before.selected_ou_dns, after.selected_ou_dns)
    group_added, group_removed = _dn_changes(before.selected_group_dns, after.selected_group_dns)
    return {
        "ou_dns_added": ou_added,
        "ou_dns_removed": ou_removed,
        "group_dns_added": group_added,
        "group_dns_removed": group_removed,
        "include_before": _include_flags(before),
        "include_after": _include_flags(after),
    }


def _changes_anything(change: dict[str, Any]) -> bool:
    return bool(
        change["ou_dns_added"] or change["ou_dns_removed"] or change["group_dns_added"]
        or change["group_dns_removed"] or change["include_before"] != change["include_after"]
    )


async def _save_policy_change(request: Any, principal: Identity, tenant: str, change: dict[str, Any],
                              policy: SyncPolicy) -> SyncPolicy:
    """The ``directory_sync_policy.updated`` guarded change that saves the policy and nothing else: PUT's,
    and (round 6b) a manual sync's, first write. ``store.PolicyNotSaved`` propagates (the row ``failed``)."""
    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="directory_sync_policy.updated",
        started_details=change,
        perform=lambda: store.save_policy(tenant, policy),
    )


async def update_policy(request: Any, principal: Identity, policy: SyncPolicy, *, bind_dn: str = "") -> SyncPolicy:
    """``PUT /admin/directory/sync-policy`` (W11 F5): it changes who gets group policy, so it is a guarded
    admin change. Validation first (422, no trail row); then one ``directory_sync_policy.updated`` change
    (started, then completed) naming the OU and group DNs added and removed and the include flags before
    and after. When the trail cannot be written the policy is not changed (503).

    W11 round 6: an unreadable policy is a 503 before any row (there is no true before to write). A policy
    Mongo does not take is a 503 ``directory_policy_not_saved``; the row is ``failed``, never ``completed``."""
    tenant = _tenant(principal)
    cleaned = validated_policy(policy, bind_dn=bind_dn)
    try:
        before = await store.load_policy(tenant)
    except store.PolicyUnreadable as exc:
        raise policy_unreadable_error(exc) from exc
    try:
        return await _save_policy_change(request, principal, tenant, _policy_change(before, cleaned), cleaned)
    except store.PolicyNotSaved as exc:
        raise _policy_not_saved(exc) from exc


def _read_incomplete(exc: DirectoryReadIncomplete) -> HTTPException:
    """W11 F1 error shapes. The console translates ``code``; ``message`` is the fallback older consoles show."""
    if exc.ou_missing:
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "selected_ou_missing", "dn": exc.dn, "message": f"A selected OU no longer exists: {exc.dn}"},
        )
    return HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail={
            "code": "directory_read_incomplete",
            "dn": exc.dn,
            "search": exc.search,
            "ldap_result": exc.ldap_result,
            "message": "Could not import directory objects from the selected OUs.",
        },
    )


def _sync_failed_published(err: HTTPException, published: bool) -> HTTPException:
    """W11 s3 round 2: ``err``'s path has published ``identity.sync_failed`` with its own detail (``published``:
    that publish went through), so the periodic reconciler publishes nothing over it."""
    if published:
        err.sync_failed_published = True  # read by reconcile_periodic
    return err


async def _fail_incomplete(exc: DirectoryReadIncomplete, *, dry_run: bool) -> HTTPException:
    logger.warning("directory sync stopped: %s", exc)
    published = False
    if not dry_run:
        try:
            await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
            published = True
        except Exception:
            logger.warning("directory sync failure notification failed", exc_info=True)
    return _sync_failed_published(_read_incomplete(exc), published)


def snapshot_bytes(tenant: str, snapshot: InventorySnapshot) -> int:
    """Round 4: the snapshot as it would be stored, the larger of the Mongo document (BSON, with its
    ``_id`` and ``tenant_id``) and the Redis copy (JSON). Raises when it cannot be measured."""
    import bson

    payload = snapshot.to_dict()
    mongo = len(bson.encode({"_id": bson.ObjectId(), **payload, "tenant_id": tenant}))
    return max(mongo, len(json.dumps(payload).encode("utf-8")))


async def _fail_over_envelope(tenant: str, counts: dict[str, Any], *, dry_run: bool) -> HTTPException:
    """Round 4 (CTO RULING W11 S3 F6 DIRECTORY ENVELOPE): the snapshot is over 8 MB. Loud, as round 3 (d):
    an error log, ``identity.sync_failed``, the over-envelope state (gauge, counter, inbox item, status), and
    507 Insufficient Storage. Nothing is written; the old snapshot and the published index stay."""
    from ..identity import member_index

    logger.error("directory sync stopped: the snapshot is %s bytes, over the %s byte envelope (%s people, %s groups)",
                 counts["bytes"], member_index.ENVELOPE_BYTES, counts["people"], counts["groups"])
    published = False
    if not dry_run:
        try:
            await _publish("identity.sync_failed", active=True, detail="directory_over_envelope")
            published = True
        except Exception:
            logger.warning("directory sync failure notification failed", exc_info=True)
        await member_index.report_over_envelope(tenant, counts)
    return _sync_failed_published(HTTPException(
        status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
        detail={
            "code": "directory_over_envelope",
            "people": counts["people"],
            "groups": counts["groups"],
            "bytes": counts["bytes"],
            "message": "The directory import is larger than this appliance supports. The previous import stays in use.",
        },
    ), published)


async def _fail_snapshot(exc: store.SnapshotNotSaved, *, dry_run: bool = False,
                         settings_saved: bool = False) -> HTTPException:
    """W11 round 3: the snapshot could not be saved (Mongo, DocumentTooLarge included). Loud: 503 and
    ``identity.sync_failed``. Nothing went to Redis and no index rebuild was asked for. Round 4: also when
    its size cannot be measured (a preview then publishes nothing). Round 6b: ``settings_saved`` is true only
    when this sync has just saved a changed policy (its own guarded change, before the snapshot)."""
    logger.error("directory sync stopped: %s", exc)
    published = False
    if not dry_run:
        try:
            await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
            published = True
        except Exception:
            logger.warning("directory sync failure notification failed", exc_info=True)
    return _sync_failed_published(HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "code": "directory_snapshot_not_saved",
            "settings_saved": settings_saved,
            "message": "The directory sync settings were saved, but this import was not, so the previous import "
                       "stays in use. Check the database on Service status, then run the sync again."
            if settings_saved
            else "Could not save the directory import, so the previous import stays in use. "
                 "Check the database on Service status, then run the sync again.",
        },
    ), published)


async def _fail_policy_not_saved(exc: store.PolicyNotSaved) -> HTTPException:
    """W11 round 6b: a manual sync's changed policy did not reach Mongo. It is the sync's first write, so
    nothing changed: PUT's 503 ``directory_policy_not_saved``, plus ``identity.sync_failed``; the trail row
    is ``failed``."""
    err = _policy_not_saved(exc)
    try:
        await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
        _sync_failed_published(err, True)
    except Exception as pub_exc:  # round 6c: the type only (a Redis error's text can carry host:port)
        logger.warning("directory sync failure notification failed (%s)", type(pub_exc).__name__)
    return err


async def _audit_groups_failed(principal: Identity, tenant: str, exc: BaseException) -> None:
    """The ``directory_groups_sync_failed`` admin trail row (a group read or, round 5, write failed)."""
    if database.admin_audit_collection is None or database.admin_audit_meta_collection is None:
        return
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
        logger.warning("directory sync: group failure audit row not written", exc_info=True)


async def _fail_groups_not_saved(exc: BaseException) -> HTTPException:
    """Round 5 (CTO (B)): the group mirror's Mongo write failed, or there is no Mongo. Loud, as
    ``_fail_snapshot``: 503 and ``identity.sync_failed``. No index rebuild is asked for, so the want and the
    pointer's ``directory_synced_at`` do not move. This sync's people snapshot is already saved; rows written
    before the failure keep their new ``synced_at``, the others their old one."""
    logger.error("directory sync stopped: %s", exc)
    published = False
    try:
        await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
        published = True
    except Exception:
        logger.warning("directory sync failure notification failed", exc_info=True)
    return _sync_failed_published(HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "code": "directory_groups_not_saved",
            "message": "Could not save the directory groups. Group rules were not rebuilt from this sync; run it again.",
        },
    ), published)


def _kept_previous_summary(error_code: str, previous_count: int) -> str:
    """Round 3b: the inbox body never claims a previous group list that does not exist."""
    if previous_count <= 0:
        return "The sync could not read the groups, and there is no earlier group list, so no group rules apply yet."
    noun = "group" if previous_count == 1 else "groups"
    return (f"The last sync could not read the groups ({error_code}), so group rules use the previous list "
            f"({previous_count} {noun}).")


def _picked_people(users: list[InventoryRecord]) -> int:
    return sum(1 for u in users if u.source == "picked_group")


def _groups_error_code(exc: Exception | None) -> str | None:
    """W11 round 3 ``groups_error_code``: an LDAP refusal's closed ``ldap_result`` value, anything else "other"."""
    if exc is None:
        return None
    code = getattr(exc, "ldap_result", None)
    return code if code in LDAP_RESULT_NAMES.values() else "other"


def _stamp_member_counts(users: list[InventoryRecord], groups: list[Any], *, synced_at: str | None) -> None:
    """Round 3b: each group read carries the index's member counts for this import (mirror and preview)."""
    from ..identity.member_index import COUNT_FIELDS, group_member_counts

    counts = group_member_counts(users, groups, synced_at=synced_at)
    for g in groups:
        row = counts.get(g.dn.casefold()) if g.dn else None
        for key in COUNT_FIELDS if row else ():
            setattr(g, key, row[key])


def _picked_group_rows(policy: SyncPolicy, groups: list[Any] | None) -> list[dict[str, Any]]:
    """F3 preview: per picked group, the member counts of this import (all None: the group was not read)."""
    from ..identity.member_index import COUNT_FIELDS

    by_dn = {g.dn.casefold(): g for g in groups or [] if g.dn}
    rows = []
    for gdn in policy.selected_group_dns:
        g = by_dn.get(gdn.casefold())
        rows.append({
            "dn": gdn,
            "name": (g.cn or g.samaccountname or g.dn) if g else "",
            **{key: getattr(g, key) if g else None for key in COUNT_FIELDS},
        })
    return rows


async def _import_live(bind: dict[str, Any], policy: SyncPolicy, last_seen: str) -> tuple[list[InventoryRecord], list[InventoryRecord]]:
    """``(users, computers)``; the real read is an ``InventoryRead`` that also carries ``netbios_to_dns``."""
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
        selected_group_dns=list(policy.selected_group_dns),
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
    selected_group_dns: list[str] | None = None,
    include_users: bool = True,
    include_computers: bool = True,
    include_groups: bool | None = None,
    auto: bool = False,
    dry_run: bool = False,
    request: Any = None,
) -> SyncResult | SyncPreview:
    """Import the selected OUs, save the snapshot and rebuild access.

    ``auto=True`` (periodic reconciler, P5): keep the saved policy as is, refuse to apply a cycle that
    would remove too many users at once (held for an admin; a manual "Sync now" applies it), and do
    not trigger the Keycloak full sync (it has its own schedule).

    ``dry_run=True`` (W8 slice 3 preview): read the directory under the given policy and return a
    ``SyncPreview``. Nothing is written: no policy, snapshot, drift or groups (Mongo or Redis), no
    notification, no audit row, no access compile, no Keycloak sync, no member-index generation.

    W11 slice 3 (F1): every directory read comes before the first write. A read that is refused or
    stops part way raises (409 ``selected_ou_missing`` / 502 ``directory_read_incomplete``) and nothing
    is saved, the new OU selection included; the old snapshot and the published index stay.

    Round 3: a manual sync whose body changes the policy saves it as a guarded admin change, the same
    ``directory_sync_policy.updated`` row as ``PUT /admin/directory/sync-policy`` (``request`` gives the
    row its source IP). The row comes first: no trail, no change and no sync (503). An unchanged policy
    writes no row. A snapshot that cannot be saved fails the sync (503 ``directory_snapshot_not_saved``,
    ``identity.sync_failed``) before any other directory data is written. A group read that fails keeps the
    previous group list and says so (``groups_kept_previous``).

    Round 6: an unreadable saved policy is a 503 ``directory_policy_unreadable`` before any read or write
    (the auto path's caller skips the tick). Round 6b (CTO option 1): a changed policy is the first write,
    its own guarded change on PUT's path, after every refusal (422, 409/502 reads, the mass-removal hold,
    the envelope and size checks, the preview); then the snapshot. A policy Mongo refuses is PUT's 503
    ``directory_policy_not_saved`` (the row ``failed``) and nothing changed. A snapshot refused after it is
    ``directory_snapshot_not_saved`` with ``settings_saved: true``; the policy's row stays ``completed``.
    """
    tenant = _tenant(principal)
    bind = await _load_federation_bind()
    try:
        prior = await store.load_policy(tenant)
    except store.PolicyUnreadable as exc:
        raise policy_unreadable_error(exc) from exc
    bind_dn = str(bind.get("bind_dn") or "")
    if auto:
        policy = prior
    else:
        incoming = SyncPolicy(
            selected_ou_dns=list(selected_ou_dns) if selected_ou_dns is not None else prior.selected_ou_dns,
            include_users=include_users,
            include_computers=include_computers,
            include_groups=bool(include_groups) if include_groups is not None else prior.include_groups,
            selected_group_dns=(
                list(selected_group_dns) if selected_group_dns is not None else prior.selected_group_dns
            ),
        )
        policy = validated_policy(incoming, bind_dn=bind_dn)  # a real sync saves it once the reads are complete
    if not policy.selected_ou_dns:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Select at least one organizational unit to import.",
        )
    previous = await store.load_snapshot(tenant)
    # Round 3b: the group list in use now (what a failed group read would keep; 0: none yet).
    previous_groups = len(await store.list_groups(tenant, members=False, unbounded=True))
    last_seen = _now_iso()
    try:
        read = await _import_live(bind, policy, last_seen)
        users, computers = read
    except HTTPException:
        raise
    except DirectoryReadIncomplete as exc:
        raise await _fail_incomplete(exc, dry_run=dry_run) from exc
    except Exception as exc:
        logger.info("directory sync import failed: %s", exc)
        published = False
        if not dry_run:
            try:
                await _publish("identity.ldap_unreachable", active=True, detail=str(exc)[:200])
                await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
                published = True
            except Exception:
                logger.warning("directory sync failure notification failed", exc_info=True)
        raise _sync_failed_published(HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=LDAP_TLS_UNVERIFIED_DETAIL
            if isinstance(exc, LdapTlsUnverified)
            else "Could not import directory objects from the selected OUs.",
        ), published) from exc
    netbios = dict(getattr(read, "netbios_to_dns", None) or {})
    from ..identity import member_index

    if auto and previous and policy.include_users:
        prev_users = len(previous.users)
        removed = len({u.identity_key() for u in previous.users} - {u.identity_key() for u in users})
        if removed > max(5, prev_users * config.DIRECTORY_MASS_REMOVAL_PCT / 100):
            logger.warning("directory reconcile held: would remove %d of %d users", removed, prev_users)
            await _publish("identity.sync_held", active=True, removed_users=removed, previous_users=prev_users)
            raise _SyncHeld(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Sync held: it would remove {removed} of {prev_users} users. Review, then Sync now.",
            )
    groups_read: list[Any] | None = None
    group_error: Exception | None = None
    if policy.include_groups or policy.selected_group_dns:
        try:
            groups_read = await run_blocking(
                list_groups_sync,
                connection_url=bind["connection_url"],
                bind_dn=bind["bind_dn"],
                bind_password=bind["bind_password"],
                use_start_tls=bind["use_start_tls"],
                selected_ou_dns=policy.selected_ou_dns,
                synced_at=last_seen,
                tenant_id=tenant,
                include_ou_groups=bool(policy.include_groups),
                selected_group_dns=list(policy.selected_group_dns),
                known_person_dns=[u.dn for u in users if getattr(u, "dn", "")],
                in_chain_all_groups=config.DIRECTORY_IN_CHAIN_ALL_GROUPS,
                in_chain_budget_seconds=config.DIRECTORY_IN_CHAIN_BUDGET_SECONDS,
            )
        except DirectoryReadIncomplete as exc:
            # The member pass reads people: a partial set must never look complete (F1).
            raise await _fail_incomplete(exc, dry_run=dry_run) from exc
        except Exception as exc:
            logger.info("directory sync group pull failed: %s", exc)
            group_error = exc
    # --- every directory read is done; nothing has been written yet ---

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
        netbios_to_dns=netbios,
    )
    if groups_read is not None:
        _stamp_member_counts(snapshot.users, groups_read, synced_at=snapshot.synced_at)
    in_chain_skipped = int(getattr(groups_read, "in_chain_skipped", 0) or 0)
    # Round 4: a snapshot over the envelope fails before the first write (the preview says so too).
    try:
        size = snapshot_bytes(tenant, snapshot)
    except Exception as exc:  # a size that cannot be measured refuses the save
        raise await _fail_snapshot(store.SnapshotNotSaved("directory snapshot size not measured"),
                                   dry_run=dry_run) from exc
    counts = member_index.envelope_counts(
        people=len(snapshot.users), groups=len(groups_read) if groups_read is not None else previous_groups,
        snapshot_bytes=size)
    if "snapshot_bytes" in counts["exceeded"]:
        raise await _fail_over_envelope(tenant, counts, dry_run=dry_run)
    preview_groups = [] if groups_read is None and group_error is None else groups_read
    if dry_run:
        return SyncPreview(
            people=len(snapshot.users),
            computers=len(snapshot.computers),
            groups=None if preview_groups is None else len(preview_groups),
            drift=drift,
            truncated_groups=[
                {
                    "id": g.sid or g.object_guid or g.dn,
                    "name": g.cn or g.samaccountname or g.dn,
                    "dn": g.dn,
                    "members_known": len(g.member_dns),
                    "member_count": int(g.member_count),
                }
                for g in (preview_groups or [])
                if g.truncated
            ],
            people_through_picked_groups=_picked_people(snapshot.users),
            picked_groups=_picked_group_rows(policy, preview_groups),
            groups_kept_previous=group_error is not None and previous_groups > 0,
            groups_error_code=_groups_error_code(group_error),
            groups_previous_count=previous_groups,
            max_stale_hours=member_index.max_stale_hours(),
            groups_in_chain_skipped=in_chain_skipped,
        )

    # The first write. Round 6b (CTO option 1): a changed policy is saved first, as PUT's guarded change
    # (trail row, then the policy alone); then the snapshot.
    settings_saved = False
    change = None if auto else _policy_change(prior, policy)
    if change is not None and _changes_anything(change):
        try:
            policy = await _save_policy_change(request, principal, tenant, change, policy)
        except store.PolicyNotSaved as exc:
            raise await _fail_policy_not_saved(exc) from exc
        settings_saved = True
    try:
        await store.save_snapshot(tenant, snapshot)
    except store.SnapshotNotSaved as exc:
        raise await _fail_snapshot(exc, settings_saved=settings_saved) from exc
    if not auto:
        try:
            await _publish("identity.sync_held", active=False, removed_users=0, previous_users=0)
        except Exception:
            logger.warning("directory sync_held clear failed", exc_info=True)
    groups_imported = 0
    if groups_read is not None:
        try:
            groups_imported = await store.replace_groups(tenant, groups_read, synced_at=last_seen)
        except Exception as exc:
            # Round 5 (CTO (B)): Mongo holds the only member lists, so a failed group write fails the sync.
            await _audit_groups_failed(principal, tenant, exc)
            raise await _fail_groups_not_saved(exc) from exc
    if group_error is not None:
        # Users/computers still saved; the group read failed and the previous group list is kept.
        await _audit_groups_failed(principal, tenant, group_error)
    if groups_read is not None or group_error is not None:
        # W11 round 3: an inbox item while the group read fails (the previous list in use, or none yet:
        # round 3b says which), cleared by a good group read.
        code = _groups_error_code(group_error) or "none"
        fields: dict[str, Any] = {"groups_previous_count": previous_groups,
                                  "max_stale_hours": member_index.max_stale_hours()}
        if group_error is not None:
            fields["summary"] = _kept_previous_summary(code, previous_groups)
        try:
            await _publish(
                "identity.groups_kept_previous", active=group_error is not None, groups_error_code=code, **fields
            )
        except Exception:
            logger.warning("directory sync: groups_kept_previous notification failed", exc_info=True)
    try:
        # Round 3b: groups whose own last good read is too old (the leader also follows the clock).
        mirrors = await store.list_groups(tenant, members=False, unbounded=True)
        await _publish("identity.groups_stale", **member_index.groups_stale_payload(g.synced_at for g in mirrors))
    except Exception:
        logger.warning("directory sync: groups_stale notification failed", exc_info=True)
    await store.save_last_drift(tenant, drift)
    # W8 slice 3: the background leader builds the next member-index generation from this snapshot.

    await member_index.request_rebuild(tenant, synced_at=last_seen)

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
        # Round 6c (CTO rulings, item 2): no pending record, no trigger; the alert stands, nothing clears it.
        if not await store.mark_keycloak_pending(tenant):
            logger.error("directory sync: Keycloak full sync not triggered: its pending record was not written")
            raise _SkipKeycloak()
        from ..admin_directory_users import trigger_keycloak_ldap_full_sync

        await trigger_keycloak_ldap_full_sync(tenant=tenant)
        keycloak_triggered = True
    except _SkipKeycloak:
        pass
    except HTTPException as exc:
        if exc.status_code == status.HTTP_429_TOO_MANY_REQUESTS:  # round 6c: the pending record stays
            logger.info("directory sync: Keycloak full sync on cooldown")
        else:
            logger.warning("directory sync: Keycloak full sync failed: %s", exc.detail)
            await store.record_keycloak_failure(tenant, str(exc.detail))  # round 6c
            try:
                await _publish("identity.sync_failed", active=True, detail=str(exc.detail)[:200])
            except Exception:
                logger.warning("directory sync Keycloak notify failed", exc_info=True)
    except Exception as exc:
        logger.warning("directory sync: Keycloak full sync failed: %s", exc)
        await store.record_keycloak_failure(tenant, str(exc))  # round 6c
        try:
            await _publish("identity.sync_failed", active=True, detail=str(exc)[:200])
        except Exception:
            logger.warning("directory sync Keycloak notify failed", exc_info=True)
    if keycloak_triggered:
        await store.clear_keycloak_failure(tenant)  # round 6c: only a good trigger writes failed: False

    try:
        await _publish("identity.ldap_unreachable", active=False, detail="ldap_ok")
        # Round 6b: a good periodic sync clears a skipped tick's item too; round 6c: only with no Keycloak
        # trigger failure recorded (the tick never ran the trigger).
        if keycloak_triggered or (auto and await _no_keycloak_failure(tenant)):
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
                    "selected_group_count": len(policy.selected_group_dns),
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
        people_through_picked_groups=_picked_people(snapshot.users),
        groups_kept_previous=group_error is not None and previous_groups > 0,
        groups_error_code=_groups_error_code(group_error),
        groups_previous_count=previous_groups,
        max_stale_hours=member_index.max_stale_hours(),
        groups_in_chain_skipped=in_chain_skipped,
    )


async def list_directory_groups(tenant: str, *, limit: int = 500) -> list[dict[str, Any]]:
    """Console group rows. Round 3b: ``stale`` (server-computed: this group's last good read, ``synced_at``,
    is older than ``max_stale_hours`` or unknown, so its allows are off) and ``max_stale_hours``."""
    from ..identity.member_index import max_stale_hours, read_is_stale

    hours = max_stale_hours()
    rows = []
    for r in await store.list_groups(tenant, members=False, include_deleted=False, limit=limit):
        row = r.to_dict()
        for name in store.MEMBER_FIELDS:  # round 5: rows only (the member lists are read from Mongo, not here)
            row.pop(name, None)
        row.pop("nested_group_dns_not_imported", None)  # round 3b: the console gets the count, never names
        row.pop("in_chain_skipped", None)  # round 4: the status count says it
        row["stale"] = read_is_stale(r.synced_at)
        row["max_stale_hours"] = hours
        rows.append(row)
    return rows


async def status_extras(tenant: str) -> dict[str, Any]:
    """``GET /admin/directory/sync-status`` extras. W11 round 6: an unreadable policy is ``policy: null`` with
    ``policy_unreadable: true`` (never the default policy); the rest of the status still answers."""
    policy: dict[str, Any] | None = None
    try:
        policy = (await store.load_policy(tenant)).to_dict()
    except store.PolicyUnreadable as exc:
        logger.warning("directory sync-status: %s", exc)
    snapshot = await store.load_snapshot(tenant)
    drift = await store.load_last_drift(tenant)
    groups_synced = await store.groups_count(tenant)
    last_group_sync = None
    groups = await store.list_groups(tenant, members=False, limit=1)
    if groups:
        last_group_sync = groups[0].synced_at or None
    from ..identity import member_index
    from ..identity.member_index import max_stale_hours, stale_groups

    mirrors = await store.list_groups(tenant, members=False, unbounded=True)
    groups_stale, oldest = stale_groups(g.synced_at for g in mirrors)
    served = member_index.status(tenant)
    attribution: dict[str, Any] = {}
    try:
        from ..access.principal import attribution_pct

        attribution = await attribution_pct(tenant_id=tenant)
    except Exception:
        attribution = {"with_principal_pct": None, "honesty": "attribution unmeasured"}
    return {
        "policy": policy,
        "policy_unreadable": policy is None,
        "last_drift": drift.to_dict() if drift else None,
        "snapshot_synced_at": snapshot.synced_at if snapshot else None,
        "groups_synced": groups_synced,
        "last_group_sync": last_group_sync,
        # Round 3b: groups whose own last good read is too old (allows off, blocks kept).
        "groups_stale": groups_stale,
        "oldest_group_synced_at": oldest,
        "max_stale_hours": max_stale_hours(),
        # Round 4: groups whose in-chain read the budget skipped or cut (DIRECTORY_IN_CHAIN_ALL_GROUPS), and
        # the directory above the envelope (this worker's view, from the leader's shared state).
        "groups_in_chain_skipped": sum(1 for g in mirrors if g.in_chain_skipped),
        "over_envelope": served["over_envelope"],
        "over_envelope_counts": served["over_envelope_counts"],
        "attribution": attribution,
    }


class _SkipKeycloak(Exception):
    """Internal: the periodic reconciler leaves the Keycloak full sync to its own schedule."""


class _SyncHeld(HTTPException):
    """The mass-removal hold's 409 (``auto=True`` only). It has raised ``identity.sync_held``, so the periodic
    reconciler raises no ``identity.sync_failed`` for it; any other 409 (``selected_ou_missing``, SSO off) does."""


async def _publish_policy_unreadable() -> None:
    """Round 6b: a periodic tick skipped on an unreadable policy raises ``identity.sync_failed`` (its inbox
    text as is). The next good sync or drift tick clears it (``detail="sync_ok"``)."""
    try:
        await _publish("identity.sync_failed", active=True, detail="directory_policy_unreadable")
    except Exception as exc:  # round 6c: the type only (a Redis error's text can carry host:port)
        logger.warning("directory periodic failure notification failed (%s)", type(exc).__name__)


async def _no_keycloak_failure(tenant: str) -> bool:
    """Round 6c (CTO ruling 2): a tick that never ran the Keycloak trigger clears ``identity.sync_failed`` only
    when no trigger failure is recorded. An unreadable record keeps the alert (logged; the store counted it)."""
    try:
        return not await store.keycloak_failure_recorded(tenant)
    except store.KeycloakRecordUnreadable as exc:
        logger.warning("directory sync_failed kept: %s", exc)
        return False


def _auto_sync_failure_detail(exc: Exception) -> str:
    """W11 s3 (FACTS (e)): the bell's detail. An HTTP refusal's text (200 characters, as the drift path) or its
    dict's ``code`` (never its ``dn``); any other error its type only (its text can carry host:port)."""
    if not isinstance(exc, HTTPException):
        return type(exc).__name__
    if isinstance(exc.detail, str):
        return exc.detail[:200]
    code = exc.detail.get("code") if isinstance(exc.detail, dict) else None
    return str(code)[:200] if code else f"HTTP {exc.status_code}"


async def _publish_auto_sync_failed(exc: Exception) -> None:
    """W11 s3: a failed periodic sync raises ``identity.sync_failed``; the next good auto sync clears it (round
    6c, in ``sync_now``). A publish that fails is logged (the type only, as round 6c) and never raised."""
    try:
        await _publish("identity.sync_failed", active=True, detail=_auto_sync_failure_detail(exc))
    except Exception as pub_exc:
        logger.warning("directory auto sync failure notification failed (%s)", type(pub_exc).__name__)


async def reconcile_periodic(*, tenant: str = "global") -> SyncResult | DriftReport | None:
    """Periodic job: apply AD changes (DIRECTORY_AUTO_SYNC, default on) or only report drift.

    W11 round 6: an unreadable policy skips the tick (logged; the store counted it): no sync on defaults.
    Round 6b: the skip raises ``identity.sync_failed``. W11 s3 (FACTS (e)): so does a sync that fails, except
    the mass-removal hold (it raised ``identity.sync_held``). An HTTP refusal returns None; any other error is
    re-raised after the publish (``loop.py`` logs it); ``asyncio.CancelledError`` is not caught. Round 2: a
    refusal whose path has published ``identity.sync_failed`` itself (``_sync_failed_published``) keeps that
    path's detail; the reconciler publishes nothing over it."""
    if not config.DIRECTORY_AUTO_SYNC:
        return await check_drift_periodic(tenant=tenant)
    try:
        policy = await store.load_policy(tenant)
    except store.PolicyUnreadable as exc:
        logger.warning("directory reconcile skipped: %s", exc)
        await _publish_policy_unreadable()
        return None
    if not policy.selected_ou_dns or await store.load_snapshot(tenant) is None:
        return None  # nothing imported yet: the first import is a deliberate admin action
    reconciler = Identity(tenant_id=tenant, user_id="directory-reconciler", claims={})
    try:
        return await sync_now(reconciler, auto=True)
    except _SyncHeld as exc:  # held for an admin, not a failure
        logger.info("directory reconcile not applied: %s", exc.detail)
        return None
    except HTTPException as exc:
        if getattr(exc, "sync_failed_published", False) is not True:  # round 2: never over the path's detail
            await _publish_auto_sync_failed(exc)
        logger.info("directory reconcile not applied: %s", exc.detail)
        return None
    except Exception as exc:
        await _publish_auto_sync_failed(exc)
        raise


async def check_drift_periodic(*, tenant: str = "global") -> DriftReport | None:
    """Compare live AD under the saved policy to the snapshot; notify on drift or failure.

    W11 round 6: an unreadable policy skips the tick (logged; the store counted it): no drift on defaults.
    Round 6b: the skip raises ``identity.sync_failed``."""
    try:
        policy = await store.load_policy(tenant)
    except store.PolicyUnreadable as exc:
        logger.warning("directory drift check skipped: %s", exc)
        await _publish_policy_unreadable()
        return None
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
        if await _no_keycloak_failure(tenant):  # round 6c: never clears a Keycloak failure it did not check
            await _publish("identity.sync_failed", active=False, detail="sync_ok")
        await _publish_drift(drift)
    except Exception:
        logger.warning("directory periodic drift notification failed", exc_info=True)
    return drift
