"""Resolve group_ref → subject identities (emails / sAMAccountName)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ..directory_sync import store as dir_store
from . import store as access_store
from .models import AccessGrant, GroupRef
from .principal import normalize_principal, principal_from_directory_user


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def grant_expired(grant: AccessGrant, *, now: datetime | None = None, enforce: bool = False) -> bool:
    """A0.1: when enforce=True, valid_until in the past means expired."""
    if not enforce or not grant.valid_until:
        return False
    until = _parse_iso(grant.valid_until)
    if until is None:
        return False
    if until.tzinfo is None:
        until = until.replace(tzinfo=UTC)
    stamp = now or datetime.now(UTC)
    return stamp >= until


async def resolve_ad_group_members(tenant: str, group_id: str) -> tuple[list[str], list[str]]:
    """Return (subjects, predicates) for an AD group id (sid, object_guid or dn).

    P5 rules: a group whose member list was cut at MEMBER_CAP grants nobody (fail closed, never a
    partial list); members whose AD account is disabled get nothing; groups nested inside the
    group (when they were synced too) are expanded, with cycle protection.
    """
    try:
        groups = await dir_store.list_groups(tenant, members=True, include_deleted=False, limit=2000)
    except dir_store.GroupMembersUnreadable:
        # W11 round 5: the member lists live in Mongo only. Unreadable, the group grants nobody (as a cut list).
        return [], ["directory members unreadable: fail-closed (no one granted until the member lists can be read)"]
    snap = await dir_store.load_snapshot(tenant)
    return _resolve_ad_group(group_id, groups, snap, stack=set())


def _resolve_ad_group(group_id: str, groups, snap, *, stack: set[str]) -> tuple[list[str], list[str]]:
    match = None
    for g in groups:
        if g.sid == group_id or g.object_guid == group_id or g.dn == group_id:
            match = g
            break
    if match is None:
        return [], [f"ad group {group_id} not found in directory_groups snapshot"]
    predicates = [
        f"ad:{match.cn or match.samaccountname or match.sid}",
        f"synced_at {match.synced_at or 'unknown'}",
    ]
    if match.deleted_in_ad_at:
        predicates.append(f"deleted_in_ad_at={match.deleted_in_ad_at}")
        return [], predicates
    if match.truncated:
        predicates.append("truncated member list: fail-closed (no one granted until the full list syncs)")
        return [], predicates
    stack.add(match.dn or group_id)

    users = list(snap.users) if snap else []
    disabled = {u.object_guid for u in users if u.object_guid and getattr(u, "disabled", False)}
    guid_to_name: dict[str, str] = {u.object_guid: u.name for u in users if u.object_guid}
    # Prefer UPN/email when inventory has it (107); also keep sAMAccountName alias.
    guid_aliases: dict[str, list[str]] = {}
    for u in users:
        if not u.object_guid:
            continue
        aliases: list[str] = []
        prin = principal_from_directory_user(u)
        if prin:
            aliases.append(prin)
        sam = normalize_principal(getattr(u, "samaccountname", None) or "")
        if sam:
            aliases.append(sam)
        name = normalize_principal(guid_to_name.get(u.object_guid) or u.name or "")
        if name:
            aliases.append(name)
        guid_aliases[u.object_guid] = aliases

    subjects: list[str] = []
    skipped_disabled = 0
    for guid in match.member_user_guids:
        if guid in disabled:
            skipped_disabled += 1
            continue
        al = guid_aliases.get(guid) or []
        if al:
            subjects.extend(al)
        elif guid_to_name.get(guid):
            subjects.append(normalize_principal(guid_to_name[guid]))
    if skipped_disabled:
        predicates.append(f"{skipped_disabled} disabled AD account(s) excluded")

    group_dns = {g.dn.casefold(): g for g in groups if g.dn}
    nested_dns = [dn for dn in match.member_dns if dn.casefold() in group_dns]
    for dn in nested_dns:
        nested = group_dns[dn.casefold()]
        if (nested.dn or "") in stack:
            predicates.append(f"cycle skipped {nested.cn or nested.dn}")
            continue
        sub, preds = _resolve_ad_group(nested.dn, groups, snap, stack=stack)
        subjects.extend(sub)
        predicates.append(f"nested {nested.cn or nested.dn}: {len(sub)} member(s)")
        predicates.extend(p for p in preds if "fail-closed" in p or "cycle" in p)
    # DN fallback (members outside the synced OUs) — never when it would re-admit disabled accounts.
    if not subjects and not skipped_disabled:
        nested_set = {dn.casefold() for dn in nested_dns}
        for dn in match.member_dns:
            if dn.casefold() in nested_set:
                continue
            # CN=alice,OU=... → alice
            head = dn.split(",", 1)[0]
            if "=" in head:
                subjects.append(normalize_principal(head.split("=", 1)[1].strip()))
            elif dn.strip():
                subjects.append(normalize_principal(dn.strip()))
    subjects = sorted({s for s in subjects if s}, key=str.casefold)
    return subjects, predicates


async def resolve_local_group_members(
    tenant: str,
    group_id: str,
    *,
    recurse: bool = False,
    _stack: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    group = await access_store.get_local_group(tenant, group_id)
    if group is None:
        return [], [f"local group {group_id} not found"]
    predicates = [f"local:{group.name}"]
    subjects = list(group.members_users)
    stack = _stack or set()
    stack.add(group_id)
    if recurse:
        for ref in group.member_group_refs:
            kind = str(ref.get("kind") or "ad")
            rid = str(ref.get("id") or "").strip()
            if not rid or rid in stack:
                if rid in stack:
                    predicates.append(f"cycle skipped {rid}")
                continue
            if kind == "local":
                nested, preds = await resolve_local_group_members(
                    tenant, rid, recurse=True, _stack=stack
                )
            elif kind == "keycloak":
                from .keycloak_groups import resolve_keycloak_group_members

                nested, preds = await resolve_keycloak_group_members(rid)
            else:
                nested, preds = await resolve_ad_group_members(tenant, rid)
            subjects.extend(nested)
            predicates.extend(preds)
    subjects = sorted({s for s in subjects if s}, key=str.casefold)
    return subjects, predicates


async def resolve_group_ref(
    tenant: str,
    ref: GroupRef,
    *,
    recurse_local: bool = False,
) -> tuple[list[str], list[str]]:
    if ref.kind == "local":
        return await resolve_local_group_members(tenant, ref.id, recurse=recurse_local)
    if ref.kind == "keycloak":
        from .keycloak_groups import resolve_keycloak_group_members

        return await resolve_keycloak_group_members(ref.id)
    return await resolve_ad_group_members(tenant, ref.id)


async def resolve_grant_subjects(
    tenant: str,
    grant: AccessGrant,
    *,
    enforce_expiry: bool = False,
    recurse_local: bool = False,
) -> tuple[list[str], list[str], bool]:
    """Returns subjects, predicates, skipped_expired."""
    if not grant.enabled:
        return [], ["grant disabled"], False
    if grant_expired(grant, enforce=enforce_expiry):
        return [], [f"grant expired valid_until={grant.valid_until}"], True
    subjects, predicates = await resolve_group_ref(
        tenant, grant.group_ref, recurse_local=recurse_local
    )
    predicates = [f"grant {grant.grant_id}"] + predicates
    return subjects, predicates, False
