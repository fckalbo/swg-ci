"""Directory sync policy, OU tree, snapshot, and drift models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


class PolicyValidationError(ValueError):
    """Raised when a sync policy cannot be stored."""


def _normalize_dn(dn: str) -> str:
    return " ".join((dn or "").strip().split())


def _dn_key(dn: str) -> str:
    return _normalize_dn(dn).casefold()


def validate_selected_ous(selected_ou_dns: list[str], *, bind_dn: str = "") -> list[str]:
    """Return cleaned OU DNs. Reject empty values and the LDAP bind DN itself."""
    cleaned: list[str] = []
    seen: set[str] = set()
    bind_key = _dn_key(bind_dn) if bind_dn else ""
    for raw in selected_ou_dns or []:
        dn = _normalize_dn(str(raw or ""))
        if not dn:
            raise PolicyValidationError("empty DN")
        if bind_key and _dn_key(dn) == bind_key:
            raise PolicyValidationError("bind DN cannot be selected as an OU")
        key = _dn_key(dn)
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(dn)
    return cleaned


# W8 slice 3: single security groups picked beside the OUs (plan §4.1). A bound, not a quota: each
# pick is one base read at every sync.
MAX_SELECTED_GROUPS = 500


def validate_selected_groups(selected_group_dns: list[str], *, bind_dn: str = "") -> list[str]:
    """Return cleaned group DNs. Reject empty values, non-DNs, OU / domain DNs and the bind DN."""
    cleaned: list[str] = []
    seen: set[str] = set()
    bind_key = _dn_key(bind_dn) if bind_dn else ""
    for raw in selected_group_dns or []:
        dn = _normalize_dn(str(raw or ""))
        if not dn:
            raise PolicyValidationError("empty group DN")
        head = dn.split(",", 1)[0]
        if "=" not in head or not head.split("=", 1)[1].strip():
            raise PolicyValidationError("not a distinguished name")
        if head.split("=", 1)[0].strip().upper() in ("OU", "DC"):
            raise PolicyValidationError("select an OU under selected_ou_dns, not as a group")
        if bind_key and _dn_key(dn) == bind_key:
            raise PolicyValidationError("bind DN cannot be selected as a group")
        key = _dn_key(dn)
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(dn)
    if len(cleaned) > MAX_SELECTED_GROUPS:
        raise PolicyValidationError(f"at most {MAX_SELECTED_GROUPS} groups can be selected")
    return cleaned


# G0a: max members stored per AD group (honesty: truncated flag when overflow).
MEMBER_CAP = 5000


def _str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [str(x) for x in raw if str(x).strip()]


@dataclass
class SyncPolicy:
    selected_ou_dns: list[str] = field(default_factory=list)
    include_users: bool = True
    include_computers: bool = True
    # Opt-in — default false so existing installs never pull groups until operators enable.
    include_groups: bool = False
    # W8 slice 3: single groups imported whatever include_groups says (picking one is the opt-in).
    selected_group_dns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "selected_ou_dns": list(self.selected_ou_dns),
            "include_users": bool(self.include_users),
            "include_computers": bool(self.include_computers),
            "include_groups": bool(self.include_groups),
            "selected_group_dns": list(self.selected_group_dns),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> SyncPolicy:
        raw = data if isinstance(data, dict) else {}
        return cls(
            selected_ou_dns=_str_list(raw.get("selected_ou_dns") or []),
            include_users=bool(raw.get("include_users", True)),
            include_computers=bool(raw.get("include_computers", True)),
            include_groups=bool(raw.get("include_groups", False)),
            selected_group_dns=_str_list(raw.get("selected_group_dns") or []),
        )


@dataclass
class DirectoryGroupRecord:
    """AD security-group mirror (read-only in Access Control)."""

    object_guid: str
    sid: str
    dn: str
    cn: str
    samaccountname: str = ""
    group_scope: str = ""
    member_dns: list[str] = field(default_factory=list)
    member_user_guids: list[str] = field(default_factory=list)
    member_count: int = 0
    truncated: bool = False
    synced_at: str = ""
    source_idp: str = "ldap"
    sync_error: str | None = None
    deleted_in_ad_at: str | None = None
    tenant_id: str = "global"
    # W11 round 3b (display only; the index works the same numbers out). members_unresolved: member DNs
    # that are neither a person nor a group (people outside the OUs, computers, contacts, foreign
    # principals, unreadable DNs). nested_groups_not_imported: member DNs the DN-only group read found to
    # be groups the box did not import (their DNs: nested_group_dns_not_imported, kept for the index).
    # members_unresolved_exact is False (with the ldap_result reason) when that read did not complete,
    # so members_unresolved is an over-count; None on a mirror written before round 3b.
    members_unresolved: int = 0
    nested_groups_not_imported: int = 0
    # Round 4 item 0 (c): True (picked), False (its walk reaches no pick), None (its walk reaches one).
    nested_groups_covered: bool | None = False
    members_unresolved_exact: bool | None = True
    members_unresolved_inexact_reason: str | None = None
    nested_group_dns_not_imported: list[str] = field(default_factory=list)
    # Round 3b: the DN is in the policy's selected_group_dns (case-insensitive), as of this group read.
    picked: bool = False
    # Round 4 (DIRECTORY_IN_CHAIN_ALL_GROUPS, off by default): an OU-imported group's people at every
    # nesting level, from one complete paged in-chain read (GUIDs); None when there was none. A read the
    # per-sync budget skipped or cut is never kept (``in_chain_skipped``: the member walk is used).
    in_chain_user_guids: list[str] | None = None
    in_chain_skipped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "object_guid": self.object_guid,
            "sid": self.sid,
            "dn": self.dn,
            "cn": self.cn,
            "samaccountname": self.samaccountname,
            "group_scope": self.group_scope,
            "member_dns": list(self.member_dns),
            "member_user_guids": list(self.member_user_guids),
            "member_count": int(self.member_count),
            "truncated": bool(self.truncated),
            "synced_at": self.synced_at,
            "source_idp": self.source_idp,
            "sync_error": self.sync_error,
            "deleted_in_ad_at": self.deleted_in_ad_at,
            "tenant_id": self.tenant_id,
            "members_unresolved": int(self.members_unresolved),
            "nested_groups_not_imported": int(self.nested_groups_not_imported),
            "nested_groups_covered": self.nested_groups_covered,
            "members_unresolved_exact": self.members_unresolved_exact,
            "members_unresolved_inexact_reason": self.members_unresolved_inexact_reason,
            "nested_group_dns_not_imported": list(self.nested_group_dns_not_imported),
            "picked": bool(self.picked),
            "in_chain_user_guids": None if self.in_chain_user_guids is None else list(self.in_chain_user_guids),
            "in_chain_skipped": bool(self.in_chain_skipped),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> DirectoryGroupRecord:
        raw = data if isinstance(data, dict) else {}
        dns = raw.get("member_dns") or []
        guids = raw.get("member_user_guids") or []
        nested = raw.get("nested_group_dns_not_imported") or []
        exact = raw.get("members_unresolved_exact")
        # A mirror from before 3b has no value: false unless it is picked.
        covered = raw["nested_groups_covered"] if "nested_groups_covered" in raw else raw.get("picked") is True
        chain = raw.get("in_chain_user_guids")
        return cls(
            object_guid=str(raw.get("object_guid") or ""),
            sid=str(raw.get("sid") or ""),
            dn=str(raw.get("dn") or ""),
            cn=str(raw.get("cn") or ""),
            samaccountname=str(raw.get("samaccountname") or ""),
            group_scope=str(raw.get("group_scope") or ""),
            member_dns=[str(x) for x in dns if str(x).strip()] if isinstance(dns, list) else [],
            member_user_guids=[str(x) for x in guids if str(x).strip()] if isinstance(guids, list) else [],
            member_count=int(raw.get("member_count") or 0),
            truncated=bool(raw.get("truncated", False)),
            synced_at=str(raw.get("synced_at") or ""),
            source_idp=str(raw.get("source_idp") or "ldap"),
            sync_error=(str(raw["sync_error"]) if raw.get("sync_error") else None),
            deleted_in_ad_at=(str(raw["deleted_in_ad_at"]) if raw.get("deleted_in_ad_at") else None),
            tenant_id=str(raw.get("tenant_id") or "global"),
            members_unresolved=int(raw.get("members_unresolved") or 0),
            nested_groups_not_imported=int(raw.get("nested_groups_not_imported") or 0),
            nested_groups_covered=covered if covered is None or isinstance(covered, bool) else False,
            members_unresolved_exact=exact if isinstance(exact, bool) else None,
            members_unresolved_inexact_reason=(
                str(raw["members_unresolved_inexact_reason"]) if raw.get("members_unresolved_inexact_reason") else None
            ),
            nested_group_dns_not_imported=(
                [str(x) for x in nested if str(x).strip()] if isinstance(nested, list) else []
            ),
            picked=raw.get("picked") is True,
            in_chain_user_guids=[str(x) for x in chain if str(x).strip()] if isinstance(chain, list) else None,
            in_chain_skipped=raw.get("in_chain_skipped") is True,
        )


@dataclass
class OuNode:
    dn: str
    name: str
    object_class: str = "organizationalUnit"
    children: list[OuNode] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dn": self.dn,
            "name": self.name,
            "object_class": self.object_class,
            "children": [c.to_dict() for c in self.children],
        }


@dataclass
class InventoryRecord:
    object_guid: str
    kind: str
    name: str
    ou_dn: str
    last_seen: str
    dns_hostname: str = ""
    operating_system: str = ""
    # AD userAccountControl ACCOUNTDISABLE (0x2): disabled users get no group-based access (P5).
    disabled: bool = False
    # AD objectSid (users; W7 AS-1). Empty for snapshots synced before it and for non-AD LDAP.
    sid: str = ""
    # W8 slice 3: the member index maps sAMAccountName (per domain) to the GUID; ``name`` may be the CN.
    samaccountname: str = ""
    # W11 slice 3 (Q3): ``source="picked_group"`` is a person outside the selected OUs, read because a
    # picked group holds them, for rule matching only; ``dn`` lets their groups place them.
    # ``picked_by``: the picked groups that hold this person in chain, OU rows included (round 3).
    source: str = "ou"
    picked_by: list[str] = field(default_factory=list)
    dn: str = ""

    def identity_key(self) -> str:
        if self.object_guid:
            return f"{self.kind}:{self.object_guid}"
        return f"{self.kind}:{_dn_key(self.name)}|{_dn_key(self.ou_dn)}"

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        # OU rows keep their stored shape: the Q3 fields are written only when they say something.
        if out["source"] == "ou":
            out.pop("source")
        for key in ("picked_by", "dn"):
            if not out[key]:
                out.pop(key)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> InventoryRecord:
        raw = data if isinstance(data, dict) else {}
        return cls(
            object_guid=str(raw.get("object_guid") or ""),
            kind=str(raw.get("kind") or ""),
            name=str(raw.get("name") or ""),
            ou_dn=str(raw.get("ou_dn") or ""),
            last_seen=str(raw.get("last_seen") or ""),
            dns_hostname=str(raw.get("dns_hostname") or ""),
            operating_system=str(raw.get("operating_system") or ""),
            disabled=bool(raw.get("disabled") or False),
            sid=str(raw.get("sid") or ""),
            samaccountname=str(raw.get("samaccountname") or ""),
            source=str(raw.get("source") or "ou"),
            picked_by=_str_list(raw.get("picked_by") or []),
            dn=str(raw.get("dn") or ""),
        )


@dataclass
class InventorySnapshot:
    users: list[InventoryRecord] = field(default_factory=list)
    computers: list[InventoryRecord] = field(default_factory=list)
    synced_at: str | None = None
    selected_ou_dns: list[str] = field(default_factory=list)
    # W11 slice 3 (F4): NetBIOS domain name → DNS domain, both casefolded, from the forest's crossRef
    # objects. Empty when they could not be read: a NetBIOS login then resolves to "not in directory".
    netbios_to_dns: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "users": [u.to_dict() for u in self.users],
            "computers": [c.to_dict() for c in self.computers],
            "synced_at": self.synced_at,
            "selected_ou_dns": list(self.selected_ou_dns),
            "netbios_to_dns": dict(self.netbios_to_dns),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> InventorySnapshot:
        raw = data if isinstance(data, dict) else {}
        users = raw.get("users") or []
        computers = raw.get("computers") or []
        dns = raw.get("selected_ou_dns") or []
        netbios = raw.get("netbios_to_dns") or {}
        return cls(
            users=[InventoryRecord.from_dict(u) for u in users if isinstance(u, dict)],
            computers=[InventoryRecord.from_dict(c) for c in computers if isinstance(c, dict)],
            synced_at=str(raw.get("synced_at") or "") or None,
            selected_ou_dns=[str(x) for x in dns if str(x).strip()] if isinstance(dns, list) else [],
            netbios_to_dns=(
                {str(k).casefold(): str(v).casefold() for k, v in netbios.items() if str(k).strip() and str(v).strip()}
                if isinstance(netbios, dict)
                else {}
            ),
        )


@dataclass
class DriftReport:
    added: int = 0
    removed: int = 0
    added_users: int = 0
    removed_users: int = 0
    added_computers: int = 0
    removed_computers: int = 0

    def to_dict(self) -> dict[str, int]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> DriftReport:
        raw = data if isinstance(data, dict) else {}
        return cls(
            added=int(raw.get("added") or 0),
            removed=int(raw.get("removed") or 0),
            added_users=int(raw.get("added_users") or 0),
            removed_users=int(raw.get("removed_users") or 0),
            added_computers=int(raw.get("added_computers") or 0),
            removed_computers=int(raw.get("removed_computers") or 0),
        )


@dataclass
class SyncPreview:
    """``POST /admin/directory/sync?dry_run=1``: what an import would do; nothing is written."""

    people: int = 0
    computers: int = 0
    groups: int | None = 0  # None: the group read failed (the real sync would still save people)
    drift: DriftReport = field(default_factory=DriftReport)
    truncated_groups: list[dict[str, Any]] = field(default_factory=list)
    # W11 slice 3: ``people`` counts everyone the sync would save; this is the part read through picked
    # groups (Q3). ``picked_groups``: ``{dn, name, members_unresolved, nested_groups_not_imported,
    # nested_groups_covered, members_unresolved_exact, members_unresolved_inexact_reason}`` per pick
    # (F3, round 3b; all None when the group was not read).
    people_through_picked_groups: int = 0
    picked_groups: list[dict[str, Any]] = field(default_factory=list)
    # W11 round 3: the group read failed, so a real sync would keep the previous group list.
    # ``groups_error_code``: the closed ``ldap_result`` value of an LDAP refusal, else "other"; None when read.
    # Round 3b: kept only when there is a previous list; ``groups_previous_count`` is its size (0: none, so
    # no group rules apply yet). ``max_stale_hours``: when a group's last good read stops its allows.
    groups_kept_previous: bool = False
    groups_error_code: str | None = None
    groups_previous_count: int = 0
    max_stale_hours: int = 24
    # Round 4: OU-imported groups whose in-chain read the per-sync budget skipped or cut (member walk).
    groups_in_chain_skipped: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": True,
            "people": self.people,
            "computers": self.computers,
            "groups": self.groups,
            "added": self.drift.added,
            "removed": self.drift.removed,
            "truncated_groups": [dict(g) for g in self.truncated_groups],
            "drift": self.drift.to_dict(),
            "people_through_picked_groups": self.people_through_picked_groups,
            "picked_groups": [dict(g) for g in self.picked_groups],
            "groups_kept_previous": self.groups_kept_previous,
            "groups_error_code": self.groups_error_code,
            "groups_previous_count": self.groups_previous_count,
            "max_stale_hours": self.max_stale_hours,
            "groups_in_chain_skipped": self.groups_in_chain_skipped,
        }


@dataclass
class SyncResult:
    users_imported: int = 0
    computers_imported: int = 0
    groups_imported: int = 0
    keycloak_triggered: bool = False
    last_sync: str | None = None
    drift: DriftReport | None = None
    # W11 slice 3 (Q3): the part of ``users_imported`` read through picked groups.
    people_through_picked_groups: int = 0
    # W11 round 3: the group read (or its save) failed and the previous group list was kept.
    # ``groups_error_code``: the closed ``ldap_result`` value of an LDAP refusal, else "other"; None when read.
    # Round 3b: kept only when there is a previous list (``groups_previous_count``, 0 when none).
    groups_kept_previous: bool = False
    groups_error_code: str | None = None
    groups_previous_count: int = 0
    max_stale_hours: int = 24
    groups_in_chain_skipped: int = 0  # round 4 (see SyncPreview)

    def to_dict(self) -> dict[str, Any]:
        return {
            "users_imported": self.users_imported,
            "computers_imported": self.computers_imported,
            "groups_imported": self.groups_imported,
            "keycloak_triggered": self.keycloak_triggered,
            "last_sync": self.last_sync,
            "drift": self.drift.to_dict() if self.drift else None,
            "people_through_picked_groups": self.people_through_picked_groups,
            "groups_kept_previous": self.groups_kept_previous,
            "groups_error_code": self.groups_error_code,
            "groups_previous_count": self.groups_previous_count,
            "max_stale_hours": self.max_stale_hours,
            "groups_in_chain_skipped": self.groups_in_chain_skipped,
        }
