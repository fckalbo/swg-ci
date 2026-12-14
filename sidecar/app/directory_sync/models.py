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


# G0a: max members stored per AD group (honesty: truncated flag when overflow).
MEMBER_CAP = 5000


@dataclass
class SyncPolicy:
    selected_ou_dns: list[str] = field(default_factory=list)
    include_users: bool = True
    include_computers: bool = True
    # Opt-in — default false so existing installs never pull groups until operators enable.
    include_groups: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "selected_ou_dns": list(self.selected_ou_dns),
            "include_users": bool(self.include_users),
            "include_computers": bool(self.include_computers),
            "include_groups": bool(self.include_groups),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> SyncPolicy:
        raw = data if isinstance(data, dict) else {}
        dns = raw.get("selected_ou_dns") or []
        if not isinstance(dns, list):
            dns = []
        return cls(
            selected_ou_dns=[str(x) for x in dns if str(x).strip()],
            include_users=bool(raw.get("include_users", True)),
            include_computers=bool(raw.get("include_computers", True)),
            include_groups=bool(raw.get("include_groups", False)),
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
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> DirectoryGroupRecord:
        raw = data if isinstance(data, dict) else {}
        dns = raw.get("member_dns") or []
        guids = raw.get("member_user_guids") or []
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

    def identity_key(self) -> str:
        if self.object_guid:
            return f"{self.kind}:{self.object_guid}"
        return f"{self.kind}:{_dn_key(self.name)}|{_dn_key(self.ou_dn)}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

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
        )


@dataclass
class InventorySnapshot:
    users: list[InventoryRecord] = field(default_factory=list)
    computers: list[InventoryRecord] = field(default_factory=list)
    synced_at: str | None = None
    selected_ou_dns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "users": [u.to_dict() for u in self.users],
            "computers": [c.to_dict() for c in self.computers],
            "synced_at": self.synced_at,
            "selected_ou_dns": list(self.selected_ou_dns),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> InventorySnapshot:
        raw = data if isinstance(data, dict) else {}
        users = raw.get("users") or []
        computers = raw.get("computers") or []
        dns = raw.get("selected_ou_dns") or []
        return cls(
            users=[InventoryRecord.from_dict(u) for u in users if isinstance(u, dict)],
            computers=[InventoryRecord.from_dict(c) for c in computers if isinstance(c, dict)],
            synced_at=str(raw.get("synced_at") or "") or None,
            selected_ou_dns=[str(x) for x in dns if str(x).strip()] if isinstance(dns, list) else [],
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
class SyncResult:
    users_imported: int = 0
    computers_imported: int = 0
    groups_imported: int = 0
    keycloak_triggered: bool = False
    last_sync: str | None = None
    drift: DriftReport | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "users_imported": self.users_imported,
            "computers_imported": self.computers_imported,
            "groups_imported": self.groups_imported,
            "keycloak_triggered": self.keycloak_triggered,
            "last_sync": self.last_sync,
            "drift": self.drift.to_dict() if self.drift else None,
        }
