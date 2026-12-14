"""Access Control typed models — grants, local groups, Decision intermediate."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

Effect = Literal["allow", "block"]
GroupKind = Literal["ad", "local", "keycloak"]
SystemKind = Literal["private_app", "casb_app"]
HalfStatus = Literal[
    "not_licensed",
    "licensed_not_configured",
    "configured_off",
    "metadata_only",  # C0a: allowlists stamped; decide() not grant-aware yet / FF_CASB_ACCESS_ENFORCE off
    "enforced",
]

FORBIDDEN_COLLECTIONS = frozenset(
    {"access_systems", "systems_cache", "casb_cache", "directory_cache"}
)


def new_id(prefix: str = "") -> str:
    uid = uuid4().hex
    return f"{prefix}{uid}" if prefix else uid


def now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class GroupRef:
    kind: GroupKind
    id: str

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "id": self.id}

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> GroupRef:
        raw = data if isinstance(data, dict) else {}
        kind = str(raw.get("kind") or "ad").strip().lower()
        if kind not in ("ad", "local", "keycloak"):
            kind = "ad"
        return cls(kind=kind, id=str(raw.get("id") or "").strip())  # type: ignore[arg-type]


@dataclass
class SystemRef:
    kind: SystemKind
    id: str

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "id": self.id}

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> SystemRef:
        raw = data if isinstance(data, dict) else {}
        kind = str(raw.get("kind") or "private_app").strip().lower()
        if kind not in ("private_app", "casb_app"):
            kind = "private_app"
        return cls(kind=kind, id=str(raw.get("id") or "").strip())  # type: ignore[arg-type]


@dataclass
class AccessGroup:
    group_id: str
    name: str
    tenant_id: str = "global"
    namespace: str = "local"
    description: str = ""
    members_users: list[str] = field(default_factory=list)
    member_group_refs: list[dict[str, str]] = field(default_factory=list)
    truncated: bool = False
    created_at: str = ""
    updated_at: str = ""
    created_by: str = ""
    updated_by: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> AccessGroup:
        raw = data if isinstance(data, dict) else {}
        members = raw.get("members_users") or []
        refs = raw.get("member_group_refs") or []
        return cls(
            group_id=str(raw.get("group_id") or ""),
            name=str(raw.get("name") or ""),
            tenant_id=str(raw.get("tenant_id") or "global"),
            namespace=str(raw.get("namespace") or "local"),
            description=str(raw.get("description") or ""),
            members_users=[str(x).strip() for x in members if str(x).strip()] if isinstance(members, list) else [],
            member_group_refs=[x for x in refs if isinstance(x, dict)] if isinstance(refs, list) else [],
            truncated=bool(raw.get("truncated", False)),
            created_at=str(raw.get("created_at") or ""),
            updated_at=str(raw.get("updated_at") or ""),
            created_by=str(raw.get("created_by") or ""),
            updated_by=str(raw.get("updated_by") or ""),
        )


@dataclass
class AccessGrant:
    grant_id: str
    group_ref: GroupRef
    system_ref: SystemRef
    tenant_id: str = "global"
    system_name: str = ""
    effect: Effect = "allow"
    enabled: bool = True
    source: str = "admin"
    valid_until: str | None = None
    posture_predicate: str | None = None
    notes: str = ""
    compiled_at: str | None = None
    compiled_hash: str | None = None
    created_at: str = ""
    updated_at: str = ""
    created_by: str = ""
    updated_by: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "group_ref": self.group_ref.to_dict(),
            "system_ref": self.system_ref.to_dict(),
            "tenant_id": self.tenant_id,
            "system_name": self.system_name,
            "effect": self.effect,
            "enabled": self.enabled,
            "source": self.source,
            "valid_until": self.valid_until,
            "posture_predicate": self.posture_predicate,
            "notes": self.notes,
            "compiled_at": self.compiled_at,
            "compiled_hash": self.compiled_hash,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "created_by": self.created_by,
            "updated_by": self.updated_by,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> AccessGrant:
        raw = data if isinstance(data, dict) else {}
        effect = str(raw.get("effect") or "allow").strip().lower()
        if effect not in ("allow", "block"):
            effect = "allow"
        return cls(
            grant_id=str(raw.get("grant_id") or ""),
            group_ref=GroupRef.from_dict(raw.get("group_ref") if isinstance(raw.get("group_ref"), dict) else {}),
            system_ref=SystemRef.from_dict(raw.get("system_ref") if isinstance(raw.get("system_ref"), dict) else {}),
            tenant_id=str(raw.get("tenant_id") or "global"),
            system_name=str(raw.get("system_name") or ""),
            effect=effect,  # type: ignore[arg-type]
            enabled=bool(raw.get("enabled", True)),
            source=str(raw.get("source") or "admin"),
            valid_until=(str(raw["valid_until"]) if raw.get("valid_until") else None),
            posture_predicate=(str(raw["posture_predicate"]) if raw.get("posture_predicate") else None),
            notes=str(raw.get("notes") or ""),
            compiled_at=(str(raw["compiled_at"]) if raw.get("compiled_at") else None),
            compiled_hash=(str(raw["compiled_hash"]) if raw.get("compiled_hash") else None),
            created_at=str(raw.get("created_at") or ""),
            updated_at=str(raw.get("updated_at") or ""),
            created_by=str(raw.get("created_by") or ""),
            updated_by=str(raw.get("updated_by") or ""),
        )


@dataclass
class Decision:
    """Intermediate decision model — OPA prep; typed contract for renderers."""

    subjects: list[str]
    resource: str
    effect: Effect
    predicates: list[str] = field(default_factory=list)
    grant_ids: list[str] = field(default_factory=list)
    system_kind: SystemKind = "private_app"
    system_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "subjects": list(self.subjects),
            "resource": self.resource,
            "effect": self.effect,
            "predicates": list(self.predicates),
            "grant_ids": list(self.grant_ids),
            "system_kind": self.system_kind,
            "system_id": self.system_id,
        }
