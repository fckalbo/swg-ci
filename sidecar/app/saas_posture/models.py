"""Schemas and enumerated states for SaaS Data Posture."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

ConnectorState = Literal[
    "not_configured",
    "consent_pending",
    "connected",
    "degraded",
    "error",
]

DegradedReason = Literal[
    "scope_missing",
    "throttled_until",
    "cert_expiring",
    "delta_token_expired_full_resync",
    "egress_blocked",
]

FindingSeverity = Literal["info", "low", "medium", "high", "critical"]
ShareScope = Literal["anonymous", "organization", "external", "unknown"]

FORBIDDEN_COLLECTIONS = frozenset(
    {
        "casb_rules",
        "access_grants",
        "access_groups",
        "directory_groups",  # write — read-only joins only
    }
)

HONESTY = (
    "SaaS Data Posture is read-only Microsoft 365 findings via Graph. "
    "Not CASB-lite decide(), not full SaaS API CASB, not Microsoft Purview, "
    "not AD writeback, not remediation in P0."
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class ConnectorStatus:
    state: ConnectorState = "not_configured"
    reason: str | None = None
    tenant_id: str = "global"
    entra_tenant_id: str | None = None
    app_id: str | None = None
    last_sync_at: datetime | None = None
    last_error: str | None = None
    throttled_until: datetime | None = None
    cert_expires_at: datetime | None = None
    scopes_granted: list[str] = field(default_factory=list)
    inventory_count: int = 0
    findings_open: int = 0
    sim_mode: bool = False
    honesty: str = HONESTY

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in ("last_sync_at", "throttled_until", "cert_expires_at"):
            v = d.get(k)
            if isinstance(v, datetime):
                d[k] = v.isoformat()
        return d


@dataclass
class InventoryItem:
    item_id: str
    tenant_id: str
    drive_id: str
    item_path: str
    name: str
    owner_upn: str | None
    share_scope: ShareScope
    size_bytes: int
    mime_type: str | None
    web_url: str | None
    etag: str | None = None
    content_hash: str | None = None
    updated_at: datetime = field(default_factory=_utcnow)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if isinstance(d.get("updated_at"), datetime):
            d["updated_at"] = d["updated_at"].isoformat()
        return d


@dataclass
class Finding:
    finding_id: str
    tenant_id: str
    item_id: str
    owner_upn: str | None
    share_scope: ShareScope
    severity: FindingSeverity
    signature_ids: list[str]
    content_hash: str | None
    title: str
    detail: str
    status: Literal["open", "resolved", "suppressed"] = "open"
    evidence_mode: Literal["light", "excerpt"] = "light"
    created_at: datetime = field(default_factory=_utcnow)
    updated_at: datetime = field(default_factory=_utcnow)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in ("created_at", "updated_at"):
            v = d.get(k)
            if isinstance(v, datetime):
                d[k] = v.isoformat()
        return d
