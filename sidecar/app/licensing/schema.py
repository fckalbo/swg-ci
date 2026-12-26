"""Enterprise license payload schema (V2 open-core boundary)."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator

# Seat wall when no valid licence is active (unlicensed / invalid / expired = Community Lite).
COMMUNITY_MAX_USERS = 25

# Pack types (doc 24 §5); underscore form in signed payloads.
PACK_COMMUNITY_LITE = "community_lite"
PACK_COMMUNITY_STANDARD = "community_standard"
PACK_BUSINESS = "business"
PACK_COMPANY = "company"


class Feature(str, Enum):
    """Premium capabilities gated by the enterprise license."""

    CATEGORY_BLOCKING = "category_blocking"
    EMAIL_FILTERING = "email_filtering"
    DLP_SCANNING = "dlp_scanning"
    DLP_ENDPOINT_VISIBILITY = "dlp_endpoint_visibility"
    DLP_ENDPOINT_ENFORCE = "dlp_endpoint_enforce"
    DLP_PARTNER_INGEST = "dlp_partner_ingest"
    MSP_FLEET = "msp_fleet"
    SHADOW_IT = "shadow_it_analytics"
    GENAI_USAGE_REPORT = "genai_usage_report"
    #: W7 AS-1: endpoint activity sensor, in every pack (CTO Q2 (a)). A licence without it reads off.
    ENDPOINT_ACTIVITY = "endpoint_activity"


class LicenseStatus(str, Enum):
    """Runtime validation outcome for the active deployment license."""

    ACTIVE = "ACTIVE"
    GRACE = "GRACE"
    EXPIRED = "EXPIRED"
    INVALID = "INVALID"
    MISSING = "MISSING"
    #: W6F LABA-12 round 3: a licence is on the box but no copy of the licence clock can be read, so
    #: its dates cannot be checked. Fails closed: not valid, licensed features off.
    UNVERIFIED = "UNVERIFIED"


class LicensePayload(BaseModel):
    """Decoded license claims (signed body — never trust without verify)."""

    lic_id: str
    deployment_id: str = "default"
    customer_name: str = ""
    # L1 optional fields (signed; older boxes ignore unknowns after verify of raw dict).
    customer_id: str = ""
    order_ref: str = ""
    addons: list[str] = Field(default_factory=list)
    support_tier: str = ""
    renewal_contact: str = ""
    tenant_id: str = "global"
    issued_at: int
    expires_at: int
    grace_until: int | None = None
    max_users: int = Field(default=COMMUNITY_MAX_USERS, ge=1)
    max_tenants: int = Field(default=1, ge=1)
    max_endpoints: int = Field(default=50, ge=1)
    enabled_features: list[str] = Field(default_factory=list)
    feature_limits: dict[str, Any] = Field(default_factory=dict)
    pack_type: str = ""
    trial: bool = False
    issuer: str = "swg-licensing"
    jti: str = ""

    @field_validator("enabled_features", "addons", mode="before")
    @classmethod
    def _coerce_features(cls, v: Any) -> list[str]:
        if v is None:
            return []
        if isinstance(v, str):
            return [v]
        return [str(x).strip() for x in v if str(x).strip()]

    def has_feature(self, feature: Feature | str) -> bool:
        name = feature.value if isinstance(feature, Feature) else str(feature)
        return name in self.enabled_features


# Plain-language catalogue for the customer licence page (doc 15 §2).
FEATURE_CATALOGUE: list[dict[str, str]] = [
    {"id": "category_blocking", "label": "Website categories (allow / block / open safely)"},
    {"id": "email_filtering", "label": "Help with email links"},
    {"id": "dlp_scanning", "label": "Flag secret files leaving (detect / flag, not prevent)"},
    {"id": "dlp_endpoint_visibility", "label": "Endpoint DLP visibility"},
    {"id": "dlp_endpoint_enforce", "label": "Endpoint DLP enforce (add-on / held)"},
    {"id": "dlp_partner_ingest", "label": "Partner DLP ingest"},
    {"id": "shadow_it_analytics", "label": "See unofficial cloud apps"},
    {"id": "msp_fleet", "label": "MSP fleet view"},
    {"id": "genai_usage_report", "label": "Gen-AI usage report (who uses ChatGPT, Copilot, …)"},
    {"id": "endpoint_activity", "label": "Endpoint activity record (off until a superadmin turns it on)"},
]


class LicenseContext(BaseModel):
    """Active license view returned to guards and admin API."""

    status: LicenseStatus
    payload: LicensePayload | None = None
    verified_at: int | None = None
    message: str = ""
    #: W6F LABA-12: the licence clock dates were judged against (never runs backwards), and how far
    #: the wall clock is behind it (0 within ``SWG_LICENSE_CLOCK_SKEW_SECONDS``).
    licence_clock: int | None = None
    clock_behind_seconds: int = 0

    @property
    def is_valid(self) -> bool:
        return self.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE)

    def has_feature(self, feature: Feature) -> bool:
        if not self.is_valid or self.payload is None:
            return False
        return self.payload.has_feature(feature)


class ClockResetBody(BaseModel, extra="forbid"):
    """``POST /admin/license/clock/reset``: the reason, and where the reset comes from as the client
    states it (the Licence page sends ``via="console"``; ``swg-admin`` sends ``via="cli"``, ``os_user``
    and ``ssh_client``). Any other field is refused (422). Malformed origin values are not refused but
    dropped by the route (``routes._clock_reset_origin``); who reset it is the signed-in principal."""

    reason: str = Field(..., min_length=8, max_length=500)
    via: str | None = Field(None, max_length=64)
    os_user: str | None = Field(None, max_length=256)
    ssh_client: str | None = Field(None, max_length=256)
