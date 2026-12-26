"""Effective pack, feature set, and seat limits (doc 24 §5, founder O1)."""

from __future__ import annotations

import os

from .schema import COMMUNITY_MAX_USERS, Feature, LicenseContext, LicensePayload, LicenseStatus

# Pack type strings in signed licence payloads (underscore form).
COMMUNITY_LITE_PACK = "community_lite"
COMMUNITY_STANDARD_PACK = "community_standard"
FREE_PACKS = frozenset({"lite", "community", COMMUNITY_LITE_PACK, COMMUNITY_STANDARD_PACK, "oss"})

# W7: endpoint_activity is in every minted pack (EDITION PRINCIPLE, CTO Q2 (a)) and in the Standard
# set below, never here: this set is also the no-licence and expired-licence fallback
# (effective_enabled_features), and no licence grants nothing (FINDING W7-NO-LICENCE-IMPLICIT-GRANT).
COMMUNITY_LITE_FEATURES: frozenset[str] = frozenset({Feature.CATEGORY_BLOCKING.value})

# Community Standard: all product modules at 25 seats (O1); minted once offline for the image.
COMMUNITY_STANDARD_FEATURES: frozenset[str] = frozenset(
    {
        Feature.CATEGORY_BLOCKING.value,
        Feature.EMAIL_FILTERING.value,
        Feature.DLP_SCANNING.value,
        Feature.DLP_ENDPOINT_VISIBILITY.value,
        Feature.SHADOW_IT.value,
        Feature.GENAI_USAGE_REPORT.value,
        Feature.ENDPOINT_ACTIVITY.value,
    }
)

_PACK_ALIASES: dict[str, str] = {
    "community-lite": COMMUNITY_LITE_PACK,
    "community-standard": COMMUNITY_STANDARD_PACK,
    "community": COMMUNITY_LITE_PACK,
    "oss": COMMUNITY_LITE_PACK,
    "business": "business",
    "company": "company",
}


def normalize_pack_type(raw: str) -> str:
    key = (raw or "").strip().lower().replace("-", "_")
    if key in (COMMUNITY_LITE_PACK, COMMUNITY_STANDARD_PACK, "business", "company", "commercial"):
        return key
    return _PACK_ALIASES.get((raw or "").strip().lower(), key)


def is_community_standard_pack(pack_type: str) -> bool:
    return normalize_pack_type(pack_type) == COMMUNITY_STANDARD_PACK


def is_community_lite_pack(pack_type: str) -> bool:
    n = normalize_pack_type(pack_type)
    return n in (COMMUNITY_LITE_PACK, "oss", "community")


def effective_pack_type(ctx: LicenseContext) -> str:
    """Human-facing pack id for status APIs (community_lite | community_standard | business | …)."""
    if ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE) and ctx.payload:
        pt = normalize_pack_type(ctx.payload.pack_type)
        if pt:
            return pt
        # Legacy tokens without pack_type: infer from seats/features.
        if ctx.payload.max_users <= COMMUNITY_MAX_USERS and not ctx.payload.enabled_features:
            return COMMUNITY_LITE_PACK
    return COMMUNITY_LITE_PACK


def effective_pack_display(ctx: LicenseContext) -> str:
    """SKU-style label (community-lite, business-50, …) when known from env; else pack_type."""
    pt = effective_pack_type(ctx)
    if pt == COMMUNITY_LITE_PACK:
        return "community-lite"
    if pt == COMMUNITY_STANDARD_PACK:
        return "community-standard"
    return pt.replace("_", "-")


def env_pack_id() -> str | None:
    """Deploy pack from SWG_PACK (lite | community), else None."""
    pack = (os.getenv("SWG_PACK") or "").strip().lower()
    if pack in ("lite", "community"):
        return pack
    return None


def is_free_pack(ctx: LicenseContext | None = None) -> bool:
    """True for Lite / Community images that need no licence file."""
    env = env_pack_id()
    if env in ("lite", "community"):
        return True
    if ctx is None:
        return False
    pt = effective_pack_type(ctx)
    return pt in FREE_PACKS or is_community_lite_pack(pt) or is_community_standard_pack(pt)


def about_edition_name(ctx: LicenseContext | None = None) -> str:
    """Edition id for About — never the placeholder ``other`` (P-u)."""
    env = env_pack_id()
    if env == "lite":
        return "lite"
    if env == "community":
        return "community"
    if ctx is not None and ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE) and ctx.payload:
        pt = normalize_pack_type(ctx.payload.pack_type)
        if pt:
            if pt == COMMUNITY_LITE_PACK:
                return "lite"
            if pt == COMMUNITY_STANDARD_PACK:
                return "community"
            return pt.replace("_", "-")
    return "lite"


def about_pack_label(ctx: LicenseContext | None = None) -> str:
    """Human pack label for About / Licence — never ``other``."""
    env = env_pack_id()
    if env == "lite":
        return "community-lite"
    if env == "community":
        return "community-standard"
    if ctx is not None:
        return effective_pack_display(ctx)
    return "community-lite"


def licence_plain_words(ctx: LicenseContext) -> dict[str, str]:
    """Licence state in plain words for About / Licence (P-s)."""
    if is_free_pack(ctx) and ctx.status in (
        LicenseStatus.MISSING,
        LicenseStatus.INVALID,
        LicenseStatus.EXPIRED,
    ):
        return {
            "status": "NOT_REQUIRED",
            "plain": "This pack needs no licence file",
        }
    status = ctx.status.value if hasattr(ctx.status, "value") else str(ctx.status)
    msg = (ctx.message or "").strip()
    if status == "MISSING":
        plain = "No licence file is active on this appliance"
    elif status == "ACTIVE":
        plain = "Licence active"
    elif status == "GRACE":
        plain = "Licence in grace period"
    elif status == "EXPIRED":
        plain = "Licence expired"
    elif status == "INVALID":
        plain = "Licence invalid"
    elif status == "UNVERIFIED":
        plain = "Licence cannot be verified right now"
    else:
        plain = msg or status
    # Never surface Redis / store internals to the console.
    if "redis" in plain.lower():
        plain = "No licence file is active on this appliance"
    return {"status": status, "plain": plain}


def effective_enabled_features(ctx: LicenseContext) -> set[str]:
    if ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE) and ctx.payload:
        return {str(f).strip() for f in ctx.payload.enabled_features if str(f).strip()}
    return set(COMMUNITY_LITE_FEATURES)


def effective_max_users(ctx: LicenseContext) -> int:
    if ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE) and ctx.payload:
        return int(ctx.payload.max_users)
    return COMMUNITY_MAX_USERS


def effective_max_endpoints(ctx: LicenseContext) -> int:
    if ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE) and ctx.payload:
        return int(ctx.payload.max_endpoints)
    return COMMUNITY_MAX_USERS


def community_standard_allowed(payload: LicensePayload) -> str | None:
    """Extra verification rules for the vendor community-standard token class (O1)."""
    if not is_community_standard_pack(payload.pack_type):
        return None
    if int(payload.max_users) > COMMUNITY_MAX_USERS:
        return (
            f"Community Standard licences allow at most {COMMUNITY_MAX_USERS} seats "
            f"(token claims {payload.max_users})"
        )
    return None
