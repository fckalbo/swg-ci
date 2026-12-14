"""Enterprise licensing (Ed25519 offline verification + Redis activation store)."""

from .guard import get_license_context, require_feature
from .manager import LicenseManager
from .schema import Feature, LicenseContext, LicensePayload, LicenseStatus

__all__ = [
    "Feature",
    "LicenseContext",
    "LicenseManager",
    "LicensePayload",
    "LicenseStatus",
    "get_license_context",
    "require_feature",
]
