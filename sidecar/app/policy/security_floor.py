"""W11 D3: the security floor that no person or group rule can open (``w11-backend-shapes-w8-frames.md`` §8).

One shared constant: :data:`SECURITY_FLOOR_CATEGORIES`. Slice 4's save check (``identity/rules.py``) uses it
here, and slice 6's layer 0 imports the same name. A save-time check reads the floor sources through their own
functions (no copy):

- threat feed: ``phish/service.py`` ``_ioc_domain_hit``, the host index of the threat-feed URLs that the intel
  sync writes (``intel/service.py`` ``_write_ioc_keys`` and ``_write_attacker_domain_keys``), read with
  ``strict=True``;
- brand lookalike: ``policy/brand_lookalike.py`` ``match_brand_lookalike``, the check the everyone layer runs
  (``policy/service.py``, after the allow override);
- security category: the target is a floor category, or the host is on the domain list of one
  (``categories/service.py`` ``categories_holding``).

A source that cannot be read raises :class:`FloorUnreadable`: a check that cannot verify must fail, so the
caller refuses an allow or an "open safely" save (503). A definite hit found before an unreadable source is
still a hit.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: Floor categories: a person or group allow or "open safely" on one of these is refused at save (422), and
#: slice 6's layer 0 blocks them whatever the person or group rules say.
SECURITY_FLOOR_CATEGORIES: frozenset[str] = frozenset({"malware", "phishing"})

#: The reasons the console knows (W8 frames, ``w11-backend-shapes-w8-frames.md`` §8). Closed set.
FLOOR_REASONS: tuple[str, ...] = ("threat_feed", "brand_lookalike", "security_category")

_MESSAGES = {
    "threat_feed": "This site is on the threat feed. A person or group rule cannot allow it or open it safely.",
    "brand_lookalike": (
        "This site looks like a known brand's site. A person or group rule cannot allow it or open it safely."
    ),
    "security_category": (
        "This target is in a security category. A person or group rule cannot allow it or open it safely."
    ),
}


class FloorUnreadable(Exception):
    """A floor source could not be read, so the floor cannot be checked (callers fail closed)."""


@dataclass(frozen=True)
class FloorHit:
    """Why a target is behind the floor."""

    reason: str
    category: str | None = None
    brand: str | None = None

    def body(self) -> dict[str, Any]:
        """``{reason, category?, brand?}``: the list's ``floor`` value."""
        out: dict[str, Any] = {"reason": self.reason}
        if self.category:
            out["category"] = self.category
        if self.brand:
            out["brand"] = self.brand
        return out

    def refusal(self) -> dict[str, Any]:
        """The 422 body: ``{code: "security_floor", reason, category?, brand?, message}``."""
        return {"code": "security_floor", **self.body(), "message": _MESSAGES[self.reason]}


def category_floor(category_id: str) -> FloorHit | None:
    """A category target that is itself a floor category. Pure: needs no store."""
    cid = (category_id or "").strip().lower()
    if cid in SECURITY_FLOOR_CATEGORIES:
        return FloorHit("security_category", category=cid)
    return None


async def host_floor(tenant_id: str, host: str) -> FloorHit | None:
    """Whether an exact, already normalised host is behind the floor. Raises :class:`FloorUnreadable`."""
    from ..categories import service as category_service
    from ..phish.service import _ioc_domain_hit
    from .brand_lookalike import match_brand_lookalike

    try:
        brand = match_brand_lookalike(host)
    except Exception as exc:  # noqa: BLE001 - an unreadable brand table must refuse, not pass
        raise FloorUnreadable(f"brand_lookalike: {type(exc).__name__}") from exc
    if brand:
        return FloorHit("brand_lookalike", brand=brand)
    try:
        if await _ioc_domain_hit(host, strict=True):
            return FloorHit("threat_feed")
    except Exception as exc:  # noqa: BLE001 - Redis down, breaker open or a Redis error
        raise FloorUnreadable(f"threat_feed: {type(exc).__name__}") from exc
    try:
        held = await category_service.categories_holding(tenant_id, host, SECURITY_FLOOR_CATEGORIES)
    except Exception as exc:  # noqa: BLE001
        raise FloorUnreadable(f"security_category: {type(exc).__name__}") from exc
    if held:
        return FloorHit("security_category", category=held[0])
    return None
