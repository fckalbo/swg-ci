"""Deterministic brand-lookalike / digit-homoglyph gate (pre-ML policy)."""

from __future__ import annotations

import json
import logging
import re
from functools import lru_cache

from .google_supported_domains import official_google_apexes

logger = logging.getLogger(__name__)

# Seed brands: label → legitimate registrable apex domains (lowercase).
# Google includes country domains from supported_domains (google.dz, google.co.uk, …).
_DEFAULT_BRANDS: dict[str, frozenset[str]] = {
    "google": frozenset({"google.com"}),
    "microsoft": frozenset({"microsoft.com"}),
    "apple": frozenset({"apple.com"}),
    "amazon": frozenset({"amazon.com"}),
    "paypal": frozenset({"paypal.com"}),
    "facebook": frozenset({"facebook.com"}),
    "netflix": frozenset({"netflix.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com"}),
    "github": frozenset({"github.com"}),
    "cloudflare": frozenset({"cloudflare.com"}),
}

_DIGIT_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "7": "t",
    }
)

_SLD_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_brand_label(label: str) -> str:
    """Lowercase, strip hyphens/underscores, map common digit homoglyphs."""
    text = (label or "").strip().lower()
    text = text.replace("-", "").replace("_", "")
    return text.translate(_DIGIT_MAP)


def _registrable_apex(hostname: str) -> str:
    """Best-effort eTLD+1 for common gTLDs (brand seed is .com-only)."""
    host = (hostname or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host
    return ".".join(parts[-2:])


def _sld_label(hostname: str) -> str:
    apex = _registrable_apex(hostname)
    parts = apex.split(".")
    return parts[0] if parts else ""


def _is_legit_host(host: str, apex: str, legit_apexes: frozenset[str]) -> bool:
    for legit in legit_apexes:
        if host == legit or apex == legit or host.endswith("." + legit):
            return True
    return False


def _merged_default_brands() -> dict[str, frozenset[str]]:
    brands = {k: frozenset(v) for k, v in _DEFAULT_BRANDS.items()}
    brands["google"] = frozenset(brands["google"] | official_google_apexes())
    return brands


def _edit_distance_one(a: str, b: str) -> bool:
    """True if Levenshtein distance between a and b is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    if la == lb:
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    # insertion into shorter a to get b
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
            continue
        if skipped:
            return False
        skipped = True
        j += 1
    return True


def _parse_brands_env(raw: str) -> dict[str, frozenset[str]] | None:
    text = (raw or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            logger.warning("BRAND_LOOKALIKE_BRANDS JSON parse failed; using defaults")
            return None
        if not isinstance(data, dict):
            return None
        out: dict[str, frozenset[str]] = {}
        for label, apexes in data.items():
            key = normalize_brand_label(str(label))
            if not key:
                continue
            if isinstance(apexes, str):
                apex_list = [apexes]
            elif isinstance(apexes, (list, tuple, set)):
                apex_list = [str(x) for x in apexes]
            else:
                continue
            out[key] = frozenset(a.strip().lower().rstrip(".") for a in apex_list if str(a).strip())
        return out or None
    out: dict[str, frozenset[str]] = {}
    for part in text.split(","):
        label = normalize_brand_label(part)
        if label:
            out[label] = frozenset({f"{label}.com"})
    return out or None


@lru_cache(maxsize=1)
def _brands_table() -> dict[str, frozenset[str]]:
    from .. import config

    parsed = _parse_brands_env(getattr(config, "BRAND_LOOKALIKE_BRANDS", "") or "")
    return parsed if parsed is not None else _merged_default_brands()


def clear_brands_cache() -> None:
    """Test helper: drop cached brand table after config patches."""
    _brands_table.cache_clear()


def match_brand_lookalike(hostname: str) -> str | None:
    """
    Return protected brand label if hostname is a lookalike; else None.

    Legitimate apex and subdomains of that apex never match.
    """
    from .. import config

    if not getattr(config, "BRAND_LOOKALIKE_ENABLED", True):
        return None

    host = (hostname or "").strip().lower().rstrip(".")
    if not host or host.startswith("xn--"):
        return None
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return None
    from .google_supported_domains import is_official_google_host

    if is_official_google_host(host):
        return None

    apex = _registrable_apex(host)
    label = _sld_label(host)
    if not label or not _SLD_RE.match(label):
        return None

    norm = normalize_brand_label(label)
    brands = _brands_table()
    min_len = int(getattr(config, "BRAND_LOOKALIKE_MIN_LABEL_LEN", 5) or 5)

    for brand, legit_apexes in brands.items():
        if _is_legit_host(host, apex, legit_apexes):
            continue
        if norm == brand:
            return brand
        if len(norm) >= min_len and len(brand) >= min_len and _edit_distance_one(norm, brand):
            return brand
    return None


def lookalike_block_reason(hostname: str) -> str | None:
    """Public helper used by policy preamble; returns reason string or None."""
    if not match_brand_lookalike(hostname):
        return None
    return "brand_lookalike"
