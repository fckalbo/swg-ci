"""Validation helpers for operator-supplied CA / leaf identity fields."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_CN_MAX = 64
_ORG_MAX = 64
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")
_DNS_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class ParamError(ValueError):
    """Invalid operator certificate parameters."""


def _opt_str(value: Any, *, field: str, max_len: int = _ORG_MAX) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ParamError(f"{field} must be a string")
    text = value.strip()
    if not text:
        return None
    if len(text) > max_len:
        raise ParamError(f"{field} must be at most {max_len} characters")
    return text


def validate_ca_params(body: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize and validate CA stage body. Raises ParamError on bad input."""
    raw = body or {}
    if not isinstance(raw, dict):
        raise ParamError("body must be a JSON object")

    cn = raw.get("common_name")
    if cn is None or (isinstance(cn, str) and not cn.strip()):
        raise ParamError("common_name is required")
    if not isinstance(cn, str):
        raise ParamError("common_name must be a string")
    common_name = cn.strip()
    if len(common_name) > _CN_MAX:
        raise ParamError(f"common_name must be at most {_CN_MAX} characters")

    organization = _opt_str(raw.get("organization"), field="organization")
    organizational_unit = _opt_str(raw.get("organizational_unit"), field="organizational_unit")

    country = _opt_str(raw.get("country"), field="country", max_len=2)
    if country is not None:
        if not _COUNTRY_RE.match(country):
            raise ParamError("country must be a 2-letter code")
        country = country.upper()

    validity_years = raw.get("validity_years", 10)
    if validity_years is None:
        validity_years = 10
    if not isinstance(validity_years, int) or isinstance(validity_years, bool):
        raise ParamError("validity_years must be an integer")
    if validity_years < 1 or validity_years > 30:
        raise ParamError("validity_years must be between 1 and 30")

    key_size = raw.get("key_size", 2048)
    if key_size is None:
        key_size = 2048
    if key_size not in (2048, 4096):
        raise ParamError("key_size must be 2048 or 4096")

    return {
        "common_name": common_name,
        "organization": organization,
        "organizational_unit": organizational_unit,
        "country": country,
        "validity_years": validity_years,
        "key_size": int(key_size),
    }


def _as_str_list(value: Any, *, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ParamError(f"{field} must be an array of strings")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ParamError(f"{field} entries must be strings")
        text = item.strip()
        if text:
            out.append(text)
    return out


def validate_leaf_params(body: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize leaf rotate body. Empty/missing body → empty dict (legacy renew)."""
    if not body:
        return {}
    if not isinstance(body, dict):
        raise ParamError("body must be a JSON object")

    # Treat {} or only-null fields as legacy empty
    meaningful = {
        k: v
        for k, v in body.items()
        if v is not None and v != "" and v != []
    }
    if not meaningful:
        return {}

    out: dict[str, Any] = {}

    if "common_name" in meaningful:
        cn = _opt_str(meaningful.get("common_name"), field="common_name", max_len=_CN_MAX)
        if not cn:
            raise ParamError("common_name cannot be empty when provided")
        out["common_name"] = cn

    dns_sans = _as_str_list(body.get("dns_sans"), field="dns_sans")
    for name in dns_sans:
        # Allow bare hostnames / FQDNs; reject whitespace and path junk
        if " " in name or "/" in name or not _DNS_RE.match(name.rstrip(".")):
            raise ParamError(f"invalid dns_sans entry: {name!r}")
    if dns_sans:
        out["dns_sans"] = [n.lower().rstrip(".") for n in dns_sans]

    ip_sans = _as_str_list(body.get("ip_sans"), field="ip_sans")
    parsed_ips: list[str] = []
    for raw_ip in ip_sans:
        try:
            parsed_ips.append(str(ipaddress.ip_address(raw_ip)))
        except ValueError as e:
            raise ParamError(f"invalid ip_sans entry: {raw_ip!r}") from e
    if parsed_ips:
        out["ip_sans"] = parsed_ips

    if "validity_days" in meaningful:
        vd = meaningful["validity_days"]
        if not isinstance(vd, int) or isinstance(vd, bool):
            raise ParamError("validity_days must be an integer")
        if vd < 1 or vd > 825:
            raise ParamError("validity_days must be between 1 and 825")
        out["validity_days"] = vd

    return out
