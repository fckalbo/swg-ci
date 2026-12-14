"""W2-PF11 / CTO ruling (23): who trusts which appliance CA during and after a CA rotation.

The agent reports ``pinned_ca_sha256`` (the CA it verifies :8443 against) and ``next_ca_sha256``
(a box-signed CA it holds in addition while a rotation is staged): lowercase hex SHA-256 of the
CA certificate's DER, the format of the enrol answer's ``appliance_pin.ca_sha256``. An agent from
before this report sends neither: the appliance cannot tell, and says so.
"""

from __future__ import annotations

import re
from typing import Any

_SHA256 = re.compile(r"[0-9a-f]{64}")


def clean_sha256(value: Any) -> str:
    """The value as lowercase hex SHA-256, or "" when it is not one."""
    v = str(value or "").strip().lower()
    return v if _SHA256.fullmatch(v) else ""


def ca_sha256_of_pem(pem: str) -> str:
    if not pem:
        return ""
    try:
        from .software_signing import ca_sha256

        return ca_sha256(pem.encode("utf-8"))
    except Exception:
        return ""


def _reported(telem: dict[str, Any]) -> tuple[str, str] | None:
    if not isinstance(telem, dict) or "pinned_ca_sha256" not in telem:
        return None
    pinned = clean_sha256(telem.get("pinned_ca_sha256"))
    if not pinned:
        return None
    return pinned, clean_sha256(telem.get("next_ca_sha256"))


def acknowledgement(telem: dict[str, Any], staged_sha: str) -> str:
    """Before confirm: "acknowledged" (the PC holds the staged CA, as next or already pinned),
    "not_acknowledged", or "unknown" (its agent does not report what it trusts)."""
    got = _reported(telem)
    if got is None:
        return "unknown"
    return "acknowledged" if staged_sha and staged_sha in got else "not_acknowledged"


def reenrol_needed(telem: dict[str, Any], live_sha: str) -> bool:
    """After confirm: the PC's last report shows it trusts the live CA neither as pinned nor as
    next, so it can no longer verify :8443 ("needs re-enrolment: the appliance CA changed").
    False when it cannot be told (old agent, no report, no live CA)."""
    got = _reported(telem)
    return bool(got and live_sha and live_sha not in got)
