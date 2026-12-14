"""Update-shipped licence revocation list (Phase 4 / X5).

Offline appliances never call home. Founder adds a leaked token ``jti`` to
``revoked.json`` and ships it with the next update (docs 06 Part 8, 07 §6).
Renewals keep ``lic_id`` and mint a new ``jti`` — revoke by jti first.
``revoked_lic_ids`` is an optional hard-kill for an entire licence lineage.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

from .. import config

logger = logging.getLogger(__name__)


@lru_cache(maxsize=8)
def _load_revoked(path: str) -> tuple[frozenset[str], frozenset[str]]:
    p = Path(path)
    if not p.is_file():
        return frozenset(), frozenset()
    try:
        data: dict[str, Any] = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.warning("License revoked list unreadable at %s: %s", path, exc)
        return frozenset(), frozenset()
    jtis = {
        str(x).strip()
        for x in (data.get("revoked_jtis") or [])
        if str(x).strip()
    }
    lic_ids = {
        str(x).strip()
        for x in (data.get("revoked_lic_ids") or [])
        if str(x).strip()
    }
    return frozenset(jtis), frozenset(lic_ids)


def clear_revoked_cache() -> None:
    _load_revoked.cache_clear()


def revocation_reason(jti: str, lic_id: str, *, path: str | None = None) -> str | None:
    """Return a human reason when jti or lic_id is revoked, else None."""
    revoked_path = path or config.SWG_LICENSE_REVOKED_PATH
    jtis, lic_ids = _load_revoked(revoked_path)
    jti_clean = (jti or "").strip()
    lic_clean = (lic_id or "").strip()
    if jti_clean and jti_clean in jtis:
        return f"License token jti revoked ({jti_clean})"
    if lic_clean and lic_clean in lic_ids:
        return f"License id revoked ({lic_clean})"
    return None
