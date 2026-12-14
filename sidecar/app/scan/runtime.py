"""File scanning on/off + fail mode, changeable at runtime (P3 / doc 20 §6 fix 6).

Stored in Redis so every sidecar sees the same value; each process caches it 15 s, so the scan
path never waits on Redis. Install-time env (FF_FILE_SCAN_ENABLED / SCAN_FAIL_MODE) stays the
default until an admin changes it. Never raises: on a Redis error the last known value is kept.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any

from .. import config, database

KEY = "swg:scan:runtime"
MODES = ("detect_only", "block")
_TTL_S = 15.0
_cache: dict[str, Any] = {"at": 0.0, "doc": None}


def _defaults() -> dict[str, Any]:
    mode = str(getattr(config, "SCAN_FAIL_MODE", "detect_only") or "detect_only")
    return {"enabled": bool(getattr(config, "FF_FILE_SCAN_ENABLED", False)), "mode": mode if mode in MODES else "detect_only"}


async def _doc() -> dict[str, Any] | None:
    now = time.monotonic()
    if now - _cache["at"] < _TTL_S:
        return _cache["doc"]
    doc = _cache["doc"]
    try:
        r = database.redis_client
        raw = await r.get(KEY) if r is not None else None
        doc = json.loads(raw) if raw else None
    except Exception:
        pass  # keep the last known value
    _cache.update(at=now, doc=doc)
    return doc


async def effective() -> dict[str, Any]:
    d = _defaults()
    doc = await _doc() or {}
    enabled = doc.get("enabled") if isinstance(doc.get("enabled"), bool) else d["enabled"]
    mode = doc.get("mode") if doc.get("mode") in MODES else d["mode"]
    return {"enabled": enabled, "mode": mode, "source": "admin" if doc else "install",
            "updated_by": doc.get("updated_by"), "updated_at": doc.get("updated_at")}


async def enabled() -> bool:
    return bool((await effective())["enabled"])


async def mode() -> str:
    return str((await effective())["mode"])


async def save(*, enabled: bool, mode: str, actor: str) -> dict[str, Any]:
    if mode not in MODES:
        raise ValueError("mode must be detect_only or block")
    r = database.redis_client
    if r is None:
        raise RuntimeError("Redis unavailable: setting not saved")
    doc = {"enabled": bool(enabled), "mode": mode, "updated_by": actor, "updated_at": datetime.now(UTC).isoformat()}
    await r.set(KEY, json.dumps(doc))
    _cache.update(at=0.0, doc=None)
    return await effective()
