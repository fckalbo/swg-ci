"""Gateway RAM reserve for free packs: sum of active service mem_limits + OS headroom."""

from __future__ import annotations

import re
from typing import Any

_OS_HEADROOM_MIB = 1024
_MEM_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([kmgKMG]?)(?:i?[bB])?$")


def parse_mem_limit_mib(raw: object) -> int:
    if raw is None:
        return 0
    if isinstance(raw, int):
        return max(0, raw // (1024 * 1024)) if raw > 10_000 else raw
    s = str(raw).strip()
    if not s:
        return 0
    if s.isdigit():
        # docker compose config --format json gives limits in bytes, as a string.
        n = int(s)
        return max(0, n // (1024 * 1024)) if n > 10_000 else n
    m = _MEM_RE.match(s)
    if not m:
        return 0
    val = float(m.group(1))
    unit = (m.group(2) or "").lower()
    if unit in ("", "b"):
        return int(val / (1024 * 1024))
    if unit == "k":
        return int(val / 1024)
    if unit == "m":
        return int(val)
    if unit == "g":
        return int(val * 1024)
    return int(val)


def _service_mem_mib(spec: dict[str, Any]) -> int:
    if not spec:
        return 0
    if spec.get("mem_limit") is not None:
        return parse_mem_limit_mib(spec.get("mem_limit"))
    deploy = spec.get("deploy") or {}
    limits = (deploy.get("resources") or {}).get("limits") or {}
    if limits.get("memory") is not None:
        return parse_mem_limit_mib(limits.get("memory"))
    return 0


def gateway_reserve_mib(
    services: dict[str, Any],
    active_service_names: set[str],
    *,
    os_headroom_mib: int = _OS_HEADROOM_MIB,
) -> int:
    total = int(os_headroom_mib)
    for name in sorted(active_service_names):
        spec = services.get(name) or {}
        total += _service_mem_mib(spec)
    return total


def os_headroom_mib() -> int:
    return _OS_HEADROOM_MIB