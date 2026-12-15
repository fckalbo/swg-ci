"""W4-H: edge-side timed-allow clock (honoured without a sidecar rebuild).

``allow_expires`` maps a hostname to unix epoch milliseconds. When a domain is
in the allow set and has an entry here that is at or before ``now_ms``, the
allow must not apply (Miss) — even if the sidecar that would rebuild the
snapshot is down.
"""

from __future__ import annotations


def is_allow_active(
    domain: str,
    allow_expires: dict[str, int] | None,
    *,
    now_ms: int,
) -> bool:
    """Return whether ``domain`` may still be treated as an L1 allow.

    Missing from ``allow_expires`` means permanent (active). Past expiry → False.
    """
    if not allow_expires:
        return True
    key = (domain or "").strip().lower().rstrip(".")
    if not key:
        return True
    exp = allow_expires.get(key)
    if exp is None:
        # www alias share: try without/with www.
        if key.startswith("www."):
            exp = allow_expires.get(key[4:])
        else:
            exp = allow_expires.get(f"www.{key}")
    if exp is None:
        return True
    try:
        return int(exp) > int(now_ms)
    except (TypeError, ValueError):
        return False
