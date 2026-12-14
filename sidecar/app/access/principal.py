"""Canonical principal key for Access / CASB / cases (107 merge step 2).

Prefer lower-cased UPN/email when present; never invent Entra SSO.
"""

from __future__ import annotations

from typing import Any


def classify_user_source(raw: str | None) -> str:
    """Stamp user_source for honesty: directory_upn | device | anonymous | unknown."""
    s = (raw or "").strip()
    if not s:
        return "anonymous"
    if "@" in s:
        return "directory_upn"
    if s.lower().startswith("device:") or len(s) >= 32:
        return "device"
    return "unknown"


def normalize_principal(*candidates: str | None) -> str:
    """Return one lower-cased principal key from the first non-empty candidate."""
    for raw in candidates:
        s = (raw or "").strip()
        if not s:
            continue
        # Drop whitespace noise; keep domain casefold
        return s.casefold()
    return ""


def principal_from_directory_user(user: Any) -> str:
    """Best-effort UPN from inventory user object (attrs vary by sync age)."""
    if user is None:
        return ""
    if isinstance(user, dict):
        return normalize_principal(
            user.get("user_principal_name"),
            user.get("upn"),
            user.get("mail"),
            user.get("email"),
            user.get("name"),
            user.get("samaccountname"),
        )
    return normalize_principal(
        getattr(user, "user_principal_name", None),
        getattr(user, "upn", None),
        getattr(user, "mail", None),
        getattr(user, "email", None),
        getattr(user, "name", None),
        getattr(user, "samaccountname", None),
    )


async def attribution_pct(*, tenant_id: str = "global", sample: int = 500) -> dict[str, Any]:
    """Share of recent traffic rows with a directory-like principal (fn_5 honesty)."""
    from .. import database

    coll = getattr(database, "mongo_collection", None)
    if coll is None:
        return {
            "sample_size": 0,
            "with_principal_pct": None,
            "by_source": {},
            "honesty": "Visit collection unavailable — attribution unmeasured.",
        }
    tid = (tenant_id or "global").strip() or "global"
    by_source: dict[str, int] = {}
    n = 0
    with_prin = 0
    try:
        cursor = coll.find({"tenant_id": tid}).sort("timestamp", -1).limit(max(1, min(int(sample), 2000)))
        async for doc in cursor:
            n += 1
            raw = (
                doc.get("user_id")
                or doc.get("user")
                or doc.get("username")
                or doc.get("upn")
                or ""
            )
            src = classify_user_source(str(raw) if raw else None)
            by_source[src] = int(by_source.get(src) or 0) + 1
            if src == "directory_upn":
                with_prin += 1
    except Exception as exc:
        return {
            "sample_size": 0,
            "with_principal_pct": None,
            "by_source": {},
            "error": str(exc)[:120],
            "honesty": "Attribution sample failed — not a claim of SSO/MFA.",
        }
    pct = round(100.0 * with_prin / n, 1) if n else 0.0
    return {
        "sample_size": n,
        "with_principal_pct": pct,
        "directory_upn_count": with_prin,
        "by_source": by_source,
        "honesty": (
            f"{pct}% of last {n} requests look like a directory UPN/email. "
            "Not Entra/SSO replace (fn_5 Partial on purpose)."
        ),
    }
