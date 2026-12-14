"""CASB-lite rules — in-house dict (ff_11), optional OPA join later."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from .. import config, database
from .metrics import bump_casb, set_packs_count

logger = logging.getLogger(__name__)

# R28-C: block_download = attachment / Content-Disposition: attachment path only.
CASB_ACTIONS = frozenset(
    {"allow", "allow_view", "block_upload", "block_download", "block", "monitor"}
)

HONESTY = (
    "CASB-lite — allow_view / block_upload / block_download / monitor style rules. "
    "Not full SaaS API CASB. Not vendor private storage. Not content inspection. "
    "block_download applies when Content-Disposition: attachment (response-hook path)."
)


def _host_match(rule_host: str, req_host: str) -> bool:
    """Exact host or suffix match (app.example.com matches example.com)."""
    rh = (rule_host or "").strip().lower().rstrip(".")
    hh = (req_host or "").strip().lower().rstrip(".")
    if not rh or not hh:
        return False
    return hh == rh or hh.endswith("." + rh)


def _user_grant_eligible(doc: dict[str, Any], user_l: str) -> bool | None:
    """None = rule not grant-gated; True/False = Access allowlist eligibility (C0b)."""
    if not doc.get("access_allow_derived"):
        return None
    allow = doc.get("access_allow_users") or []
    if not allow:
        return False
    if not user_l:
        return False
    return any(str(u).casefold() == user_l for u in allow)


def serialize_rule(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if not doc:
        return None
    return {
        "rule_id": doc.get("rule_id"),
        "host": doc.get("host"),
        "path_prefix": doc.get("path_prefix") or "",
        "action": doc.get("action"),
        "pack_id": doc.get("pack_id"),
        "enabled": bool(doc.get("enabled", True)),
        "tenant_id": doc.get("tenant_id") or "global",
        "updated_at": doc.get("updated_at").isoformat() if doc.get("updated_at") else None,
    }


async def list_rules(*, tenant_id: str = "global", limit: int = 200) -> list[dict[str, Any]]:
    coll = database.casb_rules_collection
    if coll is None:
        return []
    tenant = (tenant_id or "global").strip() or "global"
    cur = coll.find({"tenant_id": tenant}).sort("host", 1).limit(max(1, min(int(limit), 500)))
    out: list[dict[str, Any]] = []
    async for doc in cur:
        out.append(doc)
    return out


async def upsert_rule(
    *,
    rule_id: str,
    host: str,
    action: str,
    tenant_id: str = "global",
    path_prefix: str = "",
    pack_id: str | None = None,
    enabled: bool = True,
) -> dict[str, Any] | None:
    coll = database.casb_rules_collection
    if coll is None:
        return None
    rid = (rule_id or "").strip()[:128]
    h = (host or "").strip().lower().rstrip(".")
    act = (action or "").strip().lower()
    if not rid or not h:
        raise ValueError("rule_id_and_host_required")
    if act not in CASB_ACTIONS:
        raise ValueError(f"action must be one of {sorted(CASB_ACTIONS)}")
    tenant = (tenant_id or "global").strip() or "global"
    now = datetime.now(UTC)
    fields = {
        "rule_id": rid,
        "host": h,
        "path_prefix": (path_prefix or "").strip()[:512],
        "action": act,
        "pack_id": (pack_id or "").strip() or None,
        "enabled": bool(enabled),
        "tenant_id": tenant,
        "updated_at": now,
    }
    await coll.update_one(
        {"tenant_id": tenant, "rule_id": rid},
        {"$set": fields, "$setOnInsert": {"created_at": now}},
        upsert=True,
    )
    return await coll.find_one({"tenant_id": tenant, "rule_id": rid})


def _is_attachment(content_disposition: str | None) -> bool:
    cd = (content_disposition or "").strip().lower()
    return "attachment" in cd


def _rule_score(
    doc: dict[str, Any],
    *,
    path: str,
    content_disposition: str | None,
) -> int:
    """Prefer longer path_prefix; operator app-rules over pack seeds; block_download on attachment."""
    prefix = doc.get("path_prefix") or ""
    score = len(prefix)
    if not doc.get("pack_id"):
        score += 10_000  # operator app-rule wins over sector pack seed
    if _is_attachment(content_disposition) and (doc.get("action") or "") == "block_download":
        score += 5_000
    _ = path
    return score


def _resolve_action(
    action: str,
    *,
    method: str,
    content_disposition: str | None,
) -> str:
    """Map stored rule action to effective verdict for this request/response shape."""
    act = (action or "allow").strip().lower()
    m = (method or "GET").strip().upper()
    attachment = _is_attachment(content_disposition)
    if act == "block_download":
        # Only blocks attachment downloads; page/inline render stays allow_view-equivalent.
        return "block" if attachment else "allow_view"
    if act == "block_upload" and m in ("POST", "PUT", "PATCH", "DELETE"):
        return "block_upload"
    if act == "allow_view" and attachment:
        # allow_view: page/inline OK; attachment download still allowed (not block_download).
        return "allow_view"
    return act


async def decide(
    *,
    host: str,
    path: str = "",
    method: str = "GET",
    user: str | None = None,
    tenant_id: str = "global",
    content_disposition: str | None = None,
) -> dict[str, Any]:
    """Match most-specific CASB rule. Default allow (honesty: not a full CASB).

    PR17: gen-AI hosts get AI-safe overlay (allow_view / block_upload or detect-only).
    R28-C: block_download honors Content-Disposition: attachment (response-hook path).
    C0b: when FF_CASB_ACCESS_ENFORCE, Access grant allowlists gate which users get the rule.
    """
    h = (host or "").strip().lower().rstrip(".")
    p = (path or "").strip() or "/"
    m = (method or "GET").strip().upper() or "GET"
    cd = content_disposition
    user_l = (user or "").strip().casefold()
    access_enforce = bool(getattr(config, "FF_CASB_ACCESS_ENFORCE", False))
    # P6: monitor / enforce per tenant (cached), appliance default from CASB_ACCESS_MODE.
    from .casb_mode import tenant_mode

    access_mode = await tenant_mode(tenant_id) if access_enforce else "monitor"

    from . import ai_safe

    def _pick_best(rules: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, bool, bool]:
        """Return (best_rule, had_grant_gated_on_host, user_ineligible_for_all_gated).

        Grant eligibility only when FF_CASB_ACCESS_ENFORCE (C0b); otherwise C0a metadata-only.
        """
        best: dict[str, Any] | None = None
        best_score = -1
        had_gated = False
        any_eligible_gated = False
        for doc in rules:
            if not doc.get("enabled", True):
                continue
            if not _host_match(str(doc.get("host") or ""), h):
                continue
            prefix = doc.get("path_prefix") or ""
            if prefix and not p.startswith(prefix):
                continue
            elig = _user_grant_eligible(doc, user_l) if access_enforce else None
            if elig is not None:
                had_gated = True
                if elig is False:
                    continue
                any_eligible_gated = True
            score = _rule_score(doc, path=p, content_disposition=cd)
            if score > best_score:
                best_score = score
                best = doc
        return best, had_gated, bool(access_enforce) and had_gated and not any_eligible_gated

    if ai_safe.is_ai_safe_host(h):
        policies = await ai_safe.list_host_policies(tenant_id=tenant_id)
        ai = ai_safe.decide_ai_safe(host=h, path=p, method=m, policies=policies)
        rules = await list_rules(tenant_id=tenant_id, limit=500)
        best, _, _ = _pick_best(rules)
        if best is not None and ai.get("mode") == "enforce":
            raw_action = best.get("action") or ai.get("action")
            action = _resolve_action(str(raw_action), method=m, content_disposition=cd)
            bump_casb(str(action))
            return {
                "action": action,
                "rule_action": raw_action,
                "matched": True,
                "rule_id": best.get("rule_id"),
                "host": h,
                "path": p,
                "method": m,
                "user": user_l or None,
                "content_disposition": cd,
                "attachment": _is_attachment(cd),
                "pack_id": best.get("pack_id"),
                "ai_safe": ai,
                "honesty": ai.get("honesty") or HONESTY,
                "claims": {
                    "full_saas_api_casb": False,
                    "vendor_api": False,
                    "content_inspection": False,
                },
            }
        return {**ai, "path": p, "method": m, "user": user_l or None, "content_disposition": cd}

    rules = await list_rules(tenant_id=tenant_id, limit=500)
    best, had_gated, all_gated_ineligible = _pick_best(rules)

    # Grant-gated host but no eligible rule for this user
    if access_enforce and had_gated and all_gated_ineligible:
        would = "identity_unknown" if not user_l else "unlisted_action"
        if access_mode != "enforce":
            logger.info(
                "casb.access would_block host=%s user=%s reason=%s mode=monitor",
                h,
                user_l or "-",
                would,
            )
            bump_casb("allow")
            return {
                "action": "allow",
                "matched": False,
                "would_block": would,
                "access_mode": "monitor",
                "host": h,
                "path": p,
                "method": m,
                "user": user_l or None,
                "honesty": (
                    f"Access grant would deny ({would}) but CASB_ACCESS_MODE=monitor — logged only."
                ),
                "claims": {
                    "full_saas_api_casb": False,
                    "vendor_api": False,
                    "content_inspection": False,
                },
            }
        bump_casb(would)
        return {
            "action": would,
            "matched": True,
            "grant_denied": True,
            "host": h,
            "path": p,
            "method": m,
            "user": user_l or None,
            "honesty": (
                "User not on Access grant allowlist for this CASB app "
                "(FF_CASB_ACCESS_ENFORCE). Not full SaaS API CASB."
            ),
            "claims": {
                "full_saas_api_casb": False,
                "vendor_api": False,
                "content_inspection": False,
            },
        }

    if best is None:
        bump_casb("allow")
        return {
            "action": "allow",
            "matched": False,
            "honesty": "No CASB-lite rule matched — default allow (not full SaaS API CASB).",
            "host": h,
            "path": p,
            "method": m,
            "user": user_l or None,
            "content_disposition": cd,
            "attachment": _is_attachment(cd),
            "claims": {
                "full_saas_api_casb": False,
                "vendor_api": False,
                "content_inspection": False,
            },
        }
    raw_action = best.get("action") or "allow"
    action = _resolve_action(str(raw_action), method=m, content_disposition=cd)
    bump_casb(str(action))
    return {
        "action": action,
        "rule_action": raw_action,
        "matched": True,
        "rule_id": best.get("rule_id"),
        "host": h,
        "path": p,
        "method": m,
        "user": user_l or None,
        "access_allow_derived": bool(best.get("access_allow_derived")),
        "content_disposition": cd,
        "attachment": _is_attachment(cd),
        "pack_id": best.get("pack_id"),
        "honesty": HONESTY,
        "claims": {
            "full_saas_api_casb": False,
            "vendor_api": False,
            "content_inspection": False,
        },
    }


async def delete_rules(rule_ids: list[str], *, tenant_id: str = "global") -> int:
    """Delete CASB rules by id (used when pack import confirms removes_existing_rule)."""
    coll = database.casb_rules_collection
    if coll is None or not rule_ids:
        return 0
    tenant = (tenant_id or "global").strip() or "global"
    n = 0
    for rid in rule_ids:
        r = (rid or "").strip()[:128]
        if not r:
            continue
        res = await coll.delete_one({"tenant_id": tenant, "rule_id": r})
        n += int(getattr(res, "deleted_count", 0) or 0)
    return n


async def apply_pack_rules(
    pack_id: str,
    rules: list[dict[str, Any]],
    *,
    tenant_id: str = "global",
) -> int:
    n = 0
    for i, raw in enumerate(rules or []):
        host = (raw.get("host") or "").strip()
        action = (raw.get("action") or "allow_view").strip()
        if not host:
            continue
        rid = (raw.get("rule_id") or f"{pack_id}-{i}-{host}")[:128]
        await upsert_rule(
            rule_id=rid,
            host=host,
            action=action,
            tenant_id=tenant_id,
            path_prefix=str(raw.get("path_prefix") or ""),
            pack_id=pack_id,
            enabled=True,
        )
        n += 1
    return n
