"""Compile access_grants → Decision → Pomerium YAML + CASB allowlists."""

from __future__ import annotations

import hashlib
import logging
from collections import defaultdict
from typing import Any

from .. import config, database
from ..ztna import config_render, store as ztna_store
from . import store
from .models import Decision, now_iso
from .resolve import resolve_grant_subjects

logger = logging.getLogger(__name__)

def _enforce_expiry() -> bool:
    # P6: on by default (config); FF_ACCESS_ENFORCE_VALID_UNTIL=false is the only way to turn it off.
    return bool(getattr(config, "FF_ACCESS_ENFORCE_VALID_UNTIL", True))


def _recurse_local() -> bool:
    return bool(getattr(config, "FF_ACCESS_GROUP_RECURSE", False)) or (
        str(__import__("os").getenv("FF_ACCESS_GROUP_RECURSE", "")).lower() in ("1", "true", "yes")
    )


def _yaml_has_allowed_domains(text: str) -> bool:
    """True when rendered Pomerium YAML contains an allowed_domains key (A2)."""
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if "allowed_domains:" in line:
            return True
    return False


def _yaml_has_empty_allow_criteria(text: str) -> bool:
    """True when a route block has neither allowed_users nor allowed_idp_claims nor domains.

    Used as a soft check for sensor 5; prefer explicit deny sentinel after Slice B.
    """
    # Heuristic: if routes exist and none of the allow keys appear anywhere, treat as empty.
    if "routes:" not in text:
        return True
    has_users = "allowed_users:" in text
    has_claims = "allowed_idp_claims:" in text
    has_domains = "allowed_domains:" in text
    return not (has_users or has_claims or has_domains)


async def access_enforced_predicate(*, tenant: str = "global") -> dict[str, Any]:
    """ACCESS console `enforced` sensors (§2.3). Cannot verify → not-enforced.

    Returns a structured verdict for half/`can`/status. Never derive ACCESS
    `enforced` from `/ztna/status.status=ok` alone.
    """
    from pathlib import Path

    from ..ztna import pomerium_client, store as zstore

    tid = (tenant or "global").strip() or "global"
    reasons: list[str] = []
    active = await zstore.ztna_active()
    if not active:
        return {
            "enforced": False,
            "access_status": "not_available",
            "half_status": "configured_off",
            "pomerium_up": False,
            "domain_acl_present": False,
            "compile_ok": False,
            "yaml_hash_ok": False,
            "reasons": ["module_or_operator_off"],
        }

    up = await pomerium_client.ping_pomerium()
    if not up:
        reasons.append("pomerium_down")

    status = await store.load_compile_status(tid)
    compile_ok = status.get("last_compile_ok") is True
    stored_hash = status.get("pomerium_hash") or status.get("pomerium_yaml_hash")
    if not compile_ok:
        reasons.append("compile_ok_missing_or_false")
    if not stored_hash:
        reasons.append("yaml_hash_missing")

    yaml_path = (config.POMERIUM_CONFIG_PATH or "").strip()
    domain_acl = False
    yaml_hash_ok = False
    empty_allow = False
    yaml_text = ""
    if not yaml_path:
        reasons.append("yaml_path_unset")
    else:
        path = Path(yaml_path)
        try:
            raw = path.read_bytes()
            yaml_text = raw.decode("utf-8", errors="replace")
        except OSError:
            reasons.append("yaml_unreadable")
            yaml_text = ""
        else:
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            yaml_hash_ok = bool(stored_hash) and digest == str(stored_hash)
            if stored_hash and not yaml_hash_ok:
                reasons.append("yaml_hash_mismatch")
            domain_acl = _yaml_has_allowed_domains(yaml_text)
            if domain_acl:
                reasons.append("domain_acl")
            empty_allow = _yaml_has_empty_allow_criteria(yaml_text)
            if empty_allow:
                reasons.append("empty_allow_criteria")

    # Mongo residual domains (necessary but not sufficient alone).
    try:
        apps = await zstore.list_apps(tenant_id=tid, limit=200)
        if any(
            bool(a.get("enabled", True)) and list(a.get("allowed_domains") or [])
            for a in apps
        ):
            domain_acl = True
            if "domain_acl" not in reasons:
                reasons.append("domain_acl")
    except Exception:
        # Cannot verify Mongo → do not claim enforced.
        reasons.append("apps_unreadable")

    enforced = (
        up
        and compile_ok
        and bool(stored_hash)
        and yaml_hash_ok
        and not domain_acl
        and not empty_allow
        and "yaml_unreadable" not in reasons
        and "yaml_path_unset" not in reasons
        and "apps_unreadable" not in reasons
    )
    if enforced:
        access_status = "enforced"
        half = "enforced"
    elif not up:
        access_status = "reporting_only"
        half = "configured_off"
    else:
        access_status = "reporting_only"
        half = "configured_off"

    return {
        "enforced": enforced,
        "access_status": access_status,
        "half_status": half,
        "pomerium_up": up,
        "domain_acl_present": domain_acl,
        "compile_ok": compile_ok,
        "yaml_hash_ok": yaml_hash_ok,
        "reasons": reasons,
    }


async def async_half_pomerium(*, tenant: str = "global") -> str:
    """Pomerium half — enforced only when §2.3 sensors all measure true."""
    from ..ztna import store as zstore

    active = await zstore.ztna_active()
    if not active:
        return "configured_off"
    pred = await access_enforced_predicate(tenant=tenant)
    return "enforced" if pred.get("enforced") else "configured_off"


async def _mark_compile_failed(tenant: str, *, error: str) -> None:
    """Persist last_compile_ok=False before re-raising (Sensor 4 fail-closed)."""
    tid = (tenant or "global").strip() or "global"
    prev = await store.load_compile_status(tid)
    status = {
        **dict(prev or {}),
        "last_compile_ok": False,
        "pomerium_hash": None,
        "last_compile_error": (error or "")[:200],
        "last_compile_at": now_iso(),
    }
    await store.save_compile_status(tid, status)
    if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
        try:
            from ..admin_audit_chain import append_admin_audit_entry

            await append_admin_audit_entry(
                database.admin_audit_collection,
                meta_coll=database.admin_audit_meta_collection,
                user_id="system",
                tenant_id=tid,
                action="access.compile.failed",
                details={"ok": False, "error": (error or "")[:200]},
            )
        except Exception:
            logger.warning("access.compile.failed audit failed", exc_info=True)


async def run_casb_access_canary(*, tenant: str = "global") -> dict[str, Any]:
    """Two synthetics (in-allowlist vs out) — badge may say enforced only when they differ."""
    from ..m3 import casb as casb_mod

    if not bool(getattr(config, "FF_CASB_ACCESS_ENFORCE", False)):
        return {"passed": False, "reason": "ff_casb_access_enforce_off"}
    from ..m3.casb_mode import tenant_mode

    mode = await tenant_mode(tenant)
    if mode != "enforce":
        return {"passed": False, "reason": f"casb_access_mode={mode}_not_enforce"}
    rules = await casb_mod.list_rules(tenant_id=tenant, limit=200)
    gated = [
        r
        for r in rules
        if r.get("enabled", True) and list(r.get("access_allow_users") or [])
    ]
    if not gated:
        return {"passed": False, "reason": "no_grant_gated_casb_rule"}
    # Prefer non-AI-safe hosts: AI path can return the same monitor action for
    # everyone when FF_CASB_AI_SAFE is off, which falsely fails the canary.
    try:
        from ..m3 import ai_safe as ai_safe_mod

        non_ai = [
            r
            for r in gated
            if not ai_safe_mod.is_ai_safe_host(str(r.get("host") or ""))
        ]
        rule = (non_ai or gated)[0]
    except Exception:
        rule = gated[0]
    host = str(rule.get("host") or "").strip()
    allow = [str(u).strip().casefold() for u in (rule.get("access_allow_users") or []) if str(u).strip()]
    if not host or not allow:
        return {"passed": False, "reason": "gated_rule_missing_host_or_users"}
    in_user = allow[0]
    out_user = "__amastan_canary_out__@invalid.example"
    try:
        in_dec = await casb_mod.decide(
            host=host, path="/", method="GET", user=in_user, tenant_id=tenant
        )
        out_dec = await casb_mod.decide(
            host=host, path="/", method="GET", user=out_user, tenant_id=tenant
        )
    except Exception as exc:
        return {"passed": False, "reason": f"decide_error:{exc}"[:120]}
    in_action = str(in_dec.get("action") or "")
    out_action = str(out_dec.get("action") or "")
    # Out-group must not get the same privileged outcome as in-group on a gated host
    differ = in_action != out_action or bool(out_dec.get("grant_denied")) or bool(
        out_dec.get("would_block")
    )
    # In monitor-before-enforce path would_block counts; in enforce, grant_denied
    if not differ:
        # When out is unlisted and in matched — also accept matched vs not
        differ = bool(in_dec.get("matched")) and not bool(out_dec.get("matched"))
    return {
        "passed": bool(differ),
        "reason": "in_vs_out_differ" if differ else "in_vs_out_same",
        "host": host,
        "in_user": in_user,
        "in_action": in_action,
        "out_action": out_action,
        "out_grant_denied": bool(out_dec.get("grant_denied")),
    }


async def async_half_casb(*, tenant: str = "global") -> str:
    """CASB Outside half — never claim enforced until canary proves decide() differs (107)."""
    if not bool(getattr(config, "FF_CASB_ENABLED", False)):
        return "configured_off"
    # C0a: FF on + allowlists stamped ≠ dataplane enforcement.
    if not bool(getattr(config, "FF_CASB_ACCESS_ENFORCE", False)):
        return "metadata_only"
    canary = await run_casb_access_canary(tenant=tenant)
    if not canary.get("passed"):
        return "metadata_only"
    return "enforced"


async def _build_decisions(
    tenant: str,
    *,
    grants_override: list | None = None,
) -> tuple[list[Decision], list[str], dict[str, Any]]:
    grants = grants_override if grants_override is not None else await store.list_grants(tenant, limit=2000)
    decisions: list[Decision] = []
    grant_ids_compiled: list[str] = []
    meta: dict[str, Any] = {"skipped_expired": 0, "skipped_disabled": 0, "skipped_unknown_effect": 0}
    enforce = _enforce_expiry()
    recurse = _recurse_local()
    for g in grants:
        if not g.enabled:
            meta["skipped_disabled"] = int(meta["skipped_disabled"]) + 1
            continue
        effect = str(getattr(g, "effect", None) or "allow").strip().lower()
        if effect not in ("allow", "block"):
            meta["skipped_unknown_effect"] = int(meta["skipped_unknown_effect"]) + 1
            continue
        subjects, predicates, expired = await resolve_grant_subjects(
            tenant, g, enforce_expiry=enforce, recurse_local=recurse
        )
        if expired:
            meta["skipped_expired"] = int(meta["skipped_expired"]) + 1
            continue
        if not subjects and g.system_ref.kind == "private_app":
            # Still record empty decision for honesty
            pass
        decisions.append(
            Decision(
                subjects=subjects,
                resource=f"{g.system_ref.kind}:{g.system_ref.id}",
                effect=effect,  # type: ignore[arg-type]
                predicates=predicates,
                grant_ids=[g.grant_id],
                system_kind=g.system_ref.kind,
                system_id=g.system_ref.id,
            )
        )
        grant_ids_compiled.append(g.grant_id)
    return decisions, grant_ids_compiled, meta


def _users_by_kind(decisions: list[Decision], system_kind: str) -> dict[str, set[str]]:
    """Allowlist subjects minus explicit block subjects for the same system."""
    allow: dict[str, set[str]] = defaultdict(set)
    block: dict[str, set[str]] = defaultdict(set)
    for d in decisions:
        if d.system_kind != system_kind or not d.system_id:
            continue
        bucket = block if d.effect == "block" else allow
        for s in d.subjects:
            bucket[d.system_id].add(s)
    out: dict[str, set[str]] = {}
    for sid in set(allow) | set(block):
        out[sid] = set(allow.get(sid) or ()) - set(block.get(sid) or ())
    return out


def _users_by_private_app(decisions: list[Decision]) -> dict[str, set[str]]:
    return _users_by_kind(decisions, "private_app")


def _users_by_casb_app(decisions: list[Decision]) -> dict[str, set[str]]:
    return _users_by_kind(decisions, "casb_app")


def _apply_grant_overlay(
    base: list,
    *,
    upserts: list[dict[str, Any]] | None = None,
    revoke_grant_ids: list[str] | None = None,
) -> list:
    """In-memory grant list for dry-run overlay — does not write Mongo."""
    from .models import AccessGrant

    revoke = {str(x).strip() for x in (revoke_grant_ids or []) if str(x).strip()}
    by_id: dict[str, Any] = {}
    for g in base:
        if g.grant_id in revoke:
            continue
        by_id[g.grant_id] = g
    # Also drop by pair when upsert replaces an existing pair under a new id
    for raw in upserts or []:
        if not isinstance(raw, dict):
            continue
        doc = dict(raw)
        if not doc.get("grant_id"):
            from .models import new_id

            doc["grant_id"] = new_id("gr_ov_")
        g = AccessGrant.from_dict(doc)
        if not g.group_ref.id or not g.system_ref.id:
            continue
        # Replace any existing grant for the same pair
        drop = [
            gid
            for gid, existing in by_id.items()
            if existing.group_ref.kind == g.group_ref.kind
            and existing.group_ref.id == g.group_ref.id
            and existing.system_ref.kind == g.system_ref.kind
            and existing.system_ref.id == g.system_ref.id
        ]
        for gid in drop:
            by_id.pop(gid, None)
        by_id[g.grant_id] = g
    return list(by_id.values())


async def _apply_ztna_user_cache(tenant: str, by_app: dict[str, set[str]]) -> dict[str, Any]:
    """Write derived allowed_users onto ztna_apps (compile cache)."""
    apps = await ztna_store.list_apps(tenant_id=tenant, limit=200)
    before: dict[str, list[str]] = {}
    after: dict[str, list[str]] = {}
    for app in apps:
        aid = str(app.get("app_id") or "")
        before[aid] = list(app.get("allowed_users") or [])
        users = sorted(by_app.get(aid, set()), key=str.casefold)
        after[aid] = users
        await ztna_store.upsert_app(
            app_id=aid,
            name=str(app.get("name") or aid),
            from_url=str(app.get("from_url") or ""),
            to_url=str(app.get("to_url") or ""),
            tenant_id=tenant,
            # A2: compile always clears residual domain ACLs.
            allowed_domains=[],
            allowed_users=users,
            enabled=bool(app.get("enabled", True)),
        )
    added: list[str] = []
    removed: list[str] = []
    for aid, new_u in after.items():
        old = set(before.get(aid) or [])
        neu = set(new_u)
        added.extend(sorted(neu - old))
        removed.extend(sorted(old - neu))
    return {"users_added": added[:200], "users_removed": removed[:200], "apps": list(after.keys())}


async def _apply_casb_allowlists(tenant: str, by_app: dict[str, set[str]]) -> dict[str, Any]:
    """Attach grant-derived allowlist metadata onto casb rules when FF on.

    C0a: clear stale allowlists on rules that lost all grants; only count matched updates.
    Metadata stamp ≠ decide() enforcement (see async_half_casb / FF_CASB_ACCESS_ENFORCE).
    """
    if not bool(getattr(config, "FF_CASB_ENABLED", False)):
        return {"enforced": False, "reason": "ff_casb_off", "apps": [], "matched": 0}
    coll = database.casb_rules_collection
    if coll is None:
        return {"enforced": False, "reason": "casb_store_unavailable", "apps": [], "matched": 0}
    at = now_iso()
    updated: list[str] = []
    matched = 0
    for rule_id, users in by_app.items():
        res = await coll.update_one(
            {"tenant_id": tenant, "rule_id": rule_id},
            {
                "$set": {
                    "access_allow_users": sorted(users),
                    "access_allow_derived": True,
                    "access_compiled_at": at,
                }
            },
        )
        n = int(getattr(res, "matched_count", 0) or 0)
        if n:
            matched += n
            updated.append(rule_id)
    # Revoke: rules previously derived but no longer in by_app → empty allowlist
    active_ids = list(by_app.keys())
    clear_q: dict[str, Any] = {
        "tenant_id": tenant,
        "access_allow_derived": True,
    }
    if active_ids:
        clear_q["rule_id"] = {"$nin": active_ids}
    await coll.update_many(
        clear_q,
        {
            "$set": {
                "access_allow_users": [],
                "access_compiled_at": at,
            }
        },
    )
    return {
        "enforced": False,  # stamp only; dataplane enforce is FF_CASB_ACCESS_ENFORCE
        "metadata_only": True,
        "apps": updated,
        "matched": matched,
        "reason": "allowlists_stamped" if matched else "no_matching_casb_rules",
    }


async def compile_tenant(
    tenant: str = "global",
    *,
    dry_run: bool = False,
    overlay: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile grants for tenant. Sole authority for Pomerium allowed_users after A0.

    overlay (dry_run only): { upserts: [grant dicts], revoke_grant_ids: [str] } applied
    in memory so Check policy can preview unsaved draft edits.
    """
    tid = (tenant or "global").strip() or "global"
    try:
        return await _compile_tenant_body(tid, dry_run=dry_run, overlay=overlay)
    except Exception as exc:
        if not dry_run:
            try:
                await _mark_compile_failed(tid, error=str(exc))
            except Exception:
                logger.warning("compile failure status persist failed", exc_info=True)
        raise


async def _compile_tenant_body(
    tid: str,
    *,
    dry_run: bool = False,
    overlay: dict[str, Any] | None = None,
) -> dict[str, Any]:
    grants_override = None
    overlay_applied = False
    if overlay and dry_run:
        base = await store.list_grants(tid, limit=2000)
        grants_override = _apply_grant_overlay(
            base,
            upserts=list(overlay.get("upserts") or []),
            revoke_grant_ids=list(overlay.get("revoke_grant_ids") or []),
        )
        overlay_applied = True
    elif overlay and not dry_run:
        raise ValueError("overlay_requires_dry_run")

    decisions, grant_ids, meta = await _build_decisions(tid, grants_override=grants_override)
    by_priv = _users_by_private_app(decisions)
    by_casb = _users_by_casb_app(decisions)
    pom_half = await async_half_pomerium(tenant=tid)
    casb_half = await async_half_casb(tenant=tid)

    # Build would-be YAML via existing renderer after cache update (or dry-run skip write).
    result: dict[str, Any] = {
        "ok": True,
        "dry_run": dry_run,
        "overlay_applied": overlay_applied,
        "decisions": [d.to_dict() for d in decisions],
        "decision_count": len(decisions),
        "pomerium": {"half_status": pom_half},
        "casb": {"half_status": casb_half},
        "meta": meta,
        "at": now_iso(),
    }

    if dry_run:
        result["would_private_apps"] = {k: sorted(v) for k, v in by_priv.items()}
        result["would_casb_apps"] = {k: sorted(v) for k, v in by_casb.items()}
        # Hash of decision payload (include effect so allow↔block changes the hash)
        blob = repr(
            sorted(
                (d.resource, d.effect, tuple(d.subjects), tuple(d.grant_ids)) for d in decisions
            )
        ).encode()
        result["compiled_hash"] = "sha256:" + hashlib.sha256(blob).hexdigest()
        return result

    prev = await store.load_compile_status(tid)
    prev_hash = str(prev.get("compiled_hash") or "")

    ztna_delta: dict[str, Any] = {"users_added": [], "users_removed": []}
    pomerium_yaml_hash: str | None = None
    # Always refresh derived cache so Private apps UI stays truthful; Pomerium YAML only if active.
    ztna_delta = await _apply_ztna_user_cache(tid, by_priv)
    path = None
    if await ztna_store.ztna_active():
        path = await config_render.render_pomerium_config(tenant_id=tid)
        # 107: hash rendered YAML bytes (not decision hash)
        if path:
            try:
                from pathlib import Path

                raw = Path(path).read_bytes()
                pomerium_yaml_hash = "sha256:" + hashlib.sha256(raw).hexdigest()
            except Exception:
                pomerium_yaml_hash = None

    casb_delta = await _apply_casb_allowlists(tid, by_casb)
    # half_status from async_half_casb() — never upgrade to enforced via stamp alone (C0a)
    # Re-evaluate after stamp so canary sees fresh allowlists
    casb_half = await async_half_casb(tenant=tid)

    blob = repr(
        sorted((d.resource, d.effect, tuple(d.subjects), tuple(d.grant_ids)) for d in decisions)
    ).encode()
    compiled_hash = "sha256:" + hashlib.sha256(blob).hexdigest()
    at = now_iso()
    await store.mark_grants_compiled(tid, grant_ids, compiled_at=at, compiled_hash=compiled_hash)
    casb_stamped = int(casb_delta.get("matched") or 0) > 0

    # Persist compile_ok + yaml hash BEFORE sensor re-eval so hash match can pass.
    provisional = {
        "last_compile_at": at,
        "last_compile_ok": True,
        "compiled_hash": compiled_hash,
        "rendered_hash_before": prev_hash,
        "rendered_hash_after": pomerium_yaml_hash or compiled_hash,
        "pomerium_hash": pomerium_yaml_hash,  # YAML only; None when ZTNA off / no file
        "casb_hash": compiled_hash if casb_stamped else None,
        "users_added": ztna_delta.get("users_added") or [],
        "users_removed": ztna_delta.get("users_removed") or [],
    }
    await store.save_compile_status(tid, provisional)

    pom_half = await async_half_pomerium(tenant=tid)
    pred = await access_enforced_predicate(tenant=tid)
    result["pomerium"] = {
        "half_status": pom_half if await ztna_store.ztna_active() else "configured_off",
        "enforced": bool(pred.get("enforced")),
        "access_status": pred.get("access_status"),
        "config_path": path,
        "yaml_hash": pomerium_yaml_hash,
        **ztna_delta,
    }
    result["casb"] = {**casb_delta, "half_status": casb_half}

    status = {
        **provisional,
        "half_status": {
            "pomerium": result["pomerium"].get("half_status"),
            "casb": casb_half,
        },
        "enforced_sensors": {
            "enforced": bool(pred.get("enforced")),
            "reasons": list(pred.get("reasons") or []),
        },
    }
    await store.save_compile_status(tid, status)
    result["compiled_hash"] = compiled_hash
    result["compile_status"] = status

    if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
        try:
            from ..admin_audit_chain import append_admin_audit_entry

            await append_admin_audit_entry(
                database.admin_audit_collection,
                meta_coll=database.admin_audit_meta_collection,
                user_id="system",
                tenant_id=tid,
                action="access.compile",
                details={
                    "ok": True,
                    "half_status": status["half_status"],
                    "compiled_hash": compiled_hash,
                    "compile_ok": True,
                    "enforced_sensors": status["enforced_sensors"],
                    "users_added": status["users_added"][:50],
                    "users_removed": status["users_removed"][:50],
                },
            )
        except Exception:
            logger.warning("access.compile audit failed", exc_info=True)
    return result


def _user_match_keys(user: str) -> set[str]:
    """Match sAMAccountName, UPN, and UPN local-part (ztna.member ↔ ztna.member@domain)."""
    from .principal import normalize_principal

    raw = (user or "").strip()
    keys: set[str] = set()
    if not raw:
        return keys
    n = normalize_principal(raw)
    if n:
        keys.add(n)
    if "@" in n:
        keys.add(n.split("@", 1)[0])
    return {k for k in keys if k}


async def can_access(
    tenant: str,
    *,
    user: str,
    system: str,
    system_kind: str = "private_app",
) -> dict[str, Any]:
    decisions, _, _ = await _build_decisions(tenant)
    user_keys = _user_match_keys(user)
    matched: list[Decision] = []
    for d in decisions:
        if d.system_kind != system_kind or d.system_id != system:
            continue
        subj = {s.casefold() for s in d.subjects if s}
        # Also allow subject UPN local-part vs query sAM
        expanded = set(subj)
        for s in list(subj):
            if "@" in s:
                expanded.add(s.split("@", 1)[0])
        if user_keys & expanded:
            matched.append(d)
    status = await store.load_compile_status(tenant)
    half = (
        await async_half_pomerium(tenant=tenant)
        if system_kind == "private_app"
        else await async_half_casb(tenant=tenant)
    )
    # C0a: CASB Outside must not return allowed=true while half is metadata_only
    dataplane_enforced = half == "enforced"
    blocked_hits = [d for d in matched if d.effect == "block"]
    allow_hits = [d for d in matched if d.effect == "allow"]
    grant_matched = bool(allow_hits)
    blocked = bool(blocked_hits)
    # Explicit block wins over allow from another group.
    allowed = grant_matched and dataplane_enforced and not blocked
    trace: list[str] = []
    grant_ids: list[str] = []
    granted_by: list[str] = []
    for d in matched:
        grant_ids.extend(d.grant_ids)
        trace.extend(d.predicates)
        for p in d.predicates:
            if p.startswith("local:") or p.startswith("ad:"):
                granted_by.append(p)
    out: dict[str, Any] = {
        "allowed": allowed,
        "grant_matched": grant_matched,
        "blocked": blocked,
        "dataplane_enforced": dataplane_enforced,
        "grant_ids": sorted(set(grant_ids)),
        "granted_by": sorted(set(granted_by)),
        "trace": trace,
        "compiled_at": status.get("last_compile_at"),
        "compiled_hash": status.get("compiled_hash"),
        "stale": False,
        "half_status": half,
    }
    if system_kind == "casb_app" and half == "metadata_only":
        out["enforcement"] = "not_enforced"
        out["honesty"] = (
            "Grant matched on paper, but CASB Outside is metadata_only until "
            "FF_CASB_ACCESS_ENFORCE=1 and decide() honors access_allow_users (C0b)."
        )
    return out


async def evaluate_matrix(
    tenant: str,
    *,
    group_ids: list[dict[str, str]],
    systems: list[dict[str, str]],
) -> dict[str, Any]:
    """Bulk evaluate group×system for entitlements UI (A0b)."""
    grants = await store.list_grants(tenant, limit=2000)
    cells: list[dict[str, Any]] = []
    for gref in group_ids:
        gk = str(gref.get("kind") or "ad")
        gid = str(gref.get("id") or "")
        for sref in systems:
            sk = str(sref.get("kind") or "private_app")
            sid = str(sref.get("id") or "")
            hit = [
                g
                for g in grants
                if g.enabled
                and g.group_ref.kind == gk
                and g.group_ref.id == gid
                and g.system_ref.kind == sk
                and g.system_ref.id == sid
            ]
            effect = "none"
            if hit:
                # Prefer block if any; else first grant effect
                if any(str(g.effect or "allow") == "block" for g in hit):
                    effect = "block"
                else:
                    effect = str(hit[0].effect or "allow")
            cells.append(
                {
                    "group_ref": {"kind": gk, "id": gid},
                    "system_ref": {"kind": sk, "id": sid},
                    "allowed": effect == "allow",
                    "effect": effect,
                    "grant_ids": [g.grant_id for g in hit],
                }
            )
    status = await store.load_compile_status(tenant)
    return {
        "cells": cells,
        "compile_status": status,
        "half_status": {
            "pomerium": await async_half_pomerium(),
            "casb": await async_half_casb(),
        },
    }
