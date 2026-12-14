"""Policy pack import (YAML) — M3 + PR28 sector packs (edu/bank/gov).

Honesty: seeds CASB-lite rules as a delta. Not an engine rewrite.
YAML cannot flip Community SCAN_FAIL_MODE. Not full SaaS API CASB.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import config, database
from . import casb
from .metrics import set_packs_count

_PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
_RESTRICTIVE = frozenset({"block", "block_upload", "block_download"})

HONESTY = (
    "Sector / policy packs seed CASB-lite YAML rules as a delta. "
    "Starter templates only — not compliance-certified, not regulator-approved. "
    "Not an engine rewrite. YAML cannot flip Community SCAN_FAIL_MODE. "
    "Not a full SaaS API CASB control plane."
)

# Named catalog keys → filenames under POLICY_PACKS_DIR
# R28-A: edu/bank/gov × basic + hardened (lab-demo retained).
CATALOG_NAMES = {
    "lab-demo": "lab-demo.yaml",
    "edu": "edu.yaml",
    "edu-hardened": "edu-hardened.yaml",
    "bank": "bank.yaml",
    "bank-hardened": "bank-hardened.yaml",
    "gov": "gov.yaml",
    "gov-hardened": "gov-hardened.yaml",
}

CLAIMS = {
    "engine_rewrite": False,
    "scan_fail_mode_flip": False,
    "full_saas_casb": False,
    "compliance_certified": False,
    "regulator_approved": False,
}


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal YAML subset for pack files (no PyYAML required)."""
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(text) or {}
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    # Fallback: only top-level scalars + casb_rules list of maps with host/action/path_prefix
    out: dict[str, Any] = {}
    rules: list[dict[str, Any]] = []
    in_rules = False
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if re.match(r"^casb_rules:\s*$", line):
            in_rules = True
            continue
        if in_rules:
            m = re.match(r"^\s+-\s+host:\s*(.+)$", line)
            if m:
                if current:
                    rules.append(current)
                current = {"host": m.group(1).strip().strip("\"'")}
                continue
            if current is not None:
                m2 = re.match(r"^\s+(action|path_prefix|rule_id):\s*(.+)$", line)
                if m2:
                    current[m2.group(1)] = m2.group(2).strip().strip("\"'")
                    continue
                if re.match(r"^\S", line):
                    rules.append(current)
                    current = None
                    in_rules = False
            if in_rules:
                continue
        m = re.match(r"^([a-zA-Z0-9_]+):\s*(.*)$", line)
        if m and not in_rules:
            key, val = m.group(1), m.group(2).strip().strip("\"'")
            out[key] = val
    if current:
        rules.append(current)
    if rules:
        out["casb_rules"] = rules
    return out


def serialize_pack(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if not doc:
        return None
    return {
        "pack_id": doc.get("pack_id"),
        "name": doc.get("name"),
        "version": doc.get("version"),
        "sector": doc.get("sector"),
        "description": doc.get("description"),
        "rules_applied": doc.get("rules_applied", 0),
        "tenant_id": doc.get("tenant_id") or "global",
        "imported_at": doc.get("imported_at").isoformat() if doc.get("imported_at") else None,
        "allowlist_conflicts": doc.get("allowlist_conflicts") or [],
        "delta": doc.get("delta"),
    }


def packs_dir() -> Path:
    raw = (getattr(config, "POLICY_PACKS_DIR", None) or "/config/policy-packs").strip()
    return Path(raw)


def resolve_named_pack(name: str) -> Path:
    key = (name or "").strip().lower()
    if key not in CATALOG_NAMES:
        raise ValueError("unknown_pack_name")
    path = packs_dir() / CATALOG_NAMES[key]
    if not path.is_file():
        # Host/dev fallback: repo config/policy-packs relative to cwd
        alt = Path("config/policy-packs") / CATALOG_NAMES[key]
        if alt.is_file():
            return alt
        raise FileNotFoundError(str(path))
    return path


def list_catalog() -> list[dict[str, Any]]:
    """Filesystem catalog of sector + lab packs (not Mongo history)."""
    items: list[dict[str, Any]] = []
    for key, fname in CATALOG_NAMES.items():
        path = packs_dir() / fname
        if not path.is_file():
            path = Path("config/policy-packs") / fname
        entry: dict[str, Any] = {
            "name": key,
            "filename": fname,
            "available": path.is_file(),
            "path": str(path) if path.is_file() else None,
        }
        if path.is_file():
            try:
                data = _parse_simple_yaml(path.read_text(encoding="utf-8"))
                entry["pack_id"] = data.get("pack_id") or data.get("id")
                entry["sector"] = data.get("sector")
                entry["version"] = str(data.get("version") or "")
                entry["description"] = str(data.get("description") or "")[:256]
                rules = data.get("casb_rules") or []
                entry["rule_count"] = len(rules) if isinstance(rules, list) else 0
            except Exception as exc:
                entry["parse_error"] = str(exc)[:200]
        items.append(entry)
    return items


def _normalize_rules(pack_id: str, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i, raw in enumerate(rules or []):
        host = (raw.get("host") or "").strip().lower().rstrip(".")
        action = (raw.get("action") or "allow_view").strip().lower()
        if not host:
            continue
        path_prefix = str(raw.get("path_prefix") or "").strip()[:512]
        rid = (raw.get("rule_id") or f"{pack_id}-{i}-{host}")[:128]
        out.append(
            {
                "rule_id": rid,
                "host": host,
                "path_prefix": path_prefix,
                "action": action,
                "pack_id": pack_id,
            }
        )
    return out


async def _allowlist_conflicts(
    rules: list[dict[str, Any]],
    *,
    tenant_id: str = "global",
) -> list[dict[str, Any]]:
    """Warn when pack would restrict a host present on the SWG allow-list."""
    from .. import whitelist_local

    tenant = (tenant_id or "global").strip() or "global"
    try:
        await whitelist_local.ensure_tenant_loaded(tenant)
    except Exception:
        pass
    conflicts: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in rules:
        action = (r.get("action") or "").lower()
        if action not in _RESTRICTIVE:
            continue
        host = (r.get("host") or "").strip().lower().rstrip(".")
        if not host or host in seen:
            continue
        if whitelist_local.is_domain_whitelisted(tenant, host):
            seen.add(host)
            conflicts.append(
                {
                    "host": host,
                    "action": action,
                    "rule_id": r.get("rule_id"),
                    "reason": "host_on_allowlist",
                    "detail": (
                        f"Pack action {action} conflicts with allow-list entry for {host} "
                        "(import still applies CASB-lite; operator should reconcile)."
                    ),
                }
            )
    return conflicts


async def _compute_delta(
    planned: list[dict[str, Any]],
    *,
    tenant_id: str = "global",
    pack_id: str | None = None,
) -> dict[str, Any]:
    existing = await casb.list_rules(tenant_id=tenant_id, limit=500)
    by_id = {str(d.get("rule_id")): d for d in existing if d.get("rule_id")}
    planned_ids = {str(r["rule_id"]) for r in planned}
    add: list[dict[str, Any]] = []
    update: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []
    for r in planned:
        rid = str(r["rule_id"])
        cur = by_id.get(rid)
        if cur is None:
            add.append(r)
            continue
        same = (
            (cur.get("host") or "") == r["host"]
            and (cur.get("path_prefix") or "") == r["path_prefix"]
            and (cur.get("action") or "") == r["action"]
            and (cur.get("pack_id") or None) == r.get("pack_id")
        )
        if same:
            unchanged.append(r)
        else:
            update.append(
                {
                    **r,
                    "previous": {
                        "host": cur.get("host"),
                        "path_prefix": cur.get("path_prefix"),
                        "action": cur.get("action"),
                        "pack_id": cur.get("pack_id"),
                    },
                }
            )
    # R28-A: rules previously applied from this pack_id but absent from new YAML.
    removes: list[dict[str, Any]] = []
    pid = (pack_id or "").strip() or None
    if pid:
        for doc in existing:
            rid = str(doc.get("rule_id") or "")
            if not rid or rid in planned_ids:
                continue
            if (doc.get("pack_id") or None) != pid:
                continue
            removes.append(
                {
                    "rule_id": rid,
                    "host": doc.get("host"),
                    "path_prefix": doc.get("path_prefix") or "",
                    "action": doc.get("action"),
                    "pack_id": doc.get("pack_id"),
                    "category": "removes_existing_rule",
                }
            )
    return {
        "add": add,
        "update": update,
        "unchanged": unchanged,
        "removes_existing_rule": removes,
        "add_count": len(add),
        "update_count": len(update),
        "unchanged_count": len(unchanged),
        "removes_existing_rule_count": len(removes),
    }


async def list_packs(*, tenant_id: str = "global", limit: int = 100) -> list[dict[str, Any]]:
    coll = database.policy_packs_collection
    if coll is None:
        return []
    tenant = (tenant_id or "global").strip() or "global"
    cur = coll.find({"tenant_id": tenant}).sort("imported_at", -1).limit(max(1, min(int(limit), 200)))
    out: list[dict[str, Any]] = []
    async for doc in cur:
        out.append(doc)
    set_packs_count(len(out))
    return out


def parse_pack_meta(text: str) -> tuple[str, str, str, str, str, list[dict[str, Any]]]:
    data = _parse_simple_yaml(text)
    pack_id = (data.get("pack_id") or data.get("id") or "").strip().lower()
    if not _PACK_ID_RE.match(pack_id):
        raise ValueError("invalid_pack_id")
    name = (data.get("name") or pack_id).strip()[:128]
    version = str(data.get("version") or "0.0.0")[:32]
    sector = str(data.get("sector") or "general")[:64]
    description = str(data.get("description") or "")[:512]
    rules = data.get("casb_rules") or []
    if not isinstance(rules, list):
        rules = []
    return pack_id, name, version, sector, description, rules


async def preview_pack_yaml(
    text: str,
    *,
    tenant_id: str = "global",
) -> dict[str, Any]:
    """Dry-run: delta + allowlist conflict warnings (no Mongo write)."""
    pack_id, name, version, sector, description, rules = parse_pack_meta(text)
    planned = _normalize_rules(pack_id, rules)
    delta = await _compute_delta(planned, tenant_id=tenant_id, pack_id=pack_id)
    conflicts = await _allowlist_conflicts(planned, tenant_id=tenant_id)
    return {
        "dry_run": True,
        "ok": True,
        "pack_id": pack_id,
        "name": name,
        "version": version,
        "sector": sector,
        "description": description,
        "rules_planned": len(planned),
        "delta": delta,
        "allowlist_conflicts": conflicts,
        "honesty": HONESTY,
        "claims": dict(CLAIMS),
        "requires_confirm_removes": int(delta.get("removes_existing_rule_count") or 0) > 0,
    }


async def import_pack_yaml(
    text: str,
    *,
    tenant_id: str = "global",
    dry_run: bool = False,
    confirm_removes: bool = False,
) -> dict[str, Any]:
    if dry_run:
        return await preview_pack_yaml(text, tenant_id=tenant_id)

    pack_id, name, version, sector, description, rules = parse_pack_meta(text)
    planned = _normalize_rules(pack_id, rules)
    delta = await _compute_delta(planned, tenant_id=tenant_id, pack_id=pack_id)
    conflicts = await _allowlist_conflicts(planned, tenant_id=tenant_id)
    removes = delta.get("removes_existing_rule") or []
    if removes and not confirm_removes:
        raise ValueError("removes_existing_rule_requires_confirm")
    if removes and confirm_removes:
        await casb.delete_rules(
            [str(r.get("rule_id")) for r in removes if r.get("rule_id")],
            tenant_id=tenant_id,
        )
    applied = await casb.apply_pack_rules(pack_id, rules, tenant_id=tenant_id)
    coll = database.policy_packs_collection
    if coll is None:
        raise RuntimeError("mongo_unavailable")
    now = datetime.now(UTC)
    tenant = (tenant_id or "global").strip() or "global"
    fields = {
        "pack_id": pack_id,
        "name": name,
        "version": version,
        "sector": sector,
        "description": description,
        "rules_applied": applied,
        "tenant_id": tenant,
        "imported_at": now,
        "updated_at": now,
        "allowlist_conflicts": conflicts,
        "delta": {
            "add_count": delta.get("add_count"),
            "update_count": delta.get("update_count"),
            "unchanged_count": delta.get("unchanged_count"),
            "removes_existing_rule_count": delta.get("removes_existing_rule_count"),
        },
    }
    await coll.update_one(
        {"tenant_id": tenant, "pack_id": pack_id},
        {"$set": fields, "$setOnInsert": {"created_at": now}},
        upsert=True,
    )
    doc = await coll.find_one({"tenant_id": tenant, "pack_id": pack_id})
    await list_packs(tenant_id=tenant, limit=200)
    out = doc or fields
    # Attach ephemeral honesty for API response (not required in Mongo)
    out = dict(out)
    out["honesty"] = HONESTY
    out["claims"] = dict(CLAIMS)
    out["delta"] = delta
    out["allowlist_conflicts"] = conflicts
    return out
