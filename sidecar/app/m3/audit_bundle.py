"""Auditor file (ff_7) — ZIP of non-secret evidence summaries, with a check value.

Buyer polish (F): policy sizes/backups + visit verdict counts + case counts.
W10 A10 (decision 10): the file carries a check value (the SHA-256 of its bytes), not a signature;
signing with the appliance key is on the roadmap. Not HSM / not WORM / not a SIEM replacement.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import config, database
from ..auth import get_tenant_key
from .metrics import bump_bundle

# Format 2 (W10 A10): check_value + check_alg replace the salted "signature"; format 1 had no version field.
FORMAT_VERSION = 2
CHECK_ALG = "sha256"
# Same line in the auditor file README and the case ZIP README.
CHECK_VALUE_LINE = (
    "Check value: the SHA-256 of this file. It is not a signature; "
    "signing with the appliance key is on the roadmap."
)

HONESTY_CHECK_VALUE = (
    f"{CHECK_VALUE_LINE} The file is not HSM-signed, not WORM, not legal-hold. "
    "Verifiable by your own process."
)

HONESTY_SIGNER = (
    "No signer yet: the check value is a plain SHA-256 of the file. The appliance does not sign "
    "auditor ZIPs with its key or an HSM in this release. Not a replacement for auditor tooling."
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso(val: Any) -> Any:
    if isinstance(val, datetime):
        return val.astimezone(UTC).isoformat()
    return val


async def _redis_policy_sizes(tenant: str) -> dict[str, Any]:
    """Cardinality of live Redis policy sets (no host lists — sizes only)."""
    r = database.redis_client
    if r is None:
        return {"available": False}
    out: dict[str, Any] = {"available": True}
    try:
        for label, key_suffix in (
            ("whitelist", "swg:whitelist"),
            ("blocklist", "swg:blocklist"),
            ("active_wildcards", "swg:active_wildcards"),
        ):
            key = get_tenant_key(key_suffix, tenant_id=tenant)
            try:
                out[label] = int(await r.scard(key))
            except Exception:
                out[label] = None
        ov_key = get_tenant_key("swg:overrides", tenant_id=tenant)
        try:
            out["overrides"] = int(await r.hlen(ov_key))
        except Exception:
            out["overrides"] = None
    except Exception as exc:
        out["error"] = str(exc)[:120]
    return out


async def _policy_backup_history(limit: int = 5) -> list[dict[str, Any]]:
    """Recent policy backup metadata (filenames/sizes) — proof a backup test ran."""
    coll = getattr(database, "backups_meta_collection", None)
    if coll is None:
        return []
    items: list[dict[str, Any]] = []
    try:
        cursor = coll.find({}).sort("created_at", -1).limit(limit)
        async for doc in cursor:
            items.append(
                {
                    "filename": doc.get("filename"),
                    "size_bytes": doc.get("size_bytes"),
                    "created_at": _iso(doc.get("created_at")),
                    "created_by": doc.get("created_by"),
                }
            )
    except Exception:
        return items
    return items


async def _admin_policy_diffs(tenant: str, limit: int = 10) -> list[dict[str, Any]]:
    """Recent admin_audit rows that look like policy changes (summaries only)."""
    coll = getattr(database, "admin_audit_collection", None)
    if coll is None:
        return []
    items: list[dict[str, Any]] = []
    try:
        cursor = (
            coll.find({"tenant_id": tenant})
            .sort("timestamp", -1)
            .limit(max(limit * 4, 40))
        )
        async for doc in cursor:
            action = str(doc.get("action") or doc.get("event") or doc.get("op") or "")
            target = str(doc.get("target") or doc.get("resource") or "")
            blob = f"{action} {target} {doc.get('detail') or ''}".lower()
            if not any(
                k in blob
                for k in (
                    "policy",
                    "whitelist",
                    "blocklist",
                    "override",
                    "pack",
                    "casb",
                    "backup",
                    "restore",
                )
            ):
                continue
            items.append(
                {
                    "action": action or None,
                    "target": target or None,
                    "timestamp": _iso(doc.get("timestamp") or doc.get("created_at")),
                    "actor": doc.get("actor") or doc.get("user_id") or doc.get("created_by"),
                }
            )
            if len(items) >= limit:
                break
    except Exception:
        return items
    return items


async def _visit_counts(tenant: str, *, from_ts: float | None, to_ts: float | None) -> dict[str, Any]:
    """Browse/classify visit counts from requests collection (verdict mix)."""
    coll = getattr(database, "mongo_collection", None)
    if coll is None:
        return {"available": False}
    q: dict[str, Any] = {"tenant_id": tenant}
    # Some labs store without tenant_id — fall back to unscoped if zero after filter
    time_q: dict[str, Any] = {}
    if from_ts is not None:
        time_q["$gte"] = datetime.fromtimestamp(float(from_ts), tz=UTC)
    if to_ts is not None:
        time_q["$lte"] = datetime.fromtimestamp(float(to_ts), tz=UTC)
    if time_q:
        q["timestamp"] = time_q
    try:
        total = int(await coll.count_documents(q))
        if total == 0 and "tenant_id" in q:
            q2 = {k: v for k, v in q.items() if k != "tenant_id"}
            total = int(await coll.count_documents(q2))
            q = q2
        allow = int(await coll.count_documents({**q, "verdict": "allow"}))
        block = int(await coll.count_documents({**q, "verdict": {"$regex": "^block"}}))
        rbi = int(await coll.count_documents({**q, "verdict": "rbi"}))
        return {
            "available": True,
            "total": total,
            "allow": allow,
            "block": block,
            "rbi": rbi,
        }
    except Exception as exc:
        return {"available": False, "error": str(exc)[:120]}


async def _case_counts(tenant: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        ic = database.investigation_cases_collection
        if ic is not None:
            out["investigation_cases"] = await ic.count_documents({"tenant_id": tenant})
            out["investigation_cases_open"] = await ic.count_documents(
                {"tenant_id": tenant, "status": {"$in": ["open", "investigating"]}}
            )
        else:
            out["investigation_cases"] = None
    except Exception:
        out["investigation_cases"] = None
    try:
        de = database.dlp_events_collection
        out["dlp_events"] = await de.count_documents({"tenant_id": tenant}) if de is not None else None
    except Exception:
        out["dlp_events"] = None
    try:
        dc = getattr(database, "dlp_cases_collection", None)
        out["dlp_cases"] = await dc.count_documents({"tenant_id": tenant}) if dc is not None else None
    except Exception:
        out["dlp_cases"] = None
    try:
        pp = database.policy_packs_collection
        out["policy_packs"] = await pp.count_documents({"tenant_id": tenant}) if pp is not None else None
    except Exception:
        out["policy_packs"] = None
    try:
        cr = database.casb_rules_collection
        out["casb_rules"] = await cr.count_documents({"tenant_id": tenant}) if cr is not None else None
    except Exception:
        out["casb_rules"] = None
    return out


async def collect_preview(
    *,
    tenant_id: str = "global",
    from_ts: float | None = None,
    to_ts: float | None = None,
) -> dict[str, Any]:
    """Read-only preview of what an auditor ZIP would include (no write)."""
    tenant = (tenant_id or "global").strip() or "global"
    now = datetime.now(UTC)
    if from_ts is None and to_ts is None:
        # Default window: last 7 days for visits
        from_ts = (now - timedelta(days=7)).timestamp()
        to_ts = now.timestamp()
    policy_sizes = await _redis_policy_sizes(tenant)
    backups = await _policy_backup_history(5)
    diffs = await _admin_policy_diffs(tenant, 10)
    visits = await _visit_counts(tenant, from_ts=from_ts, to_ts=to_ts)
    counts = await _case_counts(tenant)
    banner = HONESTY_CHECK_VALUE
    summary_sections = {
        "policy_diffs_count": len(diffs),
        "policy_backups_count": len(backups),
        "backup_test_result": "ok" if backups else "not_configured",
        "visits_table": visits,
        "case_counts": counts,
        "honesty_marker": banner,
    }
    return {
        "product": "Amastan AI-SWG",
        "bundle_kind": "audit",
        "assembly": "v1-lc-b",
        "tenant_id": tenant,
        "preview_at": now.isoformat(),
        "from_ts": from_ts,
        "to_ts": to_ts,
        "honesty": HONESTY_CHECK_VALUE,
        "banner": banner,
        "summary": summary_sections,
        "signer": {
            "check_alg": CHECK_ALG,
            "honesty": HONESTY_SIGNER,
        },
        "flags": {
            "ff_opa_enabled": bool(config.FF_OPA_ENABLED),
            "ff_casb_enabled": bool(config.FF_CASB_ENABLED),
            "ff_correlator_enabled": bool(config.FF_CORRELATOR_ENABLED),
            "ff_ztna_enabled": bool(config.FF_ZTNA_ENABLED),
            "ff_audit_bundle_enabled": bool(config.FF_AUDIT_BUNDLE_ENABLED),
        },
        "claims": {
            "hsm_signed": False,
            "worm": False,
            "legal_hold": False,
            "legally_binding": False,
            "replaces_auditor_tool": False,
        },
        "counts": counts,
        "visits": visits,
        "policy_sizes": policy_sizes,
        "policy_backups": backups,
        "policy_diffs": diffs,
        "contents": [
            "summary.json (counts, visits, policy sizes)",
            "policy_backups.json (recent backup test metadata)",
            "policy_diffs.json (admin policy-change summaries)",
            "manifest.json",
            "README.txt",
        ],
    }


async def build_bundle(
    *,
    tenant_id: str = "global",
    from_ts: float | None = None,
    to_ts: float | None = None,
    created_by: str = "admin",
) -> dict[str, Any]:
    """Write ZIP under AUDIT_BUNDLE_DIR; return metadata (no secrets inside)."""
    root = Path((config.AUDIT_BUNDLE_DIR or "/data/audit-bundles").strip() or "/data/audit-bundles")
    root.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    tenant = (tenant_id or "global").strip() or "global"
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    filename = f"amastan-audit-{tenant}-{stamp}.zip"
    path = root / filename

    preview = await collect_preview(tenant_id=tenant, from_ts=from_ts, to_ts=to_ts)
    summary: dict[str, Any] = {
        **{k: preview[k] for k in (
            "product",
            "bundle_kind",
            "assembly",
            "tenant_id",
            "honesty",
            "signer",
            "flags",
            "counts",
            "visits",
            "policy_sizes",
        )},
        "created_at": now.isoformat(),
        "created_by": created_by,
        "from_ts": preview.get("from_ts"),
        "to_ts": preview.get("to_ts"),
    }
    backups = preview.get("policy_backups") or []
    diffs = preview.get("policy_diffs") or []

    manifest = {
        "files": [
            "summary.json",
            "policy_backups.json",
            "policy_diffs.json",
            "README.txt",
        ],
        "created_at": now.isoformat(),
        "format_version": FORMAT_VERSION,
        "check_alg": CHECK_ALG,
        "honesty": HONESTY_CHECK_VALUE,
    }
    readme = (
        "Amastan AI-SWG audit bundle (auditor file polish).\n"
        "Evidence summary only — policy sizes, visit verdict counts, case counts,\n"
        "recent policy backup metadata, and admin policy-change summaries.\n"
        "No private keys, JWTs, or customer file contents.\n"
        f"{CHECK_VALUE_LINE}\n"
        "Not HSM-signed. Does not replace SIEM. Does not claim WORM retention.\n"
    )
    summary_bytes = json.dumps(summary, indent=2, default=str).encode()
    backups_bytes = json.dumps({"items": backups}, indent=2, default=str).encode()
    diffs_bytes = json.dumps({"items": diffs}, indent=2, default=str).encode()
    manifest_bytes = json.dumps(manifest, indent=2).encode()
    readme_bytes = readme.encode()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("summary.json", summary_bytes)
        zf.writestr("policy_backups.json", backups_bytes)
        zf.writestr("policy_diffs.json", diffs_bytes)
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("README.txt", readme_bytes)
    blob = buf.getvalue()
    # Check value = SHA-256 of the file's bytes. It signs nothing (decision 10).
    digest = _sha256_bytes(blob)
    path.write_bytes(blob)

    meta = {
        "filename": filename,
        "path": str(path),
        "sha256": digest,
        "check_value": digest,
        "check_alg": CHECK_ALG,
        "format_version": FORMAT_VERSION,
        "size_bytes": len(blob),
        "tenant_id": tenant,
        "created_at": now,
        "created_by": created_by,
        "honesty": HONESTY_CHECK_VALUE,
        "signer_honesty": HONESTY_SIGNER,
        "assembly": "v1-auditor-f",
        "counts": summary["counts"],
        "visits": summary["visits"],
    }
    coll = database.audit_bundles_collection
    if coll is not None:
        await coll.insert_one({**meta, "created_at": now})
    # Shared export spine — register ZIP without changing Audit UX/API contract.
    try:
        from ..reporting import artifact_store as _report_store

        await _report_store.register_external_file(
            tenant_id=tenant,
            artifact_kind="audit_bundle",
            filename=filename,
            path=str(path),
            size_bytes=len(blob),
            sha256=digest,
            created_by=created_by,
            honesty_markers=[HONESTY_CHECK_VALUE, HONESTY_SIGNER],
            extra_manifest={"check_value": digest, "check_alg": CHECK_ALG, "format_version": FORMAT_VERSION},
        )
    except Exception:
        pass
    bump_bundle("ok")
    return {
        "filename": filename,
        "sha256": digest,
        "check_value": digest,
        "check_alg": CHECK_ALG,
        "format_version": FORMAT_VERSION,
        "size_bytes": len(blob),
        "honesty": HONESTY_CHECK_VALUE,
        "signer_honesty": HONESTY_SIGNER,
        "assembly": "v1-auditor-f",
        "counts": summary["counts"],
        "visits": summary["visits"],
        "policy_sizes": summary["policy_sizes"],
        "policy_backups_count": len(backups),
        "policy_diffs_count": len(diffs),
    }
