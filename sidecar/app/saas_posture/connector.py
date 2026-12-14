"""Connector sync orchestration — inventory + cheap oauth/guest findings; content via queue."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from .. import config
from . import store, vault
from .errors import (
    GraphCertError,
    GraphDeltaExpiredError,
    GraphError,
    GraphScopeError,
    GraphThrottleError,
)
from .graph import GraphDriveItem, build_client
from .models import ConnectorStatus, Finding, InventoryItem


def _utcnow() -> datetime:
    return datetime.now(UTC)


def feature_enabled() -> bool:
    return bool(getattr(config, "FF_SAAS_POSTURE", False))


async def status_payload(tenant_id: str = "global") -> dict[str, Any]:
    tid = (tenant_id or "global").strip() or "global"
    enabled = feature_enabled()
    meta = vault.load_meta(tid)
    doc = await store.get_connector_doc(tid) or {}
    inv_n = await store.count_inventory(tid)
    find_n = await store.count_findings(tid, status="open")

    if not enabled:
        st = ConnectorStatus(
            state="not_configured",
            reason=None,
            tenant_id=tid,
            inventory_count=inv_n,
            findings_open=find_n,
            sim_mode=False,
        )
        d = st.to_dict()
        d["ff_saas_posture"] = False
        d["honesty_level"] = "WARN"
        d["detail"] = "FF_SAAS_POSTURE is false — SaaS Data Posture not_configured"
        return d

    state = str(doc.get("state") or ("consent_pending" if meta else "not_configured"))
    # Auto-surface cert_expiring if stored expiry is near
    cert_exp = doc.get("cert_expires_at")
    if state == "connected" and isinstance(cert_exp, datetime):
        if cert_exp.tzinfo is None:
            cert_exp = cert_exp.replace(tzinfo=UTC)
        if cert_exp - _utcnow() < timedelta(days=14):
            state = "degraded"
            doc = {**doc, "reason": "cert_expiring"}

    sim_mode = bool(doc.get("sim_mode", True if not meta else False))
    st = ConnectorStatus(
        state=state,  # type: ignore[arg-type]
        reason=doc.get("reason"),
        tenant_id=tid,
        entra_tenant_id=(meta or {}).get("entra_tenant_id") or doc.get("entra_tenant_id"),
        app_id=(meta or {}).get("app_id") or doc.get("app_id"),
        last_sync_at=doc.get("last_sync_at"),
        last_error=doc.get("last_error"),
        throttled_until=doc.get("throttled_until"),
        cert_expires_at=doc.get("cert_expires_at"),
        scopes_granted=list(doc.get("scopes_granted") or []),
        inventory_count=inv_n,
        findings_open=find_n,
        sim_mode=sim_mode,
    )
    d = st.to_dict()
    d["ff_saas_posture"] = True
    d["honesty_level"] = "OK" if state == "connected" else "WARN"
    d["cert_fingerprint16"] = (meta or {}).get("cert_fingerprint16")
    d["chaos"] = doc.get("chaos")
    d["graph_mode"] = doc.get("graph_mode") or ("sim" if sim_mode else "live")
    d["last_full_sweep_at"] = (
        doc.get("last_full_sweep_at").isoformat()
        if isinstance(doc.get("last_full_sweep_at"), datetime)
        else doc.get("last_full_sweep_at")
    )
    return d


async def configure(
    tenant_id: str,
    *,
    entra_tenant_id: str,
    app_id: str,
    cert_pem: bytes,
    key_pem: bytes,
    sim_mode: bool = False,
    cert_expires_at: datetime | None = None,
) -> dict[str, Any]:
    if not feature_enabled():
        return await status_payload(tenant_id)
    meta = vault.store_client_cert(
        tenant_id=tenant_id,
        app_id=app_id,
        entra_tenant_id=entra_tenant_id,
        cert_pem=cert_pem,
        key_pem=key_pem,
    )
    patch: dict[str, Any] = {
        "state": "consent_pending",
        "reason": None,
        "app_id": app_id,
        "entra_tenant_id": entra_tenant_id,
        "sim_mode": bool(sim_mode),
        "cert_fingerprint16": meta.get("cert_fingerprint16"),
        "chaos": None,
    }
    if cert_expires_at is not None:
        patch["cert_expires_at"] = cert_expires_at
    await store.upsert_connector(tenant_id, patch)
    return await status_payload(tenant_id)


async def enable_sim(tenant_id: str = "global") -> dict[str, Any]:
    """Lab path: no real Entra — mark consent_pending → connected on first sync."""
    if not feature_enabled():
        return await status_payload(tenant_id)
    await store.upsert_connector(
        tenant_id,
        {
            "state": "consent_pending",
            "sim_mode": True,
            "graph_mode": "sim",
            "app_id": "sim-app",
            "entra_tenant_id": "sim-entra",
            "scopes_granted": ["Sites.Read.All", "Files.Read.All", "Directory.Read.All"],
            "chaos": None,
            "reason": None,
            "last_error": None,
        },
    )
    return await status_payload(tenant_id)


async def enable_fixture(tenant_id: str = "global") -> dict[str, Any]:
    """Lab HTTP harness: Dev Proxy–compatible fixture file via HttpGraphClient (not live M365)."""
    if not feature_enabled():
        return await status_payload(tenant_id)
    await store.upsert_connector(
        tenant_id,
        {
            "state": "consent_pending",
            "sim_mode": False,
            "graph_mode": "fixture",
            "app_id": "fixture-app",
            "entra_tenant_id": "fixture-entra",
            "scopes_granted": ["Sites.Read.All", "Files.Read.All", "Directory.Read.All"],
            "chaos": None,
            "reason": None,
            "last_error": None,
        },
    )
    return await status_payload(tenant_id)


async def revoke_consent(tenant_id: str = "global") -> dict[str, Any]:
    """Operator revoke — clear vault + connector → not_configured / degraded path."""
    vault.clear_vault(tenant_id)
    await store.upsert_connector(
        tenant_id,
        {
            "state": "not_configured",
            "reason": "scope_missing",
            "sim_mode": False,
            "last_error": "consent revoked by operator",
            "scopes_granted": [],
            "chaos": None,
            "delta_token": None,
        },
    )
    return await status_payload(tenant_id)


async def inject_chaos(tenant_id: str, chaos: str | None) -> dict[str, Any]:
    """Lab-only: set chaos mode on connector (throttle|scope_missing|cert_expiring|…)."""
    allowed = {
        None,
        "",
        "throttle",
        "scope_missing",
        "cert_expiring",
        "delta_expired",
        "egress_blocked",
        "redis_down",
    }
    c = (chaos or "").strip().lower() or None
    if c not in allowed:
        raise ValueError(f"unknown chaos={chaos}")
    patch: dict[str, Any] = {"chaos": c}
    if c == "cert_expiring":
        patch["cert_expires_at"] = _utcnow() + timedelta(days=3)
        patch["state"] = "degraded"
        patch["reason"] = "cert_expiring"
    elif c == "throttle":
        patch["throttled_until"] = _utcnow() + timedelta(minutes=5)
        patch["state"] = "degraded"
        patch["reason"] = "throttled_until"
    elif c is None:
        patch["reason"] = None
        patch["throttled_until"] = None
    await store.upsert_connector(tenant_id, patch)
    return await status_payload(tenant_id)


def _share_ok(scope: str) -> bool:
    """P0 content candidates: anonymous or external only."""
    return scope in ("anonymous", "external")


async def _upsert_metadata_findings(tid: str, client: Any) -> list[dict[str, Any]]:
    """Cheap P0 findings: risky_oauth_app + stale_guest (no content download)."""
    created: list[dict[str, Any]] = []
    try:
        apps = await client.list_risky_oauth_apps()
    except Exception:
        apps = []
    for app in apps:
        if str(getattr(app, "risk", "")).lower() != "high":
            continue
        fid = f"spf_oauth_{app.app_id}"[:32]
        finding = Finding(
            finding_id=fid,
            tenant_id=tid,
            item_id=f"oauth:{app.app_id}",
            owner_upn=(app.owner_upn or "").lower() or None,
            share_scope="unknown",
            severity="high",
            signature_ids=["risky_oauth_app"],
            content_hash=None,
            title=f"Risky OAuth app: {app.display_name}",
            detail=(
                f"finding_kind=risky_oauth_app permissions={list(app.permissions)} "
                "(metadata-only; no Graph write / no revoke in P0)"
            ),
            evidence_mode="light",
        )
        # stash kind on serialized doc
        doc = await store.upsert_finding(finding)
        doc["finding_kind"] = "risky_oauth_app"
        await store.upsert_finding_raw(tid, fid, {"finding_kind": "risky_oauth_app"})
        created.append(doc)

    try:
        guests = await client.list_stale_guests(stale_days=90)
    except Exception:
        guests = []
    for g in guests:
        fid = "spf_guest_" + hashlib_short(g.upn)
        finding = Finding(
            finding_id=fid,
            tenant_id=tid,
            item_id=f"guest:{g.upn}",
            owner_upn=g.upn.lower(),
            share_scope="external",
            severity="medium",
            signature_ids=["stale_guest"],
            content_hash=None,
            title=f"Stale guest account: {g.display_name}",
            detail=(
                f"finding_kind=stale_guest stale_days={g.stale_days} "
                f"last_sign_in_days_ago={g.last_sign_in_days_ago} (metadata-only)"
            ),
            evidence_mode="light",
        )
        doc = await store.upsert_finding(finding)
        await store.upsert_finding_raw(tid, fid, {"finding_kind": "stale_guest"})
        doc["finding_kind"] = "stale_guest"
        created.append(doc)
    return created


def hashlib_short(s: str) -> str:
    import hashlib

    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:12]


async def run_inventory_sync(tenant_id: str = "global") -> dict[str, Any]:
    if not feature_enabled():
        return {"ok": False, "reason": "ff_off", "status": await status_payload(tenant_id)}

    tid = (tenant_id or "global").strip() or "global"
    doc = await store.get_connector_doc(tid) or {}
    graph_mode = str(doc.get("graph_mode") or getattr(config, "SAAS_POSTURE_GRAPH_MODE", "sim") or "sim").lower()
    sim_mode = bool(doc.get("sim_mode", True)) and graph_mode == "sim"
    chaos = doc.get("chaos")
    if chaos == "redis_down":
        # Connector still inventories; queue layer reports redis failure separately.
        pass
    material = None
    if graph_mode not in ("sim", "fixture", "proxy"):
        material = vault.load_client_material(tid)
    cert_exp = doc.get("cert_expires_at")
    client = build_client(
        sim_mode=sim_mode,
        material=material,
        chaos=str(chaos) if chaos and chaos != "redis_down" else None,
        cert_expires_at=cert_exp if isinstance(cert_exp, datetime) else None,
        graph_mode=graph_mode,
    )

    # Pre-check throttle window
    until = doc.get("throttled_until")
    if isinstance(until, datetime):
        u = until if until.tzinfo else until.replace(tzinfo=UTC)
        if u > _utcnow():
            await store.upsert_connector(
                tid, {"state": "degraded", "reason": "throttled_until"}
            )
            return {
                "ok": False,
                "reason": "throttled_until",
                "status": await status_payload(tid),
            }

    delta = doc.get("delta_token")
    try:
        result = await client.list_external_shares(delta_token=delta)
    except GraphThrottleError as exc:
        await store.upsert_connector(
            tid,
            {
                "state": "degraded",
                "reason": "throttled_until",
                "throttled_until": exc.until or (_utcnow() + timedelta(minutes=5)),
                "last_error": str(exc)[:200],
            },
        )
        return {"ok": False, "reason": "throttled_until", "status": await status_payload(tid)}
    except GraphScopeError as exc:
        await store.upsert_connector(
            tid,
            {"state": "degraded", "reason": "scope_missing", "last_error": str(exc)[:200]},
        )
        return {"ok": False, "reason": "scope_missing", "status": await status_payload(tid)}
    except GraphCertError as exc:
        await store.upsert_connector(
            tid,
            {"state": "degraded", "reason": "cert_expiring", "last_error": str(exc)[:200]},
        )
        return {"ok": False, "reason": "cert_expiring", "status": await status_payload(tid)}
    except GraphDeltaExpiredError as exc:
        await store.upsert_connector(
            tid,
            {
                "state": "degraded",
                "reason": "delta_token_expired_full_resync",
                "delta_token": None,
                "last_error": str(exc)[:200],
            },
        )
        return {
            "ok": False,
            "reason": "delta_token_expired_full_resync",
            "status": await status_payload(tid),
        }
    except GraphError as exc:
        await store.upsert_connector(
            tid,
            {"state": "degraded", "reason": exc.reason, "last_error": str(exc)[:200]},
        )
        return {"ok": False, "reason": exc.reason, "status": await status_payload(tid)}
    except NotImplementedError as exc:
        await store.upsert_connector(
            tid,
            {"state": "error", "reason": "egress_blocked", "last_error": str(exc)[:200]},
        )
        return {"ok": False, "reason": "egress_blocked", "status": await status_payload(tid)}
    except Exception as exc:  # noqa: BLE001
        await store.upsert_connector(
            tid,
            {"state": "degraded", "reason": "egress_blocked", "last_error": str(exc)[:200]},
        )
        return {"ok": False, "reason": "egress_blocked", "status": await status_payload(tid)}

    items: list[GraphDriveItem] = list(result.get("items") or [])
    upserted = 0
    scan_candidates: list[dict[str, Any]] = []
    for it in items:
        inv = InventoryItem(
            item_id=it.item_id,
            tenant_id=tid,
            drive_id=it.drive_id,
            item_path=it.path,
            name=it.name,
            owner_upn=(it.owner_upn or "").lower() or None,
            share_scope=it.share_scope,  # type: ignore[arg-type]
            size_bytes=int(it.size_bytes or 0),
            mime_type=it.mime_type,
            web_url=it.web_url,
        )
        await store.upsert_inventory(inv)
        upserted += 1
        if _share_ok(it.share_scope):
            scan_candidates.append(
                {
                    "item_id": it.item_id,
                    "drive_id": it.drive_id,
                    "name": it.name,
                    "owner_upn": inv.owner_upn,
                    "share_scope": it.share_scope,
                    "size_bytes": inv.size_bytes,
                    "mime_type": it.mime_type,
                    "web_url": it.web_url,
                    "finding_kind": "external_share_sensitive",
                    "graph_mode": graph_mode,
                    "_sim_content": it.content_bytes,
                }
            )

    meta_findings = await _upsert_metadata_findings(tid, client)

    await store.upsert_connector(
        tid,
        {
            "state": "connected",
            "reason": None,
            "last_sync_at": _utcnow(),
            "last_full_sweep_at": _utcnow(),
            "last_error": None,
            "delta_token": result.get("next_delta"),
            "sim_mode": graph_mode == "sim",
            "graph_mode": graph_mode,
            "scopes_granted": doc.get("scopes_granted")
            or ["Sites.Read.All", "Files.Read.All", "Directory.Read.All"],
            "throttled_until": None,
        },
    )
    return {
        "ok": True,
        "upserted": upserted,
        "scan_candidates": scan_candidates,
        "metadata_findings": meta_findings,
        "status": await status_payload(tid),
    }
