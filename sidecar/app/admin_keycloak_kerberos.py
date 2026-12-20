"""Kerberos / SPNEGO IdP keytab + Keycloak configure (W5-SSO slice a).

Management-plane only (``ROUTER_GROUPS`` control + DataPlaneGuard). Superadmin.
Gated by ``SWG_SSO_ENABLED`` (exactly ``1``). Never logs or returns keytab bytes.
Gateway keytab / ext_authz is step (b) — out of scope.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status

from . import config, database
from .admin_audit_chain import append_admin_audit_entry, guarded_admin_change
from .admin_keycloak_ldap import (
    SSO_OFF_DETAIL,
    USER_STORAGE_TYPE,
    _cfg_first,
    _list_user_storage_components,
    _master_token,
    _pick_ldap_component,
    _realm_internal_id,
    keycloak_unreachable,
    require_sso_on,
    sso_off,
)
from .auth import Identity, require_role
from .identity.kerberos_keytab import (
    KEYTAB_MAX_BYTES,
    assert_spn_matches_browser_host,
    check_keytab_custody,
    idp_keytab_path,
    meta_public_dict,
    oidc_browser_host,
    read_keytab_meta,
    shred_idp_keytab,
    validate_keytab_bytes,
    write_idp_keytab,
)
from .redis_call import redis_call_or_none

logger = logging.getLogger(__name__)

router = APIRouter()

KERBEROS_LAST_PROBE_REDIS_KEY = "swg:kerberos:last_probe"
KERBEROS_CONFIG_REDIS_KEY = "swg:kerberos:config_meta"

WINDOWS_LOGIN_HONESTY = (
    "Windows login (Kerberos/SPNEGO) is for console and company-app sign-in through Keycloak. "
    "It does not replace MFA. Web allow and block lists still apply to everyone until per-request "
    "gateway identity ships. Not a second password system."
)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _container_keytab_path() -> str:
    return (
        getattr(config, "SWG_KERBEROS_KEYTAB_CONTAINER_PATH", None) or "/opt/keycloak/conf/kerberos/idp.keytab"
    ).strip()


async def _store_kerberos_last_probe(*, ok: bool, detail: str | None, probe_id: str = "spnego_probe") -> dict[str, Any]:
    """Sole writer of Kerberos last_probe (PR-S3). LDAP/OIDC must never call this with ok=True."""
    payload = {
        "ok": bool(ok),
        "detail": detail,
        "tested_at": datetime.now(timezone.utc).isoformat(),
        "probe_id": probe_id,
    }
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            KERBEROS_LAST_PROBE_REDIS_KEY,
            json.dumps(payload),
        )
    return payload


async def _read_kerberos_last_probe() -> dict[str, Any] | None:
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, KERBEROS_LAST_PROBE_REDIS_KEY)
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


async def _store_kerberos_config_meta(payload: dict[str, Any]) -> dict[str, Any]:
    safe = {
        "configured": bool(payload.get("configured")),
        "server_principal": payload.get("server_principal"),
        "kerberos_realm": payload.get("kerberos_realm"),
        "keytab_path": payload.get("keytab_path"),
        "spnego_requirement": payload.get("spnego_requirement"),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            KERBEROS_CONFIG_REDIS_KEY,
            json.dumps(safe),
        )
    return safe


async def _read_kerberos_config_meta() -> dict[str, Any] | None:
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, KERBEROS_CONFIG_REDIS_KEY)
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


async def _publish_kerberos_health(*, ok: bool, detail: str | None) -> None:
    from .notifications.service import get_notification_service

    await get_notification_service().publish(
        "identity.kerberos_unhealthy",
        active=not ok,
        detail=detail or ("kerberos_ok" if ok else "kerberos_unhealthy"),
    )


def windows_login_status(
    *,
    sso_enabled: bool,
    keytab_present: bool,
    config_present: bool,
    last_probe: dict[str, Any] | None,
) -> str:
    """Failing-first overall badge. Never green without a successful spnego_probe."""
    if not sso_enabled:
        return "sso_off"
    if not keytab_present:
        return "not_working"
    if not config_present:
        return "not_working"
    if not isinstance(last_probe, dict) or last_probe.get("ok") is not True:
        return "not_working"
    if last_probe.get("probe_id") != "spnego_probe":
        return "not_working"
    return "working"


def keytab_custody_fault(*, keytab_present: bool, custody_ok: Any, custody_detail: Any) -> str | None:
    """Fault reason when a present keytab fails custody (wrong mode/group, world-readable), else None.

    Same rule as the Health "Windows login (Kerberos)" row: an exposed key is never ``working``,
    even when the last Negotiate probe succeeded. Unknown custody counts as a fault.
    """
    if not keytab_present or custody_ok is True:
        return None
    return str(custody_detail or "custody_not_checked")


def _status_payload(
    *,
    meta,
    last_probe: dict[str, Any] | None,
    config_meta: dict[str, Any] | None,
    detail: str | None = None,
) -> dict[str, Any]:
    sso_on = bool(config.SWG_SSO_ENABLED)
    config_present = bool(config_meta and config_meta.get("configured"))
    status_name = windows_login_status(
        sso_enabled=sso_on,
        keytab_present=bool(meta.present),
        config_present=config_present,
        last_probe=last_probe,
    )
    custody = check_keytab_custody() if sso_on else {"ok": None, "detail": "sso_off"}
    custody_fault = (
        keytab_custody_fault(
            keytab_present=bool(meta.present),
            custody_ok=custody.get("ok"),
            custody_detail=custody.get("detail"),
        )
        if sso_on
        else None
    )
    if custody_fault is not None:
        status_name = "not_working"
    out = {
        "sso_enabled": sso_on,
        "keytab_present": bool(meta.present),
        "keytab": meta_public_dict(meta),
        "present": bool(meta.present),
        "sha256": meta.sha256,
        "mode": meta.mode,
        "path_basename": meta.path_basename,
        "spn": meta.spn or (config_meta or {}).get("server_principal"),
        "kvno": meta.kvno,
        "uploaded_at": meta.uploaded_at,
        "custody": custody,
        "custody_ok": custody.get("ok"),
        "kerberos_config": config_meta,
        "last_probe": last_probe,
        "windows_login_status": status_name,
        "browser_host": oidc_browser_host(),
        "honesty": WINDOWS_LOGIN_HONESTY,
        "claims": {
            "replaces_sso": False,
            "replaces_mfa": False,
            "per_user_web_rules": False,
            "gateway_identity": False,
        },
        "everyone_web_until_b": True,
    }
    if detail:
        out["detail"] = detail
    elif not sso_on:
        out["detail"] = SSO_OFF_DETAIL
    elif custody_fault is not None:
        out["detail"] = f"keytab_custody_fault: {custody_fault}"
        out["custody_detail"] = custody_fault
    elif status_name == "not_working":
        if not meta.present:
            out["detail"] = "IdP keytab not uploaded"
        elif not config_present:
            out["detail"] = "Keycloak Kerberos/SPNEGO not configured"
        else:
            out["detail"] = "SPNEGO probe not verified — Windows login is not working until Negotiate succeeds"
    return out


@router.get("/admin/identity/kerberos")
async def kerberos_status(principal: Identity = Depends(require_role("superadmin"))):
    """Metadata-only Kerberos / Windows-login status (never returns keytab bytes)."""
    _ = principal
    meta = read_keytab_meta()
    last_probe = await _read_kerberos_last_probe()
    config_meta = await _read_kerberos_config_meta()
    if sso_off():
        return _status_payload(meta=meta, last_probe=last_probe, config_meta=config_meta, detail=SSO_OFF_DETAIL)
    return _status_payload(meta=meta, last_probe=last_probe, config_meta=config_meta)


async def _ingest_keytab(
    *,
    request: Request,
    principal: Identity,
    file: UploadFile,
    spn: str,
    action: str,
) -> dict[str, Any]:
    require_sso_on()
    spn_clean = (spn or "").strip()
    if not spn_clean:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="spn is required (HTTP/<keycloak-browser-host>@REALM)")
    try:
        assert_spn_matches_browser_host(spn_clean)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # Content-type gate before reading past the size cap (multipart part type).
    ctype = (getattr(file, "content_type", None) or "").split(";")[0].strip().lower()
    if ctype != "application/octet-stream":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="keytab upload requires Content-Type application/octet-stream",
        )

    raw = await file.read(KEYTAB_MAX_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty upload")
    if len(raw) > KEYTAB_MAX_BYTES:
        raise HTTPException(
            status_code=getattr(status, "HTTP_413_CONTENT_TOO_LARGE", status.HTTP_413_REQUEST_ENTITY_TOO_LARGE),
            detail=f"Upload exceeds keytab size cap ({KEYTAB_MAX_BYTES} bytes)",
        )
    try:
        validate_keytab_bytes(raw)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    digest = __import__("hashlib").sha256(raw).hexdigest()
    filename = (file.filename or "idp.keytab").strip() or "idp.keytab"

    async def perform() -> dict[str, Any]:
        meta = write_idp_keytab(raw, spn=spn_clean)
        # New keytab invalidates prior SPNEGO proof.
        probe = await _store_kerberos_last_probe(ok=False, detail="keytab_replaced_probe_required")
        try:
            await _publish_kerberos_health(ok=False, detail="keytab_replaced_probe_required")
        except Exception:
            logger.warning("kerberos unhealthy notification publish failed", exc_info=True)
        return {"meta": meta, "probe": probe}

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action=action,
        started_details={
            "filename_len": len(filename),
            "sha256": digest,
            "spn": spn_clean,
            "bytes": len(raw),
        },
        perform=perform,
        completed_details=lambda r: {
            "sha256": r["meta"].sha256,
            "spn": r["meta"].spn,
            "mode": r["meta"].mode,
            "parse_ok": r["meta"].parse_ok,
            "success": True,
        },
    )
    meta = out["meta"]
    last_probe = out["probe"]
    config_meta = await _read_kerberos_config_meta()
    payload = _status_payload(meta=meta, last_probe=last_probe, config_meta=config_meta)
    payload["status"] = "uploaded" if action.endswith("uploaded") else "rotated"
    return payload


@router.post("/admin/identity/kerberos/keytab")
async def kerberos_keytab_upload(
    request: Request,
    keytab: UploadFile = File(...),
    spn: str = Form(...),
    principal: Identity = Depends(require_role("superadmin")),
):
    """Upload IdP keytab (multipart field ``keytab``). Superadmin + SSO on only."""
    return await _ingest_keytab(
        request=request,
        principal=principal,
        file=keytab,
        spn=spn,
        action="identity.kerberos_keytab_uploaded",
    )


@router.post("/admin/identity/kerberos/rotate")
async def kerberos_keytab_rotate(
    request: Request,
    keytab: UploadFile = File(...),
    spn: str = Form(...),
    principal: Identity = Depends(require_role("superadmin")),
):
    """Replace IdP keytab atomically (same custody rules as upload)."""
    return await _ingest_keytab(
        request=request,
        principal=principal,
        file=keytab,
        spn=spn,
        action="identity.kerberos_keytab_rotated",
    )


@router.delete("/admin/identity/kerberos/keytab")
async def kerberos_keytab_delete(
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Shred IdP keytab and clear Kerberos proof (password OIDC path remains if LDAP configured)."""
    require_sso_on()
    meta_before = read_keytab_meta()

    async def perform() -> dict[str, Any]:
        shred_idp_keytab()
        await _store_kerberos_config_meta({"configured": False})
        probe = await _store_kerberos_last_probe(ok=False, detail="keytab_deleted")
        try:
            await _publish_kerberos_health(ok=False, detail="keytab_deleted")
        except Exception:
            logger.warning("kerberos unhealthy notification publish failed", exc_info=True)
        # Best-effort: disable SPNEGO in Keycloak when reachable.
        try:
            await _disable_spnego_in_keycloak()
        except Exception:
            logger.warning("Keycloak SPNEGO disable after keytab delete failed", exc_info=True)
        return {"probe": probe}

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="identity.kerberos_keytab_deleted",
        started_details={"sha256": meta_before.sha256, "spn": meta_before.spn, "was_present": meta_before.present},
        perform=perform,
        completed_details=lambda _r: {"success": True, "present": False},
    )
    meta = read_keytab_meta()
    last_probe = await _read_kerberos_last_probe()
    config_meta = await _read_kerberos_config_meta()
    return _status_payload(meta=meta, last_probe=last_probe, config_meta=config_meta)


async def _disable_spnego_in_keycloak() -> None:
    async with httpx.AsyncClient() as client:
        token = await _master_token(client)
        await _set_spnego_requirement(client, token, requirement="DISABLED")


async def _set_spnego_requirement(client: httpx.AsyncClient, token: str, *, requirement: str) -> str:
    """Ensure browser-flow ``auth-spnego`` execution has the given requirement."""
    base = f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}"
    try:
        er = await client.get(
            f"{base}/authentication/flows/browser/executions",
            headers={"Authorization": f"Bearer {token}"},
            timeout=20.0,
        )
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if er.status_code >= 400:
        logger.warning("Keycloak list browser executions failed: %s", er.status_code)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Keycloak browser flow lookup failed")
    executions = er.json() if isinstance(er.json(), list) else []
    # Keycloak 25 names the authenticator in providerId (there is no "authenticator" key here).
    spnego = next((e for e in executions if e.get("providerId") == "auth-spnego"), None)
    if not spnego or not spnego.get("id"):
        if requirement == "DISABLED":
            return requirement  # nothing to switch off
        # The stock browser flow always has the Kerberos step; Keycloak refuses to add steps to a
        # built-in flow, so there is nothing safe to add here.
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Kerberos step not found in Keycloak's browser login flow",
        )
    # The only requirement update in Keycloak 25 is PUT on the flow's executions collection. Send the
    # step exactly as listed with only the requirement changed: a body without priority is read as
    # priority 0 and moves Kerberos ahead of the Cookie step (seen live on lab1, W5 sitting).
    body = {**spnego, "requirement": requirement}
    try:
        ur = await client.put(
            f"{base}/authentication/flows/browser/executions",
            json=body,
            headers={"Authorization": f"Bearer {token}"},
            timeout=20.0,
        )
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if ur.status_code >= 400:
        logger.warning("Keycloak set auth-spnego requirement failed: %s %s", ur.status_code, ur.text[:300])
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Keycloak rejected auth-spnego update")
    return requirement


async def _apply_ldap_kerberos_config(
    client: httpx.AsyncClient,
    token: str,
    *,
    server_principal: str,
    kerberos_realm: str,
) -> dict[str, Any]:
    comps = await _list_user_storage_components(client, token)
    ldap = _pick_ldap_component(comps)
    if not ldap or not ldap.get("id"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="LDAP user federation must be configured before enabling Windows login (Kerberos)",
        )
    parent_id = ldap.get("parentId") or await _realm_internal_id(client, token)
    cfg = dict(ldap.get("config") or {})
    # Preserve existing list-shaped values; overlay Kerberos fields (Keycloak 25 wire names).
    def _set(key: str, value: str) -> None:
        cfg[key] = [value]

    _set("allowKerberosAuthentication", "true")
    _set("serverPrincipal", server_principal)
    _set("keyTab", _container_keytab_path())
    _set("kerberosRealm", kerberos_realm)
    # Keycloak 25 stores krbPrincipalAttribute=krb5PrincipalName on create (no vendor set); Active
    # Directory has no such attribute, so no AD user was ever found after a good ticket. Use
    # userPrincipalName: Keycloak then matches the whole ticket principal user@REALM, and AD keeps UPNs
    # unique across the forest, so a user of a trusted domain cannot land on a same-named user here.
    # A blank attribute is NOT used: Keycloak then matches the name part only and never checks the
    # realm. Users whose UPN suffix differs from the AD realm fall back to the password sign-in.
    # An attribute the operator set on purpose is kept; only the generic default or nothing is replaced.
    current = (cfg.get("krbPrincipalAttribute") or [""])[0].strip()
    if current in ("", "krb5PrincipalName"):
        _set("krbPrincipalAttribute", "userPrincipalName")
    _set("debug", "false")
    body: dict[str, Any] = {
        "id": ldap["id"],
        "name": ldap.get("name") or config.KEYCLOAK_LDAP_COMPONENT_NAME,
        "providerId": "ldap",
        "providerType": USER_STORAGE_TYPE,
        "parentId": parent_id,
        "config": cfg,
    }
    try:
        r = await client.put(
            f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/components/{ldap['id']}",
            json=body,
            headers={"Authorization": f"Bearer {token}"},
            timeout=30.0,
        )
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if r.status_code >= 400:
        logger.warning("Keycloak Kerberos LDAP update failed: %s %s", r.status_code, r.text[:400])
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Keycloak rejected Kerberos configuration")
    return {
        "component_id": ldap["id"],
        "server_principal": server_principal,
        "kerberos_realm": kerberos_realm,
        "keytab_path": _container_keytab_path(),
    }


@router.post("/admin/identity/kerberos/configure")
async def kerberos_configure(
    request: Request,
    body: dict[str, Any],
    principal: Identity = Depends(require_role("superadmin")),
):
    """Enable LDAP Kerberos + browser ``auth-spnego`` ALTERNATIVE (password fallback remains)."""
    require_sso_on()
    spn = str(body.get("spn") or body.get("server_principal") or "").strip()
    realm = str(body.get("kerberos_realm") or body.get("realm") or "").strip().upper()
    if not spn or not realm:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="spn and kerberos_realm are required")
    try:
        assert_spn_matches_browser_host(spn)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    meta = read_keytab_meta()
    if not meta.present:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Upload the IdP keytab before configuring SPNEGO")

    async def perform() -> dict[str, Any]:
        async with httpx.AsyncClient() as client:
            token = await _master_token(client)
            applied = await _apply_ldap_kerberos_config(
                client, token, server_principal=spn, kerberos_realm=realm
            )
            requirement = await _set_spnego_requirement(client, token, requirement="ALTERNATIVE")
        config_meta = await _store_kerberos_config_meta(
            {
                "configured": True,
                "server_principal": spn,
                "kerberos_realm": realm,
                "keytab_path": _container_keytab_path(),
                "spnego_requirement": requirement,
            }
        )
        # Configure alone never greens Windows login.
        probe = await _store_kerberos_last_probe(ok=False, detail="configured_probe_required")
        try:
            await _publish_kerberos_health(ok=False, detail="configured_probe_required")
        except Exception:
            logger.warning("kerberos unhealthy notification publish failed", exc_info=True)
        return {
            "applied": applied,
            "spnego_requirement": requirement,
            "password_fallback": True,
            "config_meta": config_meta,
            "probe": probe,
        }

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="identity.kerberos_configured",
        started_details={"spn": spn, "kerberos_realm": realm},
        perform=perform,
        completed_details=lambda r: {
            "spn": spn,
            "spnego_requirement": r["spnego_requirement"],
            "password_fallback": True,
            "success": True,
        },
    )
    return {
        "status": "configured",
        "spn": spn,
        "kerberos_realm": realm,
        "spnego_requirement": out["spnego_requirement"],
        "password_fallback": True,
        "keytab_path": _container_keytab_path(),
        "windows_login_status": windows_login_status(
            sso_enabled=True,
            keytab_present=True,
            config_present=True,
            last_probe=out["probe"],
        ),
        "honesty": WINDOWS_LOGIN_HONESTY,
    }


def _spnego_probe_redirect_uri() -> str | None:
    """Registered admin-ui callback (realm import via keycloak_configure_ai_swg)."""
    origin = (getattr(config, "ADMIN_UI_ORIGIN", None) or "").strip().rstrip("/")
    if not origin:
        return None
    return f"{origin}/callback"


# GSS-API mechanism OIDs as DER TLVs (tag 06, length, value).
_GSS_KRB5_OID_TLV = bytes.fromhex("06092a864886f712010202")  # 1.2.840.113554.1.2.2 Kerberos V5
_GSS_SPNEGO_OID_TLV = bytes.fromhex("06062b0601050502")  # 1.3.6.1.5.5.2 SPNEGO


def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    else:
        octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + length + body


def _gss_initial_token_oid(raw: bytes) -> bytes | None:
    """Mechanism OID TLV of a GSS-API InitialContextToken (``[APPLICATION 0]``), else None.

    Only reads the framing: the outer length must cover the whole token exactly.
    """
    if len(raw) < 4 or raw[0] != 0x60:
        return None
    first, pos = raw[1], 2
    if first & 0x80:
        n = first & 0x7F
        if not 1 <= n <= 4 or len(raw) < pos + n:
            return None
        length = int.from_bytes(raw[pos : pos + n], "big")
        pos += n
    else:
        length = first
    if pos + length != len(raw) or len(raw) < pos + 2 or raw[pos] != 0x06 or raw[pos + 1] & 0x80:
        return None
    end = pos + 2 + raw[pos + 1]
    return raw[pos:end] if end <= len(raw) else None


def _negotiate_token_for_keycloak(token: str) -> tuple[str | None, str | None]:
    """Return ``(token_to_send, refusal_detail)`` for a base64 Negotiate token.

    Keycloak's SPNEGO authenticator needs SPNEGO (RFC 4178), the form browsers send. A bare Kerberos
    GSS token (what a Kerberos-only client library produces) made it throw (live, lab1), which the
    probe then read as ``login_form``. Such a token is wrapped in a NegTokenInit that offers Kerberos
    and carries the token unchanged; Keycloak still checks the ticket. NTLM cannot be accepted and
    means the PC did not use Kerberos. Everything else is sent as given and Keycloak decides.
    """
    try:
        raw = base64.b64decode("".join(token.split()), validate=True)
    except (binascii.Error, ValueError):
        return token, None
    if raw.startswith(b"NTLMSSP\x00"):
        return None, "ntlm_not_kerberos"
    if _gss_initial_token_oid(raw) == _GSS_KRB5_OID_TLV:
        mech_types = _der_tlv(0xA0, _der_tlv(0x30, _GSS_KRB5_OID_TLV))
        mech_token = _der_tlv(0xA2, _der_tlv(0x04, raw))
        neg_token_init = _der_tlv(0xA0, _der_tlv(0x30, mech_types + mech_token))
        return base64.b64encode(_der_tlv(0x60, _GSS_SPNEGO_OID_TLV + neg_token_init)).decode("ascii"), None
    return token, None


async def _run_spnego_probe_against_keycloak(*, authorization: str, **_kwargs: Any) -> dict[str, Any]:
    """Prove Keycloak authenticated a user through Kerberos (OIDC auth code redirect).

    GET ``/realms/{realm}/protocol/openid-connect/auth`` with ``response_type=code``,
    client_id ``admin-ui`` (``OIDC_CLIENT_ID``), redirect_uri ``{ADMIN_UI_ORIGIN}/callback``,
    fresh state/nonce, no cookies, ``follow_redirects=False``, and the Negotiate header.

    ``ok=true`` only when the answer is 302/303 whose Location starts with that exact
    redirect_uri, carries ``code=``, carries the same state, and carries no ``error=``.
    Never logs or stores the authorization code or the Negotiate token.
    """
    import secrets
    from urllib.parse import parse_qs, urlparse

    auth = (authorization or "").strip()
    if not auth.lower().startswith("negotiate "):
        return {"ok": False, "detail": "negotiate_required"}
    token = auth.split(" ", 1)[1].strip()
    if not token:
        return {"ok": False, "detail": "negotiate_required"}
    # Refuse obvious non-Negotiate material.
    if token.lower() in {"password-not-negotiate", "password", "bearer"}:
        return {"ok": False, "detail": "negotiate_required"}
    token, refusal = _negotiate_token_for_keycloak(token)
    if refusal or not token:
        return {"ok": False, "detail": refusal or "negotiate_required"}

    client_id = (config.OIDC_CLIENT_ID or "admin-ui").strip() or "admin-ui"
    redirect_uri = _spnego_probe_redirect_uri()
    if not redirect_uri:
        return {"ok": False, "detail": "admin_ui_origin_missing"}

    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    probe_url = (
        f"{config.KEYCLOAK_ADMIN_URL.rstrip('/')}/realms/{config.KEYCLOAK_REALM}"
        f"/protocol/openid-connect/auth"
    )
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid",
        "state": state,
        "nonce": nonce,
    }
    # Do not put the Negotiate token in logs; only record outcome detail names.
    try:
        async with httpx.AsyncClient(follow_redirects=False) as client:
            r = await client.get(
                probe_url,
                params=params,
                headers={
                    "Authorization": f"Negotiate {token}",
                    # Fresh client: no Cookie jar. Never log the token.
                },
                timeout=15.0,
            )
    except httpx.TransportError as exc:
        logger.warning("SPNEGO probe transport failure: %s", type(exc).__name__)
        return {"ok": False, "detail": "keycloak_unreachable"}

    www = (r.headers.get("www-authenticate") or "").lower()
    if r.status_code == 200:
        # Login form / password fallback — Kerberos did not complete.
        return {"ok": False, "detail": "login_form"}
    if r.status_code in (401, 403) and "negotiate" in www:
        return {"ok": False, "detail": "ticket_refused"}
    if r.status_code not in (302, 303):
        return {"ok": False, "detail": f"probe_http_{r.status_code}"}

    location = (r.headers.get("location") or "").strip()
    if not location:
        return {"ok": False, "detail": "missing_location"}
    # Exact callback, not a prefix: "<origin>/callbackX" or "<origin>/callback.evil" must not pass.
    parsed = urlparse(location)
    want = urlparse(redirect_uri)
    if (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path) != (
        want.scheme.lower(),
        want.netloc.lower(),
        want.path,
    ) or parsed.fragment:
        return {"ok": False, "detail": "redirect_uri_mismatch"}

    # Parse query from Location without logging code/token values.
    q = parse_qs(parsed.query, keep_blank_values=True)
    if "error" in q and q.get("error"):
        return {"ok": False, "detail": "redirect_error"}
    loc_state = (q.get("state") or [None])[0]
    if not loc_state:
        return {"ok": False, "detail": "missing_state"}
    if loc_state != state:
        return {"ok": False, "detail": "state_mismatch"}
    code_vals = q.get("code") or []
    if not code_vals or not (code_vals[0] or "").strip():
        return {"ok": False, "detail": "missing_code"}
    # Success: Keycloak authenticated a user through Kerberos. Drop code immediately.
    return {"ok": True, "detail": "spnego_ok"}


def _extract_negotiate(request: Request, body: dict[str, Any] | None) -> str:
    """Sole accepted Negotiate sources: Authorization: Negotiate … or body.negotiate token."""
    header = (request.headers.get("authorization") or "").strip()
    if header.lower().startswith("negotiate "):
        return header
    # Dedicated header used by some reverse proxies / test clients.
    xneg = (request.headers.get("x-swg-negotiate") or "").strip()
    if xneg:
        return f"Negotiate {xneg}"
    body = body or {}
    # Do not accept Bearer / password fields as Negotiate.
    if body.get("password") or body.get("access_token") or body.get("oidc"):
        return ""
    token = str(body.get("negotiate") or body.get("authorization") or "").strip()
    if not token:
        return ""
    if token.lower().startswith("negotiate "):
        return token
    if token.lower().startswith("bearer "):
        return ""
    return f"Negotiate {token}"


@router.post("/admin/identity/kerberos/spnego-probe")
async def kerberos_spnego_probe(
    request: Request,
    body: dict[str, Any] | None = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Sole writer allowed to set ``swg:kerberos:last_probe.ok=true`` after real Negotiate.

    Plain result: ``ok``, ``detail``, ``windows_login_status``. Never greens from LDAP/OIDC alone.
    """
    _ = principal
    require_sso_on()
    meta = read_keytab_meta()
    config_meta = await _read_kerberos_config_meta()
    if not meta.present:
        probe = await _store_kerberos_last_probe(ok=False, detail="keytab_missing")
        try:
            await _publish_kerberos_health(ok=False, detail="keytab_missing")
        except Exception:
            pass
        return {
            "ok": False,
            "detail": "keytab_missing",
            "last_probe": probe,
            "windows_login_status": "not_working",
            "honesty": WINDOWS_LOGIN_HONESTY,
        }

    negotiate = _extract_negotiate(request, body if isinstance(body, dict) else {})
    result = await _run_spnego_probe_against_keycloak(authorization=negotiate)
    ok = bool(result.get("ok"))
    detail = str(result.get("detail") or ("spnego_ok" if ok else "not_verified"))
    probe = await _store_kerberos_last_probe(ok=ok, detail=detail, probe_id="spnego_probe")
    try:
        await _publish_kerberos_health(ok=ok, detail=detail)
    except Exception:
        logger.warning("kerberos probe notification publish failed", exc_info=True)
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="identity.kerberos_spnego_probed",
        details={"ok": ok, "detail": detail, "probe_id": "spnego_probe"},
    )
    status_name = windows_login_status(
        sso_enabled=True,
        keytab_present=True,
        config_present=bool(config_meta and config_meta.get("configured")),
        last_probe=probe,
    )
    custody_fault = keytab_custody_fault(
        keytab_present=True, custody_ok=meta.custody_ok, custody_detail=meta.custody_detail
    )
    if custody_fault is not None:
        status_name = "not_working"
    return {
        "ok": ok,
        "detail": detail,
        "last_probe": probe,
        "windows_login_status": status_name,
        "custody_ok": custody_fault is None,
        "custody_detail": custody_fault,
        "honesty": WINDOWS_LOGIN_HONESTY,
        "probe_id": "spnego_probe",
    }
