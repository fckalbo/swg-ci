"""
LDAP / AD user federation via Keycloak Admin REST API.

Note: Principal resolution for admin routes remains in ``admin_identity.py``; this module
only adds **identity federation configuration** endpoints under ``/admin/identity/ldap``.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, status

from . import config, database
from .async_runtime import run_blocking
from .ldap_connect import LDAP_TLS_UNVERIFIED, LDAP_TLS_UNVERIFIED_DETAIL, LdapTlsUnverified, ldap_server, open_ldap
from .admin_audit_chain import append_admin_audit_entry
from .auth import Identity, require_role
from .models import LdapFederationRequest, LdapLoginSmokeRequest, LdapTestRequest
from .notifications.types import LDAP_LAST_TEST_REDIS_KEY
from .redis_call import redis_call_or_none

logger = logging.getLogger(__name__)

router = APIRouter()

USER_STORAGE_TYPE = "org.keycloak.storage.UserStorageProvider"
_LDAP_BIND_KEY_PREFIX = "swg:ldap:bind_credential:"
LDAP_LAST_LOGIN_SMOKE_REDIS_KEY = "swg:ldap:last_login_smoke"

# Buyer honesty: directory federation ≠ replacing enterprise SSO/MFA or putting a CRM on-box.
DIRECTORY_IDENTITY_HONESTY = (
    "Directory federation for Admin/console login awareness via Keycloak LDAP/AD. "
    "Does not replace enterprise SSO or MFA. Not a CRM. Not an identity provider for the whole estate. "
    "Lab may use plaintext ldap:// — production deploy docs require LDAPS or StartTLS."
)

LOGIN_SMOKE_HONESTY = (
    "Directory login smoke is a Keycloak password-grant check for one LDAP-backed user. "
    "Does not replace enterprise SSO or MFA. Not a CRM. Success proves federation login path only — "
    "not estate-wide protection."
)

# F-168 upgrade: SSO was on before the directory client existed; restart once so keycloak-init
# creates ai-swg-directory and secrets/sidecar.env carries KEYCLOAK_DIRECTORY_CLIENT_SECRET.
DIRECTORY_UPGRADE_DETAIL = "Directory settings need SSO to restart once"


def _directory_client_id() -> str:
    """Scoped Keycloak client for directory federation (not the master admin)."""
    return (os.getenv("KEYCLOAK_DIRECTORY_CLIENT_ID") or "ai-swg-directory").strip() or "ai-swg-directory"


def _directory_client_secret() -> str:
    """Client secret from secrets/sidecar.env (minted by stack-prepare / stackenv)."""
    return (os.getenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET") or "").strip()


def _ldap_bind_redis_key() -> str:
    return f"{_LDAP_BIND_KEY_PREFIX}{config.KEYCLOAK_REALM}"


async def _cache_ldap_bind_password(password: str) -> None:
    """Persist LDAP bind password for directory computer queries (Keycloak masks it on read)."""
    pw = (password or "").strip()
    if not pw:
        return
    if database.redis_client is None:
        logger.warning("LDAP bind password not cached: Redis unavailable")
        return
    try:
        from .redis_call import redis_call

        await redis_call(database.redis_client.set, _ldap_bind_redis_key(), pw)
    except Exception:
        logger.warning("LDAP bind password cache write failed", exc_info=True)


async def _store_ldap_last_test(*, ok: bool, detail: str | None) -> dict[str, Any]:
    """Persist LDAP GET last_test (source of truth for identity.ldap_unreachable)."""
    payload = {
        "ok": bool(ok),
        "detail": detail,
        "tested_at": datetime.now(timezone.utc).isoformat(),
    }
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            LDAP_LAST_TEST_REDIS_KEY,
            json.dumps(payload),
        )
    return payload


async def _read_ldap_last_test() -> dict[str, Any] | None:
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, LDAP_LAST_TEST_REDIS_KEY)
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


async def _store_ldap_last_login_smoke(payload: dict[str, Any]) -> dict[str, Any]:
    """Persist last directory login-smoke result (never stores password)."""
    safe = {
        "ok": bool(payload.get("ok")),
        "status": str(payload.get("status") or ("ok" if payload.get("ok") else "failed")),
        "detail": payload.get("detail"),
        "username": payload.get("username"),
        "tested_at": datetime.now(timezone.utc).isoformat(),
    }
    if database.redis_client is not None:
        await redis_call_or_none(
            database.redis_client.set,
            LDAP_LAST_LOGIN_SMOKE_REDIS_KEY,
            json.dumps(safe),
        )
    return safe


async def _read_ldap_last_login_smoke() -> dict[str, Any] | None:
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, LDAP_LAST_LOGIN_SMOKE_REDIS_KEY)
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _tls_honesty_from_connection(*, connection_url: str | None, use_start_tls: bool) -> dict[str, Any]:
    url = (connection_url or "").strip().lower()
    if url.startswith("ldaps://"):
        scheme = "ldaps"
        lab_plaintext = False
    elif url.startswith("ldap://"):
        scheme = "ldap"
        lab_plaintext = not bool(use_start_tls)
    else:
        scheme = "unknown"
        lab_plaintext = False
    return {
        "scheme": scheme,
        "use_start_tls": bool(use_start_tls),
        "lab_plaintext": lab_plaintext,
        "honesty": (
            "Lab may use plaintext ldap:// — production deploy docs require LDAPS or StartTLS. "
            "See docs/deploy/directory-ldap-ldaps.md."
        ),
    }


async def _publish_ldap_reachability(*, ok: bool, detail: str | None) -> None:
    from .notifications.service import get_notification_service

    await get_notification_service().publish(
        "identity.ldap_unreachable",
        active=not ok,
        detail=detail or ("ldap_ok" if ok else "ldap_unreachable"),
    )


async def _resolve_ldap_bind_password(cfg: dict[str, Any]) -> str:
    """Return LDAP bind password from Redis cache, env fallback, or Keycloak component config."""
    if config.LDAP_DIRECTORY_BIND_PASSWORD:
        return config.LDAP_DIRECTORY_BIND_PASSWORD
    if database.redis_client is not None:
        try:
            from .redis_call import redis_call, redis_call_or_none

            cached = await redis_call_or_none(database.redis_client.get, _ldap_bind_redis_key())
            if cached:
                return str(cached)
        except Exception:
            logger.info("LDAP bind password Redis read failed", exc_info=True)
    bind_pw = _cfg_first(cfg, "bindCredential")
    if bind_pw and set(bind_pw) <= {"*"} is False and not bind_pw.startswith("***"):
        return bind_pw
    return ""


def _tenant(principal: Identity) -> str:
    """Normalize the JWT tenant id for audit entries (defaults to ``global``)."""
    return (principal.tenant_id or "global").strip() or "global"


def _kc_configured() -> bool:
    """Return whether Keycloak URL and the scoped directory client secret are set (F-168)."""
    return bool(config.KEYCLOAK_ADMIN_URL and _directory_client_secret())


# W2-PF6: with single sign-on off (config.SWG_SSO_ENABLED, the one reader: parse_sso_enabled) no
# Keycloak container exists by design; no route contacts it. With SSO on and Keycloak not answering,
# routes answer 503 with a plain message, never a 500.
SSO_OFF_DETAIL = (
    "Single sign-on is off on this appliance (SWG_SSO_ENABLED is not 1), so Keycloak, "
    "which holds the directory connection, is not running."
)
KEYCLOAK_UNREACHABLE_DETAIL = (
    "Single sign-on is on but Keycloak is not answering. Check that the keycloak container is running, "
    "then try again."
)


class KeycloakUnreachable(HTTPException):
    """503: SSO is on but Keycloak could not be reached (name resolution, refused, timed out)."""

    def __init__(self) -> None:
        super().__init__(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=KEYCLOAK_UNREACHABLE_DETAIL)


def sso_off() -> bool:
    """True unless the host single sign-on switch is on (then Keycloak is not started)."""
    return not config.SWG_SSO_ENABLED


def require_sso_on() -> None:
    """409 with a plain message when SSO is off: the action needs Keycloak."""
    if sso_off():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=SSO_OFF_DETAIL)


def keycloak_unreachable(exc: BaseException) -> KeycloakUnreachable:
    """Log a transport failure to Keycloak (type only) and return the 503 to raise."""
    logger.warning("Keycloak unreachable: %s", type(exc).__name__)
    return KeycloakUnreachable()


def _cfg_first(cfg: dict[str, Any], key: str) -> str:
    """Read the first value for a Keycloak component config key (list or scalar)."""
    v = cfg.get(key)
    if isinstance(v, list) and v:
        return str(v[0])
    if v is None:
        return ""
    return str(v)


def _last_sync_iso_from_component(comp: dict[str, Any] | None) -> str | None:
    """Parse Keycloak LDAP component ``lastSync`` config into ISO-8601 UTC string."""
    if not comp:
        return None
    cfg = comp.get("config") or {}
    if not isinstance(cfg, dict):
        return None
    raw = _cfg_first(cfg, "lastSync")
    if not raw:
        return None
    try:
        n = int(raw)
    except ValueError:
        return None
    # Keycloak often stores epoch millis as a long string.
    if n > 10_000_000_000:
        ts = n / 1000.0
    else:
        ts = float(n)
    return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _last_sync_ok_from_test(last_test: dict[str, Any] | None) -> bool | None:
    """Map persisted LDAP last_test to lastSyncOk for Admin badge honesty."""
    if not isinstance(last_test, dict) or "ok" not in last_test:
        return None
    return bool(last_test.get("ok"))


def _enrich_ldap_honesty(
    out: dict[str, Any],
    *,
    keycloak_admin_ok: bool,
    last_sync: str | None = None,
    last_test: dict[str, Any] | None = None,
    last_login_smoke: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Attach PR19/PR19b honesty fields used by Admin badge + CLI verify."""
    out["honesty"] = DIRECTORY_IDENTITY_HONESTY
    out["keycloakAdminOk"] = bool(keycloak_admin_ok)
    out["last_sync"] = last_sync
    out["lastSyncOk"] = _last_sync_ok_from_test(last_test)
    out["last_test"] = last_test
    out["last_login_smoke"] = last_login_smoke
    out["login_smoke_honesty"] = LOGIN_SMOKE_HONESTY
    out["tls"] = _tls_honesty_from_connection(
        connection_url=out.get("connection_url"),
        use_start_tls=bool(out.get("use_start_tls")),
    )
    out["claims"] = {
        "replaces_sso": False,
        "replaces_mfa": False,
        "crm": False,
        "estate_idp": False,
    }
    return out


async def _master_token(client: httpx.AsyncClient) -> str:
    """Obtain a realm access token via the scoped directory client (client_credentials, F-168).

    Every Keycloak admin call starts here: 409 when SSO is off (nothing is sent), 503 when Keycloak
    cannot be reached. The master admin password is never used from the sidecar.
    """
    require_sso_on()
    secret = _directory_client_secret()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=DIRECTORY_UPGRADE_DETAIL,
        )
    realm = (config.KEYCLOAK_REALM or "ai-swg").strip() or "ai-swg"
    url = f"{config.KEYCLOAK_ADMIN_URL}/realms/{realm}/protocol/openid-connect/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": _directory_client_id(),
        "client_secret": secret,
    }
    try:
        r = await client.post(url, data=data, timeout=20.0)
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if r.status_code >= 400:
        logger.warning("Keycloak directory client token failed: %s %s", r.status_code, r.text[:300])
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Keycloak directory client authentication failed",
        )
    return str(r.json().get("access_token") or "")


async def _realm_internal_id(client: httpx.AsyncClient, token: str) -> str:
    """Resolve the configured realm's internal UUID for component parentId."""
    try:
        r = await client.get(
            f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=20.0,
        )
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if r.status_code == 404:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Keycloak realm not found")
    if r.status_code >= 400:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Keycloak realm lookup failed")
    return str(r.json().get("id") or "")


async def _list_user_storage_components(client: httpx.AsyncClient, token: str) -> list[dict[str, Any]]:
    """List UserStorageProvider components in the configured realm."""
    try:
        r = await client.get(
            f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/components",
            params={"type": USER_STORAGE_TYPE},
            headers={"Authorization": f"Bearer {token}"},
            timeout=20.0,
        )
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if r.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"Keycloak realm '{config.KEYCLOAK_REALM}' not found. "
                "Run: KEYCLOAK_MASTER_PASSWORD=... python3 scripts/identity/keycloak_configure_ai_swg.py"
            ),
        )
    if r.status_code >= 400:
        logger.warning("Keycloak list components failed: %s %s", r.status_code, r.text[:300])
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Keycloak list components failed")
    data = r.json()
    return data if isinstance(data, list) else []


def _pick_ldap_component(components: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Select the LDAP user-storage component by configured name, else first ldap provider."""
    name = config.KEYCLOAK_LDAP_COMPONENT_NAME
    for c in components:
        if c.get("providerId") != "ldap":
            continue
        if c.get("name") == name:
            return c
    for c in components:
        if c.get("providerId") == "ldap":
            return c
    return None


def computers_dn_from_users_dn(users_dn: str) -> str:
    """Derive the computers search base from the configured users DN (AD lab layout)."""
    dn = (users_dn or "").strip()
    if ",OU=Users," in dn:
        return dn.replace(",OU=Users,", ",OU=Computers,", 1)
    if dn.upper().startswith("OU=USERS,"):
        return "OU=Computers," + dn[len("OU=Users,") :]
    return dn


def cn_computers_dn_from_users_dn(users_dn: str) -> str:
    """Default AD computers container: CN=Computers plus the domain components of a users DN."""
    parts = [part.strip() for part in (users_dn or "").split(",") if part.strip()]
    dcs = [part for part in parts if part.upper().startswith("DC=")]
    if not dcs:
        return ""
    return "CN=Computers," + ",".join(dcs)


@dataclass(frozen=True)
class LdapComputerSearch:
    """Computer objects plus the base that answered."""

    rows: list[dict[str, Any]]
    computers_dn: str
    computers_dn_source: str
    warning: str | None = None


def _ldap_result_description(conn: Any) -> str:
    result = getattr(conn, "result", None)
    if isinstance(result, dict):
        desc = str(result.get("description") or "").strip()
        if desc and desc != "success":
            return desc
        code = result.get("result")
        if code not in (None, 0):
            return str(code)
    return str(getattr(conn, "last_error", "") or "").strip()


def _is_no_such_object(conn: Any) -> bool:
    result = getattr(conn, "result", None)
    if isinstance(result, dict):
        if str(result.get("description") or "") == "noSuchObject":
            return True
        if result.get("result") == 32:
            return True
    err = str(getattr(conn, "last_error", "") or "")
    return "noSuchObject" in err or "NO_OBJECT" in err


def _computer_rows_from_entries(entries: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for entry in entries or []:
        name = str(getattr(entry, "cn", "") or "").strip()
        dns = str(getattr(entry, "dNSHostName", "") or "").strip()
        os_name = str(getattr(entry, "operatingSystem", "") or "").strip()
        os_ver = str(getattr(entry, "operatingSystemVersion", "") or "").strip()
        operating_system = os_name
        if os_ver:
            operating_system = f"{os_name} {os_ver}".strip()
        rows.append(
            {
                "name": name,
                "dns_hostname": dns,
                "operating_system": operating_system,
            }
        )
    rows.sort(key=lambda row: (row.get("name") or "").lower())
    return rows


def _search_computer_base(conn: Any, ldap3: Any, base: str, filt: str, max_results: int) -> bool:
    """Return whether the search completed. ldap3 returns False for a successful empty result."""
    ok = bool(
        conn.search(
            search_base=base,
            search_filter=filt,
            search_scope=ldap3.SUBTREE,
            attributes=["cn", "dNSHostName", "operatingSystem", "operatingSystemVersion"],
            size_limit=max_results,
            time_limit=10,
        )
    )
    if ok:
        return True
    result = getattr(conn, "result", None)
    if not isinstance(result, dict):
        return False
    return result.get("result") == 0 and str(result.get("description") or "") == "success"


def _ldap_list_computers_sync(
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    users_dn: str,
    use_start_tls: bool,
    search: str = "",
    max_results: int = 200,
) -> LdapComputerSearch:
    """Blocking LDAP search for AD computer objects.

    Tries the OU inferred from the users DN, then the default CN=Computers container
    when that OU does not exist. A missing base returns an empty list and a warning.
    Bind failures still raise.
    """
    import ldap3

    conn = ldap3.Connection(
        ldap_server(ldap3, connection_url),
        user=bind_dn.strip(),
        password=bind_password,
        authentication=ldap3.SIMPLE,
        auto_bind=False,
        receive_timeout=20,
    )
    try:
        open_ldap(conn, connection_url=connection_url, use_start_tls=use_start_tls)
        if not conn.bind():
            raise RuntimeError(conn.last_error or "ldap bind failed")
        inferred = computers_dn_from_users_dn(users_dn)
        fallback = cn_computers_dn_from_users_dn(users_dn)
        filt = "(objectClass=computer)"
        q = (search or "").strip()
        if q:
            esc = ldap3.utils.conv.escape_filter_chars(q)
            filt = f"(&(objectClass=computer)(|(cn=*{esc}*)(dNSHostName=*{esc}*)))"
        if _search_computer_base(conn, ldap3, inferred, filt, max_results):
            rows = _computer_rows_from_entries(conn.entries)
            warning = None if rows else f"no computer objects under {inferred}"
            return LdapComputerSearch(
                rows=rows,
                computers_dn=inferred,
                computers_dn_source="inferred",
                warning=warning,
            )
        tried_fallback = bool(fallback) and fallback.lower() != inferred.lower()
        if _is_no_such_object(conn) and tried_fallback:
            if _search_computer_base(conn, ldap3, fallback, filt, max_results):
                rows = _computer_rows_from_entries(conn.entries)
                warning = None if rows else f"no computer objects under {fallback}"
                return LdapComputerSearch(
                    rows=rows,
                    computers_dn=fallback,
                    computers_dn_source="cn_computers",
                    warning=warning,
                )
            if _is_no_such_object(conn):
                return LdapComputerSearch(
                    rows=[],
                    computers_dn=inferred,
                    computers_dn_source="inferred",
                    warning=f"computers base not found: {inferred}; also tried {fallback}",
                )
        if _is_no_such_object(conn):
            return LdapComputerSearch(
                rows=[],
                computers_dn=inferred,
                computers_dn_source="inferred",
                warning=f"computers base not found: {inferred}",
            )
        desc = _ldap_result_description(conn) or "ldap computer search failed"
        raise RuntimeError(desc)
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


# F4: the console role map (identity/console_role_map.py) reads directory groups from the ``groups``
# claim. Two Keycloak pieces make that claim: a group-ldap-mapper on the LDAP provider (AD groups reach
# Keycloak; created here, on save) and a ``groups`` protocol mapper on the admin-ui client (created by
# keycloak-init as the master admin: the directory client has no view-clients and must not get it, it
# could read client secrets; Keycloak 25.0.6 answers its client lookup with 200 [] on lab1).
GROUPS_CLAIM_NAME = "groups"
LDAP_MAPPER_TYPE = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper"
GROUP_MAPPER_PROVIDER = "group-ldap-mapper"
GROUP_MAPPER_NAME = "ai-swg-groups"

GROUPS_CLAIM_UNVERIFIED_DETAIL = (
    "The admin-ui 'groups' claim is set up by keycloak-init (SSO start). The directory client cannot read "
    "client settings, so this save cannot check it; a directory user's sign-in token shows it."
)


def groups_claim_mapper_status() -> dict[str, Any]:
    """What the sidecar can say about the admin-ui ``groups`` claim: not checked (a check that cannot
    verify must not report ok)."""
    client_id = (config.OIDC_CLIENT_ID or "admin-ui").strip() or "admin-ui"
    return {
        "ok": False,
        "verified": False,
        "status": "not_verifiable_from_directory_client",
        "claim": GROUPS_CLAIM_NAME,
        "client_id": client_id,
        "owner": "keycloak-init",
        "detail": GROUPS_CLAIM_UNVERIFIED_DETAIL,
    }


def default_groups_dn(users_dn: str) -> str:
    """Default groups search base: the domain root (DC= parts) of the users DN, else the users DN.

    AD keeps built-in groups in CN=Users and custom ones in OUs; Keycloak searches the groups DN with the
    provider's scope, subtree when unset (LDAPConfig.getSearchScope, Keycloak 25).
    """
    parts = [part.strip() for part in (users_dn or "").split(",") if part.strip()]
    dcs: list[str] = []
    for part in reversed(parts):  # the trailing DC= run: an ancestor of the users DN, so it exists with it
        if not part.upper().startswith("DC="):
            break
        dcs.insert(0, part)
    if dcs:
        return ",".join(dcs)
    return (users_dn or "").strip()


# Live on lab1 (Keycloak 25.0.6): a group mapper whose groups DN does not exist makes the token endpoint
# answer 500 to every directory sign-in. A custom groups search base is therefore read in the directory
# before anything is saved; the default (an ancestor of the users DN) needs no read.
GROUPS_DN_NOT_FOUND_DETAIL = (
    "Not saved: the groups search base {dn} was not found in the directory. With it, every directory "
    "sign-in would fail. Correct it, or leave it blank to search the whole domain."
)
GROUPS_DN_NO_PASSWORD_DETAIL = (
    "Not saved: a custom groups search base is checked in the directory first. Enter the bind password and "
    "save again (the stored one is used only with the server and account it was saved for), or leave the "
    "groups search base blank."
)
GROUPS_DN_UNCHECKED_DETAIL = (
    "Not saved: the groups search base could not be checked in the directory ({why}). A wrong one makes "
    "every directory sign-in fail. Test the connection and save again, or leave it blank to search the "
    "whole domain."
)


def _dn_key(dn: str) -> str:
    return ",".join(part.strip().lower() for part in (dn or "").split(",") if part.strip())


def _url_key(url: str) -> str:
    return (url or "").strip().rstrip("/").lower()


def _groups_dn_lookup_sync(
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    use_start_tls: bool,
    groups_dn: str,
) -> str:
    """One base-scope read of the groups search base with the settings being saved (thread pool).

    Returns ``found``, ``not_found`` (no such object, a referral out of this directory, or hidden from the
    bind account, which Keycloak uses too), or why it could not be checked: ``bind_failed``,
    ``search_failed``, ``ldap_tls_unverified`` (before the bind), ``ldap_connection_failed``,
    ``ldap3_missing``. No attribute value is read.
    """
    try:
        import ldap3
    except ImportError:
        return "ldap3_missing"

    conn = None
    try:
        conn = ldap3.Connection(
            ldap_server(ldap3, connection_url),
            user=bind_dn.strip(),
            password=bind_password,
            authentication=ldap3.SIMPLE,
            auto_bind=False,
            auto_referrals=False,
            receive_timeout=15,
        )
        open_ldap(conn, connection_url=connection_url, use_start_tls=use_start_tls)
        if not conn.bind():
            return "bind_failed"
        conn.search(
            search_base=groups_dn,
            search_filter="(objectClass=*)",
            search_scope=ldap3.BASE,
            attributes=["1.1"],
            size_limit=1,
            time_limit=5,
        )
        result = conn.result if isinstance(conn.result, dict) else {}
        code = result.get("result")
        entries = [e for e in (conn.response or []) if isinstance(e, dict) and e.get("type") == "searchResEntry"]
        if code == 0:
            return "found" if entries else "not_found"
        if code == 10 or _is_no_such_object(conn):
            return "not_found"
        return "search_failed"
    except LdapTlsUnverified:
        logger.info("LDAP groups search base check: directory certificate did not verify", exc_info=True)
        return LDAP_TLS_UNVERIFIED
    except Exception:
        logger.info("LDAP groups search base check failed", exc_info=True)
        return "ldap_connection_failed"
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except Exception:
                pass


async def _check_custom_groups_dn(req: LdapFederationRequest, existing: dict[str, Any] | None) -> None:
    """Refuse (before any Keycloak write) a custom groups search base the directory does not confirm."""
    if not req.groups_dn or _dn_key(req.groups_dn) == _dn_key(default_groups_dn(req.users_dn)):
        return
    password = req.bind_password if (req.bind_password or "").strip() else ""
    if not password:
        # The stored password (env or Redis cache) is only ever sent to the server and account it was saved
        # with; a new server or account needs the password typed in this request (review P2).
        cfg = (existing or {}).get("config") or {}
        same_server = bool(existing) and _url_key(_cfg_first(cfg, "connectionUrl")) == _url_key(req.connection_url)
        same_account = bool(existing) and _dn_key(_cfg_first(cfg, "bindDn")) == _dn_key(req.bind_dn)
        if not (same_server and same_account):
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=GROUPS_DN_NO_PASSWORD_DETAIL)
        password = await _resolve_ldap_bind_password(cfg)
    if not password:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=GROUPS_DN_NO_PASSWORD_DETAIL)
    outcome = await run_blocking(
        _groups_dn_lookup_sync,
        connection_url=req.connection_url,
        bind_dn=req.bind_dn,
        bind_password=password,
        use_start_tls=bool(req.use_start_tls),
        groups_dn=req.groups_dn,
    )
    if outcome == "found":
        return
    if outcome == "not_found":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=GROUPS_DN_NOT_FOUND_DETAIL.format(dn=req.groups_dn),
        )
    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=GROUPS_DN_UNCHECKED_DETAIL.format(why=outcome))


def _group_mapper_config(groups_dn: str, username_attr: str) -> dict[str, list[str]]:
    """READ_ONLY AD group mapper (property names and options from Keycloak 25.0.6 sub-component metadata)."""
    return {
        "groups.dn": [groups_dn],
        "group.name.ldap.attribute": ["cn"],
        "group.object.classes": ["group"],
        "membership.ldap.attribute": ["member"],
        "membership.attribute.type": ["DN"],
        "membership.user.ldap.attribute": [(username_attr or "sAMAccountName").strip() or "sAMAccountName"],
        "mode": ["READ_ONLY"],
        "user.roles.retrieve.strategy": ["LOAD_GROUPS_BY_MEMBER_ATTRIBUTE"],
        "memberof.ldap.attribute": ["memberOf"],
        # Keycloak's default (true) syncs every group under the DN when a user has an unknown one;
        # false creates only that user's groups, by name, at sign-in.
        "preserve.group.inheritance": ["false"],
        "ignore.missing.groups": ["false"],
        "drop.non.existing.groups.during.sync": ["false"],
        "groups.path": ["/"],
    }


async def _list_ldap_mappers(client: httpx.AsyncClient, token: str, provider_id: str) -> list[dict[str, Any]]:
    """Mappers under the LDAP provider (realm components with parent = provider)."""
    try:
        r = await client.get(
            f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/components",
            params={"parent": provider_id, "type": LDAP_MAPPER_TYPE},
            headers={"Authorization": f"Bearer {token}"},
            timeout=20.0,
        )
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if r.status_code >= 400:
        logger.warning("Keycloak list LDAP mappers failed: %s %s", r.status_code, r.text[:300])
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Keycloak list directory mappers failed")
    data = r.json()
    return [m for m in data if isinstance(m, dict)] if isinstance(data, list) else []


def _pick_group_mapper(mappers: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Ours by name, else any group mapper (an operator's own)."""
    groups = [m for m in mappers if m.get("providerId") == GROUP_MAPPER_PROVIDER]
    for m in groups:
        if m.get("name") == GROUP_MAPPER_NAME:
            return m
    return groups[0] if groups else None


GROUPS_MAPPER_REFUSED_DETAIL = (
    "Directory settings saved, but Keycloak refused the directory groups mapper: Active Directory groups "
    "cannot be mapped to console roles until a save succeeds."
)


async def _ensure_group_mapper(
    client: httpx.AsyncClient,
    token: str,
    *,
    provider_id: str,
    groups_dn: str,
    username_attr: str,
) -> dict[str, Any]:
    """Create or update our READ_ONLY group-ldap-mapper; an operator's own group mapper is kept."""
    mappers = await _list_ldap_mappers(client, token, provider_id)
    current = _pick_group_mapper(mappers)
    if current is not None and current.get("name") != GROUP_MAPPER_NAME:
        return {
            "status": "kept_existing",
            "name": current.get("name"),
            "groups_dn": _cfg_first(current.get("config") or {}, "groups.dn"),
            "checked": False,
            "detail": "A directory group mapper set up in Keycloak was kept as it is; the appliance does not "
            "check or change it (its groups search base included).",
        }
    want = _group_mapper_config(groups_dn, username_attr)
    if current is not None:
        cur_cfg = current.get("config") or {}
        if all(cur_cfg.get(k) == v for k, v in want.items()):
            return {"status": "unchanged", "name": GROUP_MAPPER_NAME, "groups_dn": groups_dn}
    body: dict[str, Any] = {
        "name": GROUP_MAPPER_NAME,
        "providerId": GROUP_MAPPER_PROVIDER,
        "providerType": LDAP_MAPPER_TYPE,
        "parentId": provider_id,
        "config": {**((current or {}).get("config") or {}), **want},
    }
    url = f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/components"
    try:
        if current is not None and current.get("id"):
            body["id"] = current["id"]
            r = await client.put(f"{url}/{current['id']}", json=body,
                                 headers={"Authorization": f"Bearer {token}"}, timeout=30.0)
            outcome = "updated"
        else:
            r = await client.post(url, json=body, headers={"Authorization": f"Bearer {token}"}, timeout=30.0)
            outcome = "created"
    except httpx.TransportError as exc:
        raise keycloak_unreachable(exc) from exc
    if r.status_code >= 400:
        logger.warning("Keycloak directory groups mapper save failed: %s %s", r.status_code, r.text[:300])
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=GROUPS_MAPPER_REFUSED_DETAIL)
    return {"status": outcome, "name": GROUP_MAPPER_NAME, "groups_dn": groups_dn}


# F4: how long Keycloak may keep a directory user (groups included) before reading the directory again. Keycloak
# 25.0.6 CacheableStorageProviderModel: cachePolicy + maxLifespan (ms), checked on every cache hit. With no policy
# the user is kept with no expiry (seen live on lab1): a user added to an AD group got no groups claim, and one
# removed from a group mapped to a console role would keep that role until Keycloak restarts.
DIRECTORY_CACHE_POLICY = "MAX_LIFESPAN"
DIRECTORY_CACHE_MAX_LIFESPAN_MS = 300_000


def _directory_cache_config(existing_cfg: dict[str, Any]) -> tuple[dict[str, list[str]], dict[str, Any]]:
    """Cache settings for the provider save: ours (5 minutes), or an operator's stricter one sent back as it is."""
    policy = _cfg_first(existing_cfg, "cachePolicy").strip().upper()
    if policy == "NO_CACHE":
        return {"cachePolicy": ["NO_CACHE"]}, {"policy": "NO_CACHE", "max_lifespan_ms": 0, "status": "kept_stricter"}
    if policy == "MAX_LIFESPAN":
        raw = _cfg_first(existing_cfg, "maxLifespan").strip()
        if not raw:
            # Unset: Keycloak reads -1 and invalidates on every read, stricter than ours (review3 P2).
            return {"cachePolicy": ["MAX_LIFESPAN"]}, {"policy": "MAX_LIFESPAN", "max_lifespan_ms": 0, "status": "kept_stricter"}
        try:
            ms = int(raw)
        except ValueError:
            ms = None  # Keycloak cannot parse it (Long.valueOf): repaired below
        if ms is not None and ms < DIRECTORY_CACHE_MAX_LIFESPAN_MS:
            return (
                {"cachePolicy": ["MAX_LIFESPAN"], "maxLifespan": [raw]},
                {"policy": "MAX_LIFESPAN", "max_lifespan_ms": max(ms, 0), "status": "kept_stricter"},
            )
    return (
        {"cachePolicy": [DIRECTORY_CACHE_POLICY], "maxLifespan": [str(DIRECTORY_CACHE_MAX_LIFESPAN_MS)]},
        {"policy": DIRECTORY_CACHE_POLICY, "max_lifespan_ms": DIRECTORY_CACHE_MAX_LIFESPAN_MS, "status": "set"},
    )


def _ldap_component_payload(
    parent_id: str,
    req: LdapFederationRequest,
    *,
    component_id: str | None,
) -> dict[str, Any]:
    """Build Keycloak Admin API JSON for create/update of the LDAP user federation component."""
    uoc = (req.user_object_class or "inetOrgPerson").strip()
    cfg: dict[str, list[str]] = {
        "priority": ["0"],
        "enabled": ["true"],
        "connectionUrl": [req.connection_url.strip()],
        "bindDn": [req.bind_dn.strip()],
        "usersDn": [req.users_dn.strip()],
        "usernameLDAPAttribute": [req.username_ldap_attribute.strip()],
        "rdnLDAPAttribute": [req.username_ldap_attribute.strip()],
        # Active Directory uses objectGUID; OpenLDAP uses entryUUID.
        "uuidLDAPAttribute": ["objectGUID"],
        "userObjectClasses": [uoc],
        "authType": ["simple"],
        "editMode": ["READ_ONLY"],
        "syncRegistrations": ["false"],
        "pagination": ["true"],
        "connectionPooling": ["true"],
        "startTls": ["true" if req.use_start_tls else "false"],
        # LABA-09 (Lab A S48): without limits Keycloak waited on a domain controller that did not
        # answer until the console proxy gave up with a bare 504. Milliseconds; Keycloak hands
        # them to JNDI (com.sun.jndi.ldap.connect.timeout / read.timeout). Below the proxy's 15 s.
        "connectionTimeout": [str(LDAP_CONNECT_TIMEOUT_MS)],
        "readTimeout": [str(LDAP_READ_TIMEOUT_MS)],
    }
    bind_pw = (req.bind_password or "").strip()
    if bind_pw:
        cfg["bindCredential"] = [bind_pw]
    elif not component_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="bind_password required for new LDAP provider",
        )
    # On update, omit bindCredential so Keycloak keeps the existing directory password.

    body: dict[str, Any] = {
        "name": config.KEYCLOAK_LDAP_COMPONENT_NAME,
        "providerId": "ldap",
        "providerType": USER_STORAGE_TYPE,
        "parentId": parent_id,
        "config": cfg,
    }
    if component_id:
        body["id"] = component_id
    return body


def _serialize_ldap_public(comp: dict[str, Any] | None) -> dict[str, Any]:
    """Return a console-safe view of LDAP federation settings (no bind password)."""
    if not comp:
        return {
            "configured": False,
            "status": "LDAP not configured",
            "component_id": None,
            "connection_url": "",
            "bind_dn": "",
            "bind_password_set": False,
            "users_dn": "",
            "user_object_class": "inetOrgPerson",
            "username_ldap_attribute": "uid",
            "use_start_tls": False,
            "last_sync": None,
            "groups_dn": "",
            "groups_mapper": "missing",
        }
    cfg = comp.get("config") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    bc = _cfg_first(cfg, "bindCredential")
    masked = not bc or set(bc) <= {"*"} or bc.startswith("***")
    return {
        "configured": True,
        "status": "Active",
        "component_id": comp.get("id"),
        "connection_url": _cfg_first(cfg, "connectionUrl"),
        "bind_dn": _cfg_first(cfg, "bindDn"),
        "bind_password_set": bool(bc) and not masked,
        "users_dn": _cfg_first(cfg, "usersDn"),
        "user_object_class": _cfg_first(cfg, "userObjectClasses") or "inetOrgPerson",
        "username_ldap_attribute": _cfg_first(cfg, "usernameLDAPAttribute") or "uid",
        "use_start_tls": _cfg_first(cfg, "startTls").lower() in ("true", "1", "yes"),
        "last_sync": _last_sync_iso_from_component(comp),
        "groups_dn": "",
        "groups_mapper": "missing",
    }


@router.get("/admin/identity/ldap")
async def ldap_federation_get(principal: Identity = Depends(require_role("admin"))):
    """Read LDAP user federation settings from Keycloak (masked credentials)."""
    void = principal
    _ = void
    last_test = await _read_ldap_last_test()
    last_login_smoke = await _read_ldap_last_login_smoke()
    if sso_off():
        # The Directory page's "SSO off" state: never contacts Keycloak. Off by design is not a
        # Keycloak fault, so keycloakAdminOk is None (not False: the console badge stays neutral).
        out = _serialize_ldap_public(None)
        out["status"] = "SSO off"
        out["detail"] = SSO_OFF_DETAIL
        out["sso_enabled"] = False
        out = _enrich_ldap_honesty(
            out,
            keycloak_admin_ok=False,
            last_sync=None,
            last_test=last_test,
            last_login_smoke=last_login_smoke,
        )
        out["keycloakAdminOk"] = None
        return out
    if not _kc_configured():
        out = _serialize_ldap_public(None)
        if config.KEYCLOAK_ADMIN_URL and not _directory_client_secret():
            out["detail"] = DIRECTORY_UPGRADE_DETAIL
        else:
            out["detail"] = "KEYCLOAK_ADMIN_URL / KEYCLOAK_DIRECTORY_CLIENT_SECRET not configured"
        return _enrich_ldap_honesty(
            out,
            keycloak_admin_ok=False,
            last_sync=None,
            last_test=last_test,
            last_login_smoke=last_login_smoke,
        )
    try:
        async with httpx.AsyncClient() as client:
            token = await _master_token(client)
            comps = await _list_user_storage_components(client, token)
            ldap = _pick_ldap_component(comps)
            group_mapper: dict[str, Any] | None = None
            groups_state = "missing"
            if ldap and ldap.get("id"):
                try:
                    group_mapper = _pick_group_mapper(await _list_ldap_mappers(client, token, str(ldap["id"])))
                    groups_state = "present" if group_mapper else "missing"
                except HTTPException as exc:
                    if isinstance(exc, KeycloakUnreachable):
                        raise
                    groups_state = "unknown"
        out = _serialize_ldap_public(ldap)
        out["groups_mapper"] = groups_state
        if group_mapper:
            out["groups_dn"] = _cfg_first(group_mapper.get("config") or {}, "groups.dn")
            out["groups_mapper_name"] = group_mapper.get("name")
        return _enrich_ldap_honesty(
            out,
            keycloak_admin_ok=True,
            last_sync=out.get("last_sync"),
            last_test=last_test,
            last_login_smoke=last_login_smoke,
        )
    except HTTPException as exc:
        if isinstance(exc, KeycloakUnreachable):
            raise
        if exc.status_code == status.HTTP_503_SERVICE_UNAVAILABLE:
            out = _serialize_ldap_public(None)
            out["status"] = "Realm missing"
            out["detail"] = str(exc.detail)
            return _enrich_ldap_honesty(
                out,
                keycloak_admin_ok=False,
                last_sync=None,
                last_test=last_test,
                last_login_smoke=last_login_smoke,
            )
        raise


@router.post("/admin/identity/ldap")
async def ldap_federation_save(
    req: LdapFederationRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """Create or update the realm LDAP user-storage provider in Keycloak."""
    require_sso_on()
    if not _kc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=DIRECTORY_UPGRADE_DETAIL if config.KEYCLOAK_ADMIN_URL else "Keycloak directory client not configured",
        )
    async with httpx.AsyncClient() as client:
        token = await _master_token(client)
        parent_id = await _realm_internal_id(client, token)
        comps = await _list_user_storage_components(client, token)
        existing = _pick_ldap_component(comps)
        await _check_custom_groups_dn(req, existing)
        body = _ldap_component_payload(parent_id, req, component_id=(existing or {}).get("id"))
        cache_cfg, directory_cache = _directory_cache_config((existing or {}).get("config") or {})
        body["config"].update(cache_cfg)

        try:
            if existing and existing.get("id"):
                r = await client.put(
                    f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/components/{existing['id']}",
                    json=body,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=30.0,
                )
            else:
                r = await client.post(
                    f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/components",
                    json=body,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=30.0,
                )
        except httpx.TransportError as exc:
            raise keycloak_unreachable(exc) from exc
        if r.status_code >= 400:
            logger.warning("Keycloak LDAP save failed: %s %s", r.status_code, r.text[:500])
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Keycloak rejected LDAP configuration")

        # F4: AD groups reach Keycloak (and from there the admin-ui 'groups' claim) only through a group
        # mapper on the provider. The provider is saved by now; a refused mapper is still a failed save.
        provider_id = str((existing or {}).get("id") or "")
        if not provider_id:
            saved = _pick_ldap_component(await _list_user_storage_components(client, token))
            provider_id = str((saved or {}).get("id") or "")
        groups_dn = req.groups_dn or default_groups_dn(req.users_dn)
        mapper_error: HTTPException | None = None
        if not provider_id:
            mapper_error = HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=GROUPS_MAPPER_REFUSED_DETAIL)
            groups_mapper: dict[str, Any] = {"status": "failed", "groups_dn": groups_dn, "detail": "provider_not_found"}
        else:
            try:
                groups_mapper = await _ensure_group_mapper(
                    client,
                    token,
                    provider_id=provider_id,
                    groups_dn=groups_dn,
                    username_attr=req.username_ldap_attribute,
                )
            except HTTPException as exc:
                mapper_error = exc
                groups_mapper = {"status": "failed", "groups_dn": groups_dn, "detail": str(exc.detail)}

    groups_claim = groups_claim_mapper_status()
    bind_pw = (req.bind_password or "").strip()
    if bind_pw:
        await _cache_ldap_bind_password(bind_pw)

    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="ldap_federation_save",
        details={
            "realm": config.KEYCLOAK_REALM,
            "component_name": config.KEYCLOAK_LDAP_COMPONENT_NAME,
            "connection_url": req.connection_url.strip(),
            "groups_mapper": groups_mapper,
            "groups_claim_mapper": {k: groups_claim[k] for k in ("verified", "status", "claim")},
            "directory_cache": directory_cache,
        },
    )
    if mapper_error is not None:
        raise mapper_error
    return {
        "status": "saved",
        "realm": config.KEYCLOAK_REALM,
        "groups_claim": GROUPS_CLAIM_NAME,
        "groups_mapper": groups_mapper,
        "groups_claim_mapper": groups_claim,
        "directory_cache": directory_cache,
    }


def _ldap_federation_test_sync(req: LdapTestRequest) -> dict[str, object]:
    """Blocking LDAP bind + sample subtree search (runs in thread pool)."""
    import ldap3

    conn = ldap3.Connection(
        ldap_server(ldap3, req.connection_url),
        user=req.bind_dn.strip(),
        password=req.bind_password,
        authentication=ldap3.SIMPLE,
        auto_bind=False,
        receive_timeout=15,
    )
    try:
        open_ldap(conn, connection_url=req.connection_url, use_start_tls=req.use_start_tls)
        if not conn.bind():
            return {"ok": False, "detail": conn.last_error or "bind failed"}
        uoc = (req.user_object_class or "inetOrgPerson").strip()
        base = req.users_dn.strip()
        ok_search = conn.search(
            search_base=base,
            search_filter=f"(objectClass={uoc})",
            search_scope=ldap3.SUBTREE,
            size_limit=1,
            attributes=["1.1"],
            time_limit=5,
        )
        if not ok_search:
            return {"ok": False, "detail": conn.last_error or "search failed"}
        return {"ok": True, "detail": "bind and sample search succeeded"}
    except LdapTlsUnverified:
        logger.info("LDAP test: directory certificate did not verify", exc_info=True)
        # The Directory page and the Setup wizard show this detail as is: the sentence (it names the code).
        return {"ok": False, "detail": LDAP_TLS_UNVERIFIED_DETAIL}
    except Exception as exc:
        logger.info("LDAP test failed: %s", exc, exc_info=True)
        return {"ok": False, "detail": "ldap_connection_failed"}
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


@router.post("/admin/identity/ldap/test")
async def ldap_federation_test(
    req: LdapTestRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """Direct LDAP bind/search; on success caches bind password for directory computer queries."""
    void = principal
    _ = void
    try:
        import ldap3  # noqa: F401
    except ImportError as exc:
        raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail="ldap3 not available") from exc

    result = await run_blocking(_ldap_federation_test_sync, req)
    if isinstance(result, dict) and result.get("ok"):
        await _cache_ldap_bind_password(req.bind_password)
    ok = bool(isinstance(result, dict) and result.get("ok"))
    detail = None
    if isinstance(result, dict):
        detail = result.get("detail")
        if detail is not None:
            detail = str(detail)
    last_test = await _store_ldap_last_test(ok=ok, detail=detail)
    if isinstance(result, dict):
        result["last_test"] = last_test
    try:
        await _publish_ldap_reachability(ok=ok, detail=detail)
    except Exception:
        logger.warning("LDAP last_test notification publish failed", exc_info=True)
    return result


@router.post("/admin/identity/ldap/login-smoke")
async def ldap_login_smoke(
    req: LdapLoginSmokeRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """PR19b: Keycloak password-grant for one LDAP-backed user (directory login path).

    Does not replace SSO/MFA. Does not store the user password. Lab may still use ldap://.
    """
    _ = principal
    username = (req.username or "").strip()
    password = req.password or ""
    if not username or not password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="username and password required")

    if sso_off():
        stored = await _store_ldap_last_login_smoke(
            {"ok": False, "status": "sso_off", "detail": SSO_OFF_DETAIL, "username": username}
        )
        return {
            "ok": False,
            "status": "sso_off",
            "detail": SSO_OFF_DETAIL,
            "last_login_smoke": stored,
            "honesty": LOGIN_SMOKE_HONESTY,
            "claims": {"replaces_sso": False, "replaces_mfa": False, "crm": False},
        }

    # Federation must exist for a meaningful login smoke.
    fed = await ldap_federation_get(principal)
    if not fed.get("configured"):
        stored = await _store_ldap_last_login_smoke(
            {
                "ok": False,
                "status": "not_configured",
                "detail": "LDAP federation not configured — login smoke skipped",
                "username": username,
            }
        )
        return {
            "ok": False,
            "status": "not_configured",
            "detail": stored.get("detail"),
            "last_login_smoke": stored,
            "honesty": LOGIN_SMOKE_HONESTY,
            "claims": {
                "replaces_sso": False,
                "replaces_mfa": False,
                "crm": False,
            },
            "tls": fed.get("tls"),
        }

    realm = config.KEYCLOAK_REALM
    token_url = f"{config.KEYCLOAK_ADMIN_URL}/realms/{realm}/protocol/openid-connect/token"
    # Prefer public admin-cli password grant (lab); never log password.
    client_id = (getattr(config, "KEYCLOAK_LOGIN_SMOKE_CLIENT_ID", None) or "admin-cli").strip() or "admin-cli"
    data = {
        "grant_type": "password",
        "client_id": client_id,
        "username": username,
        "password": password,
    }
    try:
        async with httpx.AsyncClient() as client:
            r = await client.post(token_url, data=data, timeout=20.0)
    except Exception as exc:
        logger.info("LDAP login smoke request failed: %s", type(exc).__name__)
        stored = await _store_ldap_last_login_smoke(
            {
                "ok": False,
                "status": "failed",
                "detail": "keycloak_unreachable",
                "username": username,
            }
        )
        return {
            "ok": False,
            "status": "failed",
            "detail": "keycloak_unreachable",
            "last_login_smoke": stored,
            "honesty": LOGIN_SMOKE_HONESTY,
            "claims": {"replaces_sso": False, "replaces_mfa": False, "crm": False},
            "tls": fed.get("tls"),
        }

    ok = False
    if r.status_code == 200:
        try:
            ok = bool((r.json() or {}).get("access_token"))
        except Exception:
            ok = False
    detail = "directory_login_ok" if ok else f"token_http_{r.status_code}"
    stored = await _store_ldap_last_login_smoke(
        {
            "ok": ok,
            "status": "ok" if ok else "failed",
            "detail": detail,
            "username": username,
        }
    )
    return {
        "ok": ok,
        "status": "ok" if ok else "failed",
        "detail": detail,
        "last_login_smoke": stored,
        "honesty": LOGIN_SMOKE_HONESTY,
        "claims": {
            "replaces_sso": False,
            "replaces_mfa": False,
            "crm": False,
        },
        "tls": fed.get("tls"),
    }


# W6F-LABA-SIGNIN (LABA-09): Keycloak's time limits on the directory, set on every Save of the
# LDAP provider (_ldap_component_payload). An existing provider gets them at its next Save.
LDAP_CONNECT_TIMEOUT_MS = 5000
LDAP_READ_TIMEOUT_MS = 10000
