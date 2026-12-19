#!/usr/bin/env python3
"""
Idempotent Keycloak setup for AI-SWG (realm ai-swg, public client admin-ui, test user).

Uses the **master** realm admin (password grant, client `admin-cli`) to call the Admin REST API.

Usage:
  KEYCLOAK_MASTER_PASSWORD=... python3 scripts/identity/keycloak_configure_ai_swg.py

The master password is never an argument: the arguments of a process can be read by other
users of the host (ps, /proc/<pid>/cmdline). It comes from the environment
(KEYCLOAK_MASTER_PASSWORD, else KEYCLOAK_ADMIN_PASSWORD: what secrets/keycloak.env gives the
keycloak-init container) or from a file (--master-password-file). `--master-password` is refused.

Environment:
  KEYCLOAK_URL
  KEYCLOAK_MASTER_USER, else KEYCLOAK_ADMIN, else KEYCLOAK_ADMIN_USER (default admin)
  KEYCLOAK_MASTER_PASSWORD, else KEYCLOAK_ADMIN_PASSWORD
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

# Sidecar re-checks an SSO session with Keycloak every ADMIN_SSO_RECHECK_SECONDS (≤ 300).
SSO_RECHECK_SECONDS = 300
# Console address throttle (sidecar login_throttle): 30 failures / 15 minutes.
# Keycloak brute-force is per-user (not per client address); we map the same numbers.
CONSOLE_ADDRESS_FAILURE_LIMIT = 30
CONSOLE_ADDRESS_WINDOW_SECONDS = 900


def _req(
    url: str,
    method: str,
    *,
    token: str | None = None,
    data: dict | None = None,
) -> tuple[int, str]:
    body_bytes = None if data is None else json.dumps(data).encode("utf-8")
    r = urllib.request.Request(url, data=body_bytes, method=method)
    if body_bytes is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:  # noqa: S310 — admin tooling
            raw = resp.read().decode("utf-8")
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8") if exc.fp else ""
        return exc.code, raw


def master_token(base: str, user: str, password: str) -> str:
    form = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": user,
            "password": password,
        }
    ).encode("utf-8")
    url = f"{base.rstrip('/')}/realms/master/protocol/openid-connect/token"
    r = urllib.request.Request(
        url,
        data=form,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:  # noqa: S310
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8")
        raise SystemExit(
            f"Failed to obtain master admin token (HTTP {exc.code}): {detail}\n"
            "Hint: KC_BOOTSTRAP_ADMIN_* only applies on the **first** Keycloak start with an empty DB. "
            "If the container volume already exists, use the master password you set in the UI, "
            "or reset the volume in **dev only**."
        ) from exc
    tok = payload.get("access_token")
    if not tok:
        raise SystemExit(f"No access_token in response: {payload}")
    return str(tok)


def realm_settings() -> dict:
    """Production realm defaults for ai-swg (F-062 + W2-E refresh re-check)."""
    return {
        "enabled": True,
        "sslRequired": "external",
        "loginWithEmailAllowed": True,
        "registrationAllowed": False,
        # Brute-force: Keycloak counts failures per username. The console's own throttle is
        # 30 failures / 15 minutes per browser address; Keycloak cannot key on address, so we
        # set the same failure count and window per user and leave permanentLockout off
        # (the console delays, it does not lock the account out forever).
        "bruteForceProtected": True,
        "permanentLockout": False,
        "failureFactor": CONSOLE_ADDRESS_FAILURE_LIMIT,
        "maxDeltaTimeSeconds": CONSOLE_ADDRESS_WINDOW_SECONDS,
        "maxFailureWaitSeconds": CONSOLE_ADDRESS_WINDOW_SECONDS,
        "waitIncrementSeconds": 60,
        "minimumQuickLoginWaitSeconds": 60,
        "quickLoginCheckMilliSeconds": 1000,
        # Must be at least the sidecar's 5-minute SSO re-check (ADMIN_SSO_RECHECK_SECONDS).
        "ssoSessionIdleTimeout": max(1800, SSO_RECHECK_SECONDS),
        "ssoSessionMaxLifespan": 36000,
        "accessTokenLifespan": 300,
        "revokeRefreshToken": False,
        "refreshTokenMaxReuse": 0,
    }


def admin_ui_client_urls(origin: str | None) -> tuple[list[str], list[str]]:
    """Exact console callback and post-logout paths (no wildcards, no localhost defaults).

    Admin UI OIDC uses ``/callback`` (AuthContext redirect_uri) and ``/login``
    (post_logout_redirect_uri).
    """
    redirects: list[str] = []
    origins: list[str] = []
    if not origin:
        return redirects, origins

    parsed = urllib.parse.urlsplit(origin.strip())
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("ADMIN_UI_ORIGIN must be an http(s) origin without credentials or a path")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("ADMIN_UI_ORIGIN contains an invalid port") from exc

    def _add(origin_url: str) -> None:
        redirects.append(f"{origin_url}/callback")
        redirects.append(f"{origin_url}/login")
        origins.append(origin_url)

    normalized = f"{parsed.scheme}://{parsed.netloc}"
    _add(normalized)
    if parsed.scheme == "https" and parsed.port in (8443, None):
        fqdn = (os.environ.get("SWG_ADMIN_FQDN") or "").strip().lower().rstrip(".")
        mgmt = (os.environ.get("SWG_MGMT_IP") or "").strip()
        for host in (fqdn, mgmt):
            if not host:
                continue
            alt = f"https://{host}:8443"
            if alt == normalized:
                continue
            _add(alt)
    return redirects, origins


def admin_ui_client_representation(
    *,
    client_id: str,
    redirect_uris: list[str],
    web_origins: list[str],
) -> dict:
    return {
        "clientId": client_id,
        "name": client_id,
        "enabled": True,
        "publicClient": True,
        "protocol": "openid-connect",
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": redirect_uris,
        "webOrigins": web_origins,
        "attributes": {
            "post.logout.redirect.uris": "+",
            "oauth2.device.authorization.grant.enabled": "false",
            # Sidecar keeps the refresh token server-side and re-checks every 5 minutes (W2-E).
            "use.refresh.tokens": "true",
        },
    }



def _int_or(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def merge_realm_without_loosening(existing: dict, desired: dict) -> tuple[dict, list[str]]:
    """Apply desired security settings only when they are at least as strict as existing.

    Stricter directions:
    - failureFactor: lower
    - maxFailureWaitSeconds / maxDeltaTimeSeconds: longer (keep larger)
    - ssoSessionIdleTimeout: shorter, but never below the console SSO re-check floor
    - accessTokenLifespan / ssoSessionMaxLifespan: shorter (keep smaller)
    - revokeRefreshToken: true is stricter (never set back to false)
    - sslRequired: none < external < all
    Unmanaged keys from existing are left alone.
    """
    managed = {
        "failureFactor",
        "maxDeltaTimeSeconds",
        "maxFailureWaitSeconds",
        "ssoSessionIdleTimeout",
        "accessTokenLifespan",
        "ssoSessionMaxLifespan",
        "revokeRefreshToken",
        "sslRequired",
        "bruteForceProtected",
        "permanentLockout",
    }
    out = {**existing}
    changed: list[str] = []
    left: list[str] = []
    idle_floor = SSO_RECHECK_SECONDS

    # Brute-force: enable if desired; never turn off if already on.
    if desired.get("bruteForceProtected"):
        if not existing.get("bruteForceProtected"):
            out["bruteForceProtected"] = True
            changed.append("bruteForceProtected=true")
        else:
            out["bruteForceProtected"] = True
            left.append("bruteForceProtected (already on)")
    elif existing.get("bruteForceProtected"):
        out["bruteForceProtected"] = True
        left.append("bruteForceProtected=true (kept)")

    # failureFactor: lower is stricter
    want_ff = _int_or(desired.get("failureFactor"), 0)
    cur_ff = _int_or(existing.get("failureFactor"), 0)
    if cur_ff <= 0:
        out["failureFactor"] = want_ff
        changed.append(f"failureFactor:{cur_ff}->{want_ff}")
    elif want_ff > 0 and want_ff < cur_ff:
        out["failureFactor"] = want_ff
        changed.append(f"failureFactor:{cur_ff}->{want_ff}")
    elif want_ff > 0 and cur_ff > want_ff:
        out["failureFactor"] = cur_ff
        left.append(f"failureFactor={cur_ff} (kept stricter than {want_ff})")
    else:
        out["failureFactor"] = cur_ff or want_ff
        left.append(f"failureFactor={out['failureFactor']}")

    # Lockout wait / failure window: longer is stricter
    for key in ("maxFailureWaitSeconds", "maxDeltaTimeSeconds"):
        want = _int_or(desired.get(key), 0)
        cur = _int_or(existing.get(key), 0)
        if cur <= 0:
            out[key] = want
            changed.append(f"{key}:{cur}->{want}")
        elif want > 0 and cur > want:
            out[key] = cur
            left.append(f"{key}={cur} (kept stricter than {want})")
        elif want > 0 and want > cur:
            out[key] = want
            changed.append(f"{key}:{cur}->{want}")
        else:
            out[key] = cur or want
            left.append(f"{key}={out[key]}")

    # Idle: shorter is stricter, but must meet the console re-check floor.
    want_idle = _int_or(desired.get("ssoSessionIdleTimeout"), idle_floor)
    cur_idle = _int_or(existing.get("ssoSessionIdleTimeout"), 0)
    if cur_idle <= 0:
        out["ssoSessionIdleTimeout"] = max(want_idle, idle_floor)
        changed.append(f"ssoSessionIdleTimeout:{cur_idle}->{out['ssoSessionIdleTimeout']}")
    elif cur_idle < idle_floor:
        out["ssoSessionIdleTimeout"] = idle_floor
        changed.append(
            f"ssoSessionIdleTimeout:{cur_idle}->{idle_floor} (raised to SSO re-check minimum)"
        )
    elif cur_idle < want_idle:
        out["ssoSessionIdleTimeout"] = cur_idle
        left.append(f"ssoSessionIdleTimeout={cur_idle} (kept stricter than {want_idle})")
    elif want_idle > 0 and want_idle < cur_idle:
        # Desired is stricter (shorter) and still ≥ floor
        if want_idle >= idle_floor:
            out["ssoSessionIdleTimeout"] = want_idle
            changed.append(f"ssoSessionIdleTimeout:{cur_idle}->{want_idle}")
        else:
            out["ssoSessionIdleTimeout"] = cur_idle
            left.append(f"ssoSessionIdleTimeout={cur_idle}")
    else:
        out["ssoSessionIdleTimeout"] = cur_idle
        left.append(f"ssoSessionIdleTimeout={cur_idle}")

    # Token lifespans: shorter is stricter
    for key in ("accessTokenLifespan", "ssoSessionMaxLifespan"):
        want = _int_or(desired.get(key), 0)
        cur = _int_or(existing.get(key), 0)
        if cur <= 0:
            out[key] = want
            changed.append(f"{key}:{cur}->{want}")
        elif want > 0 and cur < want:
            out[key] = cur
            left.append(f"{key}={cur} (kept stricter than {want})")
        elif want > 0 and want < cur:
            out[key] = want
            changed.append(f"{key}:{cur}->{want}")
        else:
            out[key] = cur or want
            left.append(f"{key}={out[key]}")

    # revokeRefreshToken: true is stricter — never clear it
    cur_revoke = bool(existing.get("revokeRefreshToken"))
    want_revoke = bool(desired.get("revokeRefreshToken"))
    if cur_revoke:
        out["revokeRefreshToken"] = True
        if not want_revoke:
            left.append("revokeRefreshToken=true (kept)")
        else:
            left.append("revokeRefreshToken=true")
    else:
        out["revokeRefreshToken"] = want_revoke
        if want_revoke:
            changed.append("revokeRefreshToken:false->true")
        else:
            left.append("revokeRefreshToken=false")

    # sslRequired: never loosen
    cur_ssl = str(existing.get("sslRequired") or "")
    want_ssl = str(desired.get("sslRequired") or "external")
    rank = {"all": 3, "external": 2, "none": 1, "": 0}
    if rank.get(want_ssl, 0) >= rank.get(cur_ssl, 0):
        out["sslRequired"] = want_ssl
        if want_ssl != cur_ssl:
            changed.append(f"sslRequired:{cur_ssl}->{want_ssl}")
        else:
            left.append(f"sslRequired={cur_ssl}")
    else:
        out["sslRequired"] = cur_ssl
        left.append(f"sslRequired={cur_ssl} (kept stricter than {want_ssl})")

    if desired.get("permanentLockout") is False and existing.get("permanentLockout") is True:
        out["permanentLockout"] = True
        left.append("permanentLockout=true (kept)")
    else:
        out["permanentLockout"] = desired.get("permanentLockout", existing.get("permanentLockout"))

    # Apply other desired keys that we do not manage for loosening, without
    # overwriting unmanaged existing fields that desired does not name.
    for k, v in desired.items():
        if k in managed:
            continue
        if k in existing and k not in desired:
            continue
        out[k] = v

    return out, changed + ([f"left:{x}" for x in left] if left else [])


def merge_client_without_loosening(existing: dict, desired: dict) -> tuple[dict, list[str]]:
    """Never re-enable direct grants; never widen redirect/origin lists."""
    out = {**existing, **desired}
    changed: list[str] = []
    if existing.get("directAccessGrantsEnabled") is False:
        out["directAccessGrantsEnabled"] = False
        if desired.get("directAccessGrantsEnabled") is True:
            changed.append("left:directAccessGrantsEnabled=false (kept)")
        else:
            changed.append("directAccessGrantsEnabled=false")
    else:
        out["directAccessGrantsEnabled"] = False
        changed.append("directAccessGrantsEnabled:true->false")

    def _narrow(cur: list, want: list, label: str) -> list:
        cur_l = [str(x) for x in (cur or [])]
        want_l = [str(x) for x in (want or [])]
        # Keep intersection when current is a subset (stricter); otherwise replace with want
        # only if want does not introduce wildcards broader than cur.
        if cur_l and set(want_l) >= set(cur_l) and set(want_l) != set(cur_l):
            changed.append(f"left:{label}={cur_l} (kept narrower)")
            return cur_l
        if cur_l != want_l:
            changed.append(f"{label}:{cur_l}->{want_l}")
        return want_l

    out["redirectUris"] = _narrow(existing.get("redirectUris"), desired.get("redirectUris"), "redirectUris")
    out["webOrigins"] = _narrow(existing.get("webOrigins"), desired.get("webOrigins"), "webOrigins")
    attrs = {**(existing.get("attributes") or {}), **(desired.get("attributes") or {})}
    if str((existing.get("attributes") or {}).get("use.refresh.tokens", "")).lower() in {"true", "1"}:
        attrs["use.refresh.tokens"] = "true"
    out["attributes"] = attrs
    return out, changed

ADMIN_UI_GROUPS_MAPPER = "groups"
# What the console role map (sidecar identity/console_role_map.py) reads: group names, not /paths, in
# the claim ``groups`` of the access token the sidecar verifies (and the ID token / userinfo).
ADMIN_UI_GROUPS_CONFIG = {
    "claim.name": "groups",
    "full.path": "false",
    "access.token.claim": "true",
    "id.token.claim": "true",
    "userinfo.token.claim": "true",
}


def admin_ui_groups_mapper_representation() -> dict:
    return {
        "name": ADMIN_UI_GROUPS_MAPPER,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "consentRequired": False,
        "config": dict(ADMIN_UI_GROUPS_CONFIG),
    }


def ensure_admin_ui_groups_mapper(admin_api: str, token: str, internal_id: str, mappers: list[dict]) -> str:
    """Give the admin-ui client a ``groups`` claim with the user's directory groups (F4).

    Only this job can: it runs as the master admin. The sidecar's directory client has no
    view-clients (and must not: it could read client secrets), so it cannot see or fix this mapper.
    Created when missing, corrected in place when its settings drifted, replaced when a mapper of
    another kind holds the name. Returns created / updated / replaced / unchanged.
    """
    models = f"{admin_api}/clients/{internal_id}/protocol-mappers/models"
    want = admin_ui_groups_mapper_representation()
    current = next((m for m in mappers if m.get("name") == ADMIN_UI_GROUPS_MAPPER), None)
    outcome = "created"
    if current is not None:
        cur_cfg = current.get("config") or {}
        same_kind = current.get("protocolMapper") == want["protocolMapper"]
        if same_kind and all(str(cur_cfg.get(k, "")).lower() == v for k, v in ADMIN_UI_GROUPS_CONFIG.items()):
            return "unchanged"
        mid = current.get("id")
        if same_kind and mid:
            body = {**current, **want, "id": mid, "config": {**cur_cfg, **ADMIN_UI_GROUPS_CONFIG}}
            code, raw = _req(f"{models}/{mid}", "PUT", token=token, data=body)
            if code not in (200, 204):
                raise SystemExit(f"Update admin-ui groups mapper failed: HTTP {code} {raw}")
            return "updated"
        if mid:
            code, raw = _req(f"{models}/{mid}", "DELETE", token=token)
            if code not in (200, 204):
                raise SystemExit(f"Remove admin-ui mapper named groups (wrong kind) failed: HTTP {code} {raw}")
        outcome = "replaced"
    code, raw = _req(models, "POST", token=token, data=want)
    if code not in (201, 204):
        raise SystemExit(f"Add admin-ui groups mapper failed: HTTP {code} {raw}")
    return outcome


def directory_client_representation(client_id: str, secret: str) -> dict:
    """Confidential service-account client for sidecar directory federation (F-168)."""
    return {
        "clientId": client_id,
        "name": client_id,
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "secret": secret,
        "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "authorizationServicesEnabled": False,
        "fullScopeAllowed": False,
    }


def ensure_directory_client(base: str, token: str, realm: str) -> None:
    """Create or update the scoped directory client and grant realm-management roles.

    The sidecar uses this client (client_credentials) instead of the master admin password.
    Secret comes from KEYCLOAK_DIRECTORY_CLIENT_SECRET (minted into secrets/sidecar.env).
    """
    client_id = (os.environ.get("KEYCLOAK_DIRECTORY_CLIENT_ID") or "ai-swg-directory").strip() or "ai-swg-directory"
    secret = (os.environ.get("KEYCLOAK_DIRECTORY_CLIENT_SECRET") or "").strip()
    if not secret:
        print(
            "KEYCLOAK_DIRECTORY_CLIENT_SECRET unset: skipping directory client "
            "(Directory settings need SSO to restart once)"
        )
        return
    admin_api = f"{base.rstrip('/')}/admin/realms/{realm}"
    q = urllib.parse.urlencode({"clientId": client_id})
    code, raw = _req(f"{admin_api}/clients?{q}", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List directory clients failed: HTTP {code} {raw}")
    existing = json.loads(raw) if raw.strip() else []
    rep = directory_client_representation(client_id, secret)
    if existing:
        cid = existing[0]["id"]
        merged = {**existing[0], **rep}
        code2, raw2 = _req(f"{admin_api}/clients/{cid}", "PUT", token=token, data=merged)
        if code2 not in (200, 204):
            raise SystemExit(f"Update directory client failed: HTTP {code2} {raw2}")
        print(f"Updated directory client {client_id!r} ({cid})")
        internal_id = cid
    else:
        code2, raw2 = _req(f"{admin_api}/clients", "POST", token=token, data=rep)
        if code2 not in (201, 204):
            raise SystemExit(f"Create directory client failed: HTTP {code2} {raw2}")
        code3, raw3 = _req(f"{admin_api}/clients?{q}", "GET", token=token)
        if code3 != 200:
            raise SystemExit(f"Re-fetch directory client failed: HTTP {code3} {raw3}")
        internal_id = json.loads(raw3)[0]["id"]
        print(f"Created directory client {client_id!r} ({internal_id})")

    # Service account needs realm-management roles for user-storage components in this realm.
    sa_url = f"{admin_api}/clients/{internal_id}/service-account-user"
    code, raw = _req(sa_url, "GET", token=token)
    if code != 200:
        raise SystemExit(f"Directory service-account user failed: HTTP {code} {raw}")
    sa_id = json.loads(raw).get("id")
    if not sa_id:
        raise SystemExit("Directory service-account user has no id")

    # Realm-management roles (F-168 / W3-K r3). manage-realm is required: Keycloak has no
    # narrower role for creating/updating components, and LDAP user storage providers are
    # components — without it, saving directory settings breaks. The rest stays least-privilege
    # for users/groups/realm view. Net effect versus master admin password: a realm-scoped
    # service account; no master-realm client and no KEYCLOAK_ADMIN_PASSWORD in the sidecar.
    # Documented set (asserted in tests/scripts/test_w3_k_r2_keycloak_groups_and_roles.py):
    # manage-realm, manage-users, view-users, query-users, query-groups, view-realm.
    cq = urllib.parse.urlencode({"clientId": "realm-management"})
    code, raw = _req(f"{admin_api}/clients?{cq}", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List realm-management client failed: HTTP {code} {raw}")
    rm_clients = json.loads(raw) if raw.strip() else []
    if not rm_clients:
        raise SystemExit("realm-management client not found")
    rm_id = rm_clients[0]["id"]
    code, raw = _req(f"{admin_api}/clients/{rm_id}/roles", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List realm-management roles failed: HTTP {code} {raw}")
    by_name = {r["name"]: r for r in json.loads(raw)}
    want = (
        "manage-realm",
        "manage-users",
        "view-users",
        "query-users",
        "query-groups",
        "view-realm",
    )
    to_map = []
    for name in want:
        role = by_name.get(name)
        if role:
            to_map.append({"id": role["id"], "name": role["name"]})
    if not to_map:
        raise SystemExit("No realm-management roles found for the directory client")
    code2, raw2 = _req(
        f"{admin_api}/users/{sa_id}/role-mappings/clients/{rm_id}",
        "POST",
        token=token,
        data=to_map,
    )
    if code2 not in (200, 204):
        raise SystemExit(f"Assign directory client roles failed: HTTP {code2} {raw2}")
    # fullScopeAllowed=False: Keycloak puts a client role into this client's token only when the
    # service account holds it AND the client's scope mappings include it. Without this mapping the
    # token carries no realm-management role and every Directory call gets 403 (W5 lab sitting).
    # The same six roles, nothing wider; full scope stays off.
    code3, raw3 = _req(
        f"{admin_api}/clients/{internal_id}/scope-mappings/clients/{rm_id}",
        "POST",
        token=token,
        data=to_map,
    )
    if code3 not in (200, 204):
        raise SystemExit(f"Directory client scope mapping failed: HTTP {code3} {raw3}")
    print(f"Directory client roles: {[r['name'] for r in to_map]} (granted and in token scope)")


def assert_sso_recheck_ready(realm: dict, client: dict) -> None:
    """Refuse a realm/client that cannot support the console's 5-minute SSO re-check."""
    idle = int(realm.get("ssoSessionIdleTimeout") or 0)
    if idle < SSO_RECHECK_SECONDS:
        raise SystemExit(
            f"realm ssoSessionIdleTimeout={idle} is below the {SSO_RECHECK_SECONDS}s SSO re-check"
        )
    attrs = client.get("attributes") or {}
    refresh = str(attrs.get("use.refresh.tokens", "")).strip().lower()
    if refresh not in {"true", "1", "yes"}:
        raise SystemExit("admin-ui client must issue refresh tokens (use.refresh.tokens=true)")


def _apply_realm(base: str, token: str, realm: str) -> dict:
    settings = realm_settings()
    code, raw = _req(f"{base}/admin/realms/{realm}", "GET", token=token)
    if code == 404:
        body = {"realm": realm, **settings}
        code2, raw2 = _req(f"{base}/admin/realms", "POST", token=token, data=body)
        if code2 not in (201, 204):
            raise SystemExit(f"Create realm failed: HTTP {code2} {raw2}")
        print(f"Created realm {realm!r}")
        return body
    if code != 200:
        raise SystemExit(f"Realm check failed: HTTP {code} {raw}")
    existing = json.loads(raw) if raw.strip() else {}
    merged, report = merge_realm_without_loosening(existing, settings)
    merged["realm"] = realm
    code2, raw2 = _req(f"{base}/admin/realms/{realm}", "PUT", token=token, data=merged)
    if code2 not in (200, 204):
        raise SystemExit(f"Update realm failed: HTTP {code2} {raw2}")
    print(f"Updated realm {realm!r}: {', '.join(report) if report else 'no security field changes'}")
    return merged


def _master_user_from_env(env) -> str:
    """The bootstrap admin name: what the keycloak-init container gets from secrets/keycloak.env
    (KEYCLOAK_ADMIN, the name Keycloak itself was started with), unless the caller names one."""
    for key in ("KEYCLOAK_MASTER_USER", "KEYCLOAK_ADMIN", "KEYCLOAK_ADMIN_USER"):
        value = (env.get(key) or "").strip()
        if value:
            return value
    return "admin"


def _master_password(env, password_file: str = "") -> str:
    """The master password from a file when one is named, else from the environment."""
    if password_file:
        with open(password_file, encoding="utf-8") as f:
            return f.read().rstrip("\r\n")
    return env.get("KEYCLOAK_MASTER_PASSWORD") or env.get("KEYCLOAK_ADMIN_PASSWORD") or ""


def _refuse_password_argument(argv: list[str]) -> None:
    """`--master-password VALUE` put the password in this process's arguments, readable by
    other users of the host. Refused, without echoing what was given: the argument itself and
    anything that looks like a shortened form of it (which argparse would otherwise report
    as unrecognized, value included)."""
    for arg in argv:
        name = arg.split("=", 1)[0]
        if name.startswith("--master-p") and name != "--master-password-file":
            raise SystemExit(
                "refused: --master-password puts the password on the command line. Pass it through the "
                "environment (KEYCLOAK_MASTER_PASSWORD or KEYCLOAK_ADMIN_PASSWORD) or --master-password-file."
            )


def main() -> None:
    p = argparse.ArgumentParser(description="Configure Keycloak for AI-SWG admin UI.", allow_abbrev=False)
    p.add_argument(
        "--base-url",
        default=os.environ.get("KEYCLOAK_URL", "http://localhost:8090").rstrip("/"),
        help="Keycloak base URL (default: KEYCLOAK_URL or http://localhost:8090; unified compose maps host 8090→8080).",
    )
    p.add_argument(
        "--master-user",
        default=_master_user_from_env(os.environ),
        help="Master realm admin name (default: KEYCLOAK_MASTER_USER, KEYCLOAK_ADMIN, KEYCLOAK_ADMIN_USER, admin)",
    )
    p.add_argument(
        "--master-password-file",
        default="",
        help="File holding the master realm admin password (default: the environment, "
        "KEYCLOAK_MASTER_PASSWORD or KEYCLOAK_ADMIN_PASSWORD). The password is never an argument.",
    )
    p.add_argument("--realm", default="ai-swg")
    p.add_argument("--client-id", default="admin-ui", dest="client_id")
    p.add_argument("--test-user", default="admin")
    p.add_argument("--test-email", default="admin@ai-swg.local")
    p.add_argument(
        "--test-password",
        default=os.environ.get("LDAP_TEST_PASSWORD", os.environ.get("KEYCLOAK_TEST_USER_PASSWORD", "")),
        help="Realm smoke-test user password (env: LDAP_TEST_PASSWORD)",
    )
    _refuse_password_argument(sys.argv[1:])
    args = p.parse_args()
    try:
        args.master_password = _master_password(os.environ, args.master_password_file)
    except OSError as exc:
        p.error(f"cannot read --master-password-file: {exc.strerror or 'unreadable'}")
    if not args.master_password:
        p.error("KEYCLOAK_MASTER_PASSWORD (or KEYCLOAK_ADMIN_PASSWORD, or --master-password-file) is required")
    # The appliance has no smoke-test user: Setup keeps only a bcrypt hash of the
    # admin password and the Admin UI logs in through the sidecar (local login).
    # Without a test password, configure realm, roles and client only.
    create_test_user = bool((args.test_password or "").strip())

    base = args.base_url.rstrip("/")
    token = master_token(base, args.master_user, args.master_password)
    realm = args.realm
    admin_api = f"{base}/admin/realms/{realm}"

    realm_rep = _apply_realm(base, token, realm)

    code, raw = _req(f"{admin_api}/roles/superadmin", "GET", token=token)
    if code == 404:
        code2, raw2 = _req(
            f"{admin_api}/roles",
            "POST",
            token=token,
            data={"name": "superadmin", "description": "AI-SWG full admin (sidecar superadmin RBAC)"},
        )
        if code2 not in (201, 204):
            raise SystemExit(f"Create role superadmin failed: HTTP {code2} {raw2}")
        print("Created realm role superadmin")
    elif code == 200:
        print("Realm role superadmin already exists")
    else:
        raise SystemExit(f"Role superadmin check failed: HTTP {code} {raw}")

    q = urllib.parse.urlencode({"clientId": args.client_id})
    code, raw = _req(f"{admin_api}/clients?{q}", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List clients failed: HTTP {code} {raw}")
    existing = json.loads(raw) if raw.strip() else []
    redirect_uris, web_origins = admin_ui_client_urls(os.environ.get("ADMIN_UI_ORIGIN"))
    client_rep = admin_ui_client_representation(
        client_id=args.client_id,
        redirect_uris=redirect_uris,
        web_origins=web_origins,
    )
    assert_sso_recheck_ready(realm_rep, client_rep)
    if existing:
        cid = existing[0]["id"]
        merged, creport = merge_client_without_loosening(existing[0], client_rep)
        code2, raw2 = _req(f"{admin_api}/clients/{cid}", "PUT", token=token, data=merged)
        if code2 not in (200, 204):
            raise SystemExit(f"Update client failed: HTTP {code2} {raw2}")
        print(f"Updated client {args.client_id!r} ({cid}): {', '.join(creport) if creport else 'unchanged'}")
        internal_id = cid
        assert_sso_recheck_ready(realm_rep, merged)
    else:
        code2, raw2 = _req(f"{admin_api}/clients", "POST", token=token, data=client_rep)
        if code2 not in (201, 204):
            raise SystemExit(f"Create client failed: HTTP {code2} {raw2}")
        code3, raw3 = _req(f"{admin_api}/clients?{q}", "GET", token=token)
        if code3 != 200:
            raise SystemExit(f"Re-fetch client failed: HTTP {code3} {raw3}")
        created = json.loads(raw3)
        internal_id = created[0]["id"]
        print(f"Created client {args.client_id!r} ({internal_id})")

    code, raw = _req(f"{admin_api}/clients/{internal_id}/protocol-mappers/models", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List protocol mappers failed: HTTP {code} {raw}")
    mappers = json.loads(raw) if raw.strip() else []
    # Replace legacy resolve-mapper (often left aud as account-only) with explicit audience mapper.
    for m in mappers:
        if m.get("name") == "ai-swg-audience-admin-ui":
            mid = m.get("id")
            if mid:
                dc, dr = _req(
                    f"{admin_api}/clients/{internal_id}/protocol-mappers/models/{mid}",
                    "DELETE",
                    token=token,
                )
                if dc not in (200, 204):
                    raise SystemExit(f"Remove legacy audience mapper failed: HTTP {dc} {dr}")
                print("Removed legacy mapper ai-swg-audience-admin-ui (replaced by audience-admin-ui).")
            break
    if not any(m.get("name") == "audience-admin-ui" for m in mappers):
        aud_mapper = {
            "name": "audience-admin-ui",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "consentRequired": False,
            "config": {
                "included.client.audience": args.client_id,
                "access.token.claim": "true",
                "id.token.claim": "false",
            },
        }
        code2, raw2 = _req(
            f"{admin_api}/clients/{internal_id}/protocol-mappers/models",
            "POST",
            token=token,
            data=aud_mapper,
        )
        if code2 not in (201, 204):
            raise SystemExit(f"Add audience mapper failed: HTTP {code2} {raw2}")
        print("Added audience-admin-ui mapper (access token aud includes client id for sidecar PyJWT).")
    else:
        print("Audience mapper audience-admin-ui already present")

    groups = ensure_admin_ui_groups_mapper(admin_api, token, internal_id, mappers)
    print(f"admin-ui groups claim mapper: {groups} (claim 'groups', group names, access/ID/userinfo token)")

    ensure_directory_client(base, token, realm)

    if not create_test_user:
        print("No test password given: realm, roles and client configured; no test user created.")
        return

    uq = urllib.parse.urlencode({"username": args.test_user, "exact": "true"})
    code, raw = _req(f"{admin_api}/users?{uq}", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List users failed: HTTP {code} {raw}")
    users = json.loads(raw) if raw.strip() else []
    user_payload = {
        "username": args.test_user,
        "enabled": True,
        "email": args.test_email,
        "emailVerified": True,
        "firstName": "Admin",
        "lastName": "User",
        "requiredActions": [],
    }
    if users:
        uid = users[0]["id"]
        merged_u = {**users[0], **user_payload}
        code2, raw2 = _req(f"{admin_api}/users/{uid}", "PUT", token=token, data=merged_u)
        if code2 not in (200, 204):
            raise SystemExit(f"Update user failed: HTTP {code2} {raw2}")
        print(f"Updated user {args.test_user!r} ({uid})")
    else:
        code2, raw2 = _req(f"{admin_api}/users", "POST", token=token, data=user_payload)
        if code2 not in (201, 204):
            raise SystemExit(f"Create user failed: HTTP {code2} {raw2}")
        code3, raw3 = _req(f"{admin_api}/users?{uq}", "GET", token=token)
        if code3 != 200:
            raise SystemExit(f"Re-fetch user failed: HTTP {code3} {raw3}")
        users = json.loads(raw3)
        uid = users[0]["id"]
        print(f"Created user {args.test_user!r} ({uid})")

    code, raw = _req(
        f"{admin_api}/users/{uid}/reset-password",
        "PUT",
        token=token,
        data={"type": "password", "value": args.test_password, "temporary": False},
    )
    if code not in (200, 204):
        raise SystemExit(f"Set password failed: HTTP {code} {raw}")

    code, raw = _req(f"{admin_api}/roles", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List roles failed: HTTP {code} {raw}")
    all_roles = {r["name"]: r for r in json.loads(raw)}
    to_map = []
    if "superadmin" in all_roles:
        to_map.append({"id": all_roles["superadmin"]["id"], "name": "superadmin"})
    dr = f"default-roles-{realm}"
    if dr in all_roles:
        to_map.append({"id": all_roles[dr]["id"], "name": dr})
    if not to_map:
        raise SystemExit("Could not resolve superadmin or default realm roles for mapping")
    code2, raw2 = _req(
        f"{admin_api}/users/{uid}/role-mappings/realm",
        "POST",
        token=token,
        data=to_map,
    )
    if code2 not in (200, 204):
        raise SystemExit(f"Assign realm roles failed: HTTP {code2} {raw2}")
    print(f"Assigned realm roles: {[r['name'] for r in to_map]}")

    print("\nDone. Next steps:")
    print("  1. Open the Admin UI on the management address → Sign in with Keycloak")
    print(f"  2. Log in as {args.test_user!r} with the test password you set (realm {realm})")
    print(
        "  3. Sidecar OIDC issuer follows Keycloak KC_HOSTNAME; OIDC_JWKS_URL remains the "
        "in-container Keycloak endpoint."
    )


if __name__ == "__main__":
    main()
