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


# --- W9-4: company identity provider (Keycloak OIDC brokering) ---------------------------------
#
# Design: docs/design/w9-4-idp-broker.md §3. The sidecar never holds an identity-provider role
# (path (a)): it stages the requested provider, and this script applies it as the realm admin
# (--apply-broker-request FILE) or Tests it from the management egress (--test-broker-request FILE).
# Every request is re-validated here (parse_broker_request). The address checks are shared with the
# sidecar: sidecar/app/identity/broker_host.py, mounted read-only at /scripts/broker_host.py.


def _load_broker_host():
    """The shared numeric-host refusal: next to this script in keycloak-init, else the checkout."""
    import importlib.util
    from pathlib import Path

    here = Path(__file__).resolve()
    candidates = [here.parent / "broker_host.py"]
    if len(here.parents) > 2:
        candidates.append(here.parents[2] / "sidecar" / "app" / "identity" / "broker_host.py")
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location("amastan_broker_host", path)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    return None


_broker_host = _load_broker_host()
if _broker_host is not None:
    refused_host_reason = _broker_host.refused_host_reason
    numeric_host_address = _broker_host.numeric_host_address
    address_refused_reason = _broker_host.address_refused_reason
    embedded_ipv4 = _broker_host.embedded_ipv4
else:  # fail closed: without the shared check no provider address is accepted

    def refused_host_reason(host: str) -> str | None:  # type: ignore[misc]
        return "the shared address check (broker_host.py) is missing"

    def numeric_host_address(host: str):  # type: ignore[misc]
        return None

    def address_refused_reason(ip) -> str | None:  # type: ignore[misc]
        return "the shared address check (broker_host.py) is missing"

    def embedded_ipv4(addr):  # type: ignore[misc]
        return []


BROKER_FIRST_LOGIN_FLOW_ALIAS = "amastan-first-broker-login"
BROKER_GROUPS_ATTRIBUTE = "amastan_idp_groups"
BROKER_ALIAS_CLAIM = "identity_provider"
BROKER_GROUPS_CLAIM = "idp_groups"
BROKER_TRUSTSTORE_DIR = "/opt/amastan/truststore"
BROKER_TEST_TIMEOUT_SECONDS = 10.0
BROKER_TEST_MAX_BYTES = 1024 * 1024
_BROKER_CREATE_IF_UNIQUE = "idp-create-user-if-unique"
_BROKER_LINKING_AUTHENTICATORS = frozenset(
    {
        "idp-auto-link",
        "idp-confirm-link",
        "idp-email-verification",
        "idp-username-password-form",
        "idp-detect-existing-broker-user",
        "idp-confirm-override-link",
        "idp-review-profile",
    }
)
_BROKER_URL_FIELDS = ("issuer", "authorization_url", "token_url", "jwks_url")
_BROKER_SETTINGS_KEYS = frozenset({"alias", "display_name", *_BROKER_URL_FIELDS, "client_id", "client_secret"})
_BROKER_TOP_KEYS = frozenset({"revision", "alias", "present", "enabled", "settings"})
_BROKER_MAX_REVISION = 10**12 - 1


def validate_broker_alias(alias) -> str:
    """``^[a-z][a-z0-9-]{1,30}[a-z0-9]$``: no '/', so '<alias>/<group>' is unambiguous; never
    containing 'ldap' (the Directory list labels such users LDAP); never 'master'."""
    import re

    a = alias if isinstance(alias, str) else ""
    if not re.match(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$", a) or "ldap" in a or a == "master":
        raise ValueError("alias: 3 to 32 lower-case letters, digits or '-'; not 'master', not containing 'ldap'")
    return a


def _broker_url(field: str, value) -> str:
    """https, a host, no credentials, no fragment, no refused address literal, no dotless name."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field}: required")
    raw = value.strip()
    try:
        parts = urllib.parse.urlsplit(raw)
        host = parts.hostname or ""
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"{field}: not a readable URL") from exc
    if parts.scheme.lower() != "https":
        raise ValueError(f"{field}: must use https")
    if not host:
        raise ValueError(f"{field}: has no host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(f"{field}: must not carry a user name or password")
    if parts.fragment or "#" in raw:
        raise ValueError(f"{field}: must not carry a fragment")
    reason = refused_host_reason(host)
    if reason:
        raise ValueError(f"{field}: refused host {host} ({reason})")
    if numeric_host_address(host) is None and "." not in host.rstrip("."):
        raise ValueError(f"{field}: refused host {host} (a name without a dot: an internal service name)")
    return raw


def broker_identity_provider_representation(
    *,
    alias: str,
    display_name: str,
    issuer: str,
    authorization_url: str,
    token_url: str,
    jwks_url: str,
    client_id: str,
    client_secret: str,
    enabled: bool = False,
) -> dict:
    """The Keycloak OIDC identity provider (§3.2). No mapper, no token store, no email trust."""
    urls = {f: _broker_url(f, v) for f, v in zip(_BROKER_URL_FIELDS, (issuer, authorization_url, token_url, jwks_url))}
    return {
        "alias": validate_broker_alias(alias),
        "displayName": str(display_name or alias),
        "providerId": "oidc",
        "enabled": bool(enabled),
        "trustEmail": False,
        "storeToken": False,
        "addReadTokenRoleOnCreate": False,
        "linkOnly": False,
        "authenticateByDefault": False,
        "hideOnLogin": False,
        "firstBrokerLoginFlowAlias": BROKER_FIRST_LOGIN_FLOW_ALIAS,
        "config": {
            "issuer": urls["issuer"],
            "authorizationUrl": urls["authorization_url"],
            "tokenUrl": urls["token_url"],
            "jwksUrl": urls["jwks_url"],
            "useJwksUrl": "true",
            "validateSignature": "true",
            "pkceEnabled": "true",
            "pkceMethod": "S256",
            "clientId": str(client_id),
            "clientSecret": str(client_secret),
            "clientAuthMethod": "client_secret_basic",
            "defaultScope": "openid profile email",
            "syncMode": "FORCE",
            "hideOnLoginPage": "false",
        },
    }


def broker_first_login_flow_representation() -> dict:
    """Our own first-broker-login flow: create a new user or refuse; never link (T4, T6)."""
    return {
        "alias": BROKER_FIRST_LOGIN_FLOW_ALIAS,
        "description": "Amastan: create a new user for a company sign-in, never link to an existing one",
        "providerId": "basic-flow",
        "topLevel": True,
        "builtIn": False,
        "executions": [{"authenticator": _BROKER_CREATE_IF_UNIQUE, "requirement": "REQUIRED"}],
    }


def broker_flow_offences(executions: list[dict]) -> list[str]:
    """What is wrong with the live executions of our flow (empty when it is exactly ours)."""
    out: list[str] = []
    for e in executions or []:
        provider = str(e.get("providerId") or e.get("authenticator") or "")
        if e.get("authenticationFlow") or e.get("subFlow"):
            out.append(f"sub-flow {e.get('displayName') or '?'}")
        elif provider in _BROKER_LINKING_AUTHENTICATORS:
            out.append(f"linking step {provider}")
        elif provider != _BROKER_CREATE_IF_UNIQUE:
            out.append(f"extra step {provider or '?'}")
        elif str(e.get("requirement")) != "REQUIRED":
            out.append(f"{provider} is {e.get('requirement')}, not REQUIRED")
    if not out and len(executions or []) != 1:
        out.append(f"{len(executions or [])} steps, expected exactly one")
    return out


def broker_mapper_representations(alias: str) -> list[dict]:
    """Exactly two IdP mappers (Q6): upstream groups into an admin-only attribute, and the username
    template ``<alias>.<sub>`` (never equal to a local or LDAP username). No role or group mapper."""
    return [
        {
            "name": "amastan-idp-groups",
            "identityProviderAlias": alias,
            "identityProviderMapper": "oidc-user-attribute-idp-mapper",
            "config": {"claim": "groups", "user.attribute": BROKER_GROUPS_ATTRIBUTE, "syncMode": "FORCE"},
        },
        {
            "name": "amastan-username",
            "identityProviderAlias": alias,
            "identityProviderMapper": "oidc-username-idp-mapper",
            "config": {"template": "${ALIAS}.${CLAIM.sub}", "target": "LOCAL", "syncMode": "IMPORT"},
        },
    ]


def admin_ui_auth_time_mapper_representation() -> dict:
    """``auth_time`` in the admin-ui access token, explicitly (the brokered exchange needs it, §6)."""
    return {
        "name": "auth-time",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usersessionmodel-note-mapper",
        "consentRequired": False,
        "config": {
            "user.session.note": "AUTH_TIME",
            "claim.name": "auth_time",
            "jsonType.label": "long",
            "access.token.claim": "true",
            "id.token.claim": "false",
            "userinfo.token.claim": "false",
        },
    }


def admin_ui_broker_claim_mapper_representations() -> list[dict]:
    """The admin-ui broker claim set, exactly {identity_provider, idp_groups, auth_time} (R2e)."""
    return [
        {
            "name": "identity-provider",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usersessionmodel-note-mapper",
            "consentRequired": False,
            "config": {
                "user.session.note": "identity_provider",
                "claim.name": BROKER_ALIAS_CLAIM,
                "jsonType.label": "String",
                "access.token.claim": "true",
                "id.token.claim": "false",
                "userinfo.token.claim": "false",
            },
        },
        {
            "name": "idp-groups",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-attribute-mapper",
            "consentRequired": False,
            "config": {
                "user.attribute": BROKER_GROUPS_ATTRIBUTE,
                "claim.name": BROKER_GROUPS_CLAIM,
                "jsonType.label": "String",
                "multivalued": "true",
                "aggregate.attrs": "false",
                "access.token.claim": "true",
                "id.token.claim": "false",
                "userinfo.token.claim": "false",
            },
        },
        admin_ui_auth_time_mapper_representation(),
    ]


def broker_user_profile_attribute() -> dict:
    """The imported upstream groups: admin-only, so a user can neither see nor edit them (T7)."""
    return {
        "name": BROKER_GROUPS_ATTRIBUTE,
        "displayName": "Company provider groups",
        "multivalued": True,
        "permissions": {"view": ["admin"], "edit": ["admin"]},
        "validations": {},
        "annotations": {},
    }


def _broker_int(value, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= _BROKER_MAX_REVISION:
        raise ValueError(f"{what} must be a positive integer")
    return value


def _parse_broker_doc(doc, *, test: bool) -> dict:
    if not isinstance(doc, dict) or set(doc) - _BROKER_TOP_KEYS:
        raise ValueError("broker request has unexpected fields")
    revision = _broker_int(doc.get("revision"), "revision")
    alias = validate_broker_alias(doc.get("alias"))
    present, enabled = doc.get("present"), doc.get("enabled")
    if not isinstance(present, bool) or not isinstance(enabled, bool):
        raise ValueError("present and enabled must be true or false")
    out = {"revision": revision, "alias": alias, "present": present, "enabled": enabled}
    if not present:
        if enabled or doc.get("settings") is not None:
            raise ValueError("a removal carries no settings and is never enabled")
        return out
    settings = doc.get("settings")
    if not isinstance(settings, dict) or set(settings) - _BROKER_SETTINGS_KEYS:
        raise ValueError("settings have unexpected fields")
    if settings.get("alias", alias) != alias:
        raise ValueError("settings alias does not match the request alias")
    if test and "client_secret" in settings:
        raise ValueError("a Test request never carries the client secret")
    clean = {"alias": alias}
    for field in _BROKER_URL_FIELDS:
        clean[field] = _broker_url(field, settings.get(field))
    for field in ("display_name", "client_id"):
        value = settings.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 255:
            raise ValueError(f"{field}: required text")
        clean[field] = value.strip()
    if not test:
        secret = settings.get("client_secret")
        if not isinstance(secret, str) or not secret or len(secret) > 512:
            raise ValueError("client_secret: required")
        clean["client_secret"] = secret
    out["settings"] = clean
    return out


def parse_broker_request(doc) -> dict:
    """Re-validate the staged apply request (the console could be compromised): same rules as the
    sidecar save, extra keys refused, no TLS switch, no role or mapper field."""
    return _parse_broker_doc(doc, test=False)


def parse_broker_test_request(doc) -> dict:
    """The Test request: the same settings, never the client secret."""
    return _parse_broker_doc(doc, test=True)


def broker_apply_summary(request, *, state: str, detail: str = "") -> dict:
    """The one line printed for the host agent. Never the secret, even if ``detail`` has it."""
    doc = request if isinstance(request, dict) else {}
    settings = doc.get("settings") if isinstance(doc.get("settings"), dict) else {}
    secret = settings.get("client_secret") if isinstance(settings.get("client_secret"), str) else ""
    text = str(detail or "")
    if secret:
        text = text.replace(secret, "[redacted]")
    return {
        "alias": doc.get("alias"),
        "revision": doc.get("revision"),
        "state": state,
        "detail": text[:300],
    }


def broker_tls_context(truststore_dir: str | None = None):
    """CERT_REQUIRED and host name checked, system CAs plus the PEM files of the Keycloak
    truststore directory (Q4), so the Test trusts exactly what sign-in trusts. No switch."""
    import ssl
    from pathlib import Path

    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if truststore_dir:
        folder = Path(truststore_dir)
        if folder.is_dir():
            for path in sorted(folder.iterdir()):
                if path.suffix.lower() in (".pem", ".crt", ".cer") and path.is_file():
                    try:
                        ctx.load_verify_locations(cafile=str(path))
                    except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError
                        print(f"truststore: {path.name} not loaded ({type(exc).__name__})", file=sys.stderr)
    return ctx


def _hex_le_ipv4(text: str):
    import ipaddress

    raw = bytes.fromhex(text)
    if len(raw) != 4:
        raise ValueError("not an IPv4 field")
    return ipaddress.IPv4Address(raw[::-1])


def local_networks_from_routes(text: str) -> list[str]:
    """Connected IPv4 networks of this container (``/proc/net/route``): no default route, no route
    through a gateway, no loopback. Unreadable lines give nothing."""
    import ipaddress

    out: list[str] = []
    for line in (text or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[0] == "lo":
            continue
        try:
            dest, flags, mask = _hex_le_ipv4(fields[1]), int(fields[3], 16), _hex_le_ipv4(fields[7])
            net = ipaddress.IPv4Network(f"{dest}/{mask}", strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0 or flags & 0x2:
            continue
        if str(net) not in out:
            out.append(str(net))
    return out


def local_networks_from_ipv6_routes(text: str) -> list[str]:
    """Connected IPv6 networks (``/proc/net/ipv6_route``): no default, gateway, host (/128),
    multicast or loopback route. Unreadable lines give nothing."""
    import ipaddress

    out: list[str] = []
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) != 10 or fields[9] == "lo" or len(fields[0]) != 32:
            continue
        try:
            dest = ipaddress.IPv6Address(bytes.fromhex(fields[0]))
            plen, flags = int(fields[1], 16), int(fields[8], 16)
            net = ipaddress.IPv6Network(f"{dest}/{plen}", strict=False)
        except ValueError:
            continue
        if not 0 < plen < 128 or flags & 0x2 or net.is_multicast:
            continue
        if str(net) not in out:
            out.append(str(net))
    return out


def _broker_failed(revision, detail: str) -> dict:
    return {"state": "failed", "ok": False, "revision": revision, "detail": detail}


def _answer_refusal(host: str, answer: str, nets) -> str | None:
    import ipaddress

    try:
        addr = ipaddress.ip_address(str(answer).split("%", 1)[0])
    except ValueError:
        return f"refused: {host} answered something that is not an address"
    reason = address_refused_reason(addr)
    if reason:
        return f"refused: {host} resolves to {addr}, {reason}"
    inner = embedded_ipv4(addr) if addr.version == 6 else []
    for candidate in [addr, *inner]:
        if any(candidate in net for net in nets):
            return f"refused: {host} resolves to {addr}, on an appliance network"
    return None


def broker_discovery_test(request: dict, *, resolve, fetch, local_networks) -> dict:
    """The Test (§7), in keycloak-init on the management egress. Every host of the four URLs is
    resolved once and every answer checked (the SIEM set, embedded IPv4, the appliance's own
    networks) before any fetch; the discovery fetch is pinned to the checked address, TLS
    verified, no redirect, <= 10 s and <= 1 MiB; issuer and the three URLs must match."""
    import ipaddress

    revision = request.get("revision")
    try:
        nets = [ipaddress.ip_network(n, strict=False) for n in (local_networks or ())]
    except ValueError:
        nets = []
    if not nets:
        return _broker_failed(revision, "the appliance networks could not be read, so addresses cannot be checked")
    settings = request["settings"]
    pinned: dict[str, str] = {}
    for field in _BROKER_URL_FIELDS:
        parts = urllib.parse.urlsplit(settings[field])
        host = parts.hostname or ""
        if host in pinned:
            continue
        literal = numeric_host_address(host)
        if literal is not None:
            answers = [str(literal)]
        else:
            try:
                answers = list(resolve(host, parts.port or 443))
            except (OSError, UnicodeError):
                return _broker_failed(revision, f"could not resolve {host}")
        if not answers:
            return _broker_failed(revision, f"could not resolve {host}")
        for answer in answers:
            refusal = _answer_refusal(host, answer, nets)
            if refusal:
                return _broker_failed(revision, refusal)
        pinned[host] = str(answers[0]).split("%", 1)[0]
    issuer = settings["issuer"]
    parts = urllib.parse.urlsplit(issuer)
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        status, headers, body = fetch(
            url,
            address=pinned[parts.hostname or ""],
            server_hostname=parts.hostname or "",
            timeout=BROKER_TEST_TIMEOUT_SECONDS,
            max_bytes=BROKER_TEST_MAX_BYTES,
            ssl_context=broker_tls_context(truststore_dir=BROKER_TRUSTSTORE_DIR),
        )
    except OSError as exc:
        import ssl

        if isinstance(exc, ssl.SSLCertVerificationError):
            return _broker_failed(revision, "the provider's certificate is not trusted (add its CA to the truststore)")
        return _broker_failed(revision, "could not reach the provider")
    except ValueError:
        return _broker_failed(revision, "the provider's answer was too large or unreadable")
    if 300 <= int(status) < 400:
        return _broker_failed(revision, f"the provider answered with a redirect (HTTP {status}); redirects are not followed")
    if int(status) != 200:
        return _broker_failed(revision, f"the provider answered HTTP {status}")
    try:
        doc = json.loads(body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else str(body))
    except (ValueError, UnicodeDecodeError):
        return _broker_failed(revision, "the discovery document is not valid JSON")
    if not isinstance(doc, dict):
        return _broker_failed(revision, "the discovery document is not a JSON object")
    if doc.get("issuer") != issuer:
        return _broker_failed(revision, "the issuer does not match the provider's discovery document")
    for key, field, label in (
        ("authorization_endpoint", "authorization_url", "authorization"),
        ("token_endpoint", "token_url", "token"),
        ("jwks_uri", "jwks_url", "jwks (keys)"),
    ):
        if doc.get(key) != settings[field]:
            return _broker_failed(revision, f"the {label} endpoint does not match the provider's discovery document")
    return {"state": "tested", "ok": True, "revision": revision, "detail": ""}


def _broker_resolve(host: str, port: int) -> list[str]:
    import socket

    seen: list[str] = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        addr = str(info[4][0])
        if addr not in seen:
            seen.append(addr)
    return seen


def _broker_fetch(url, *, address, server_hostname, timeout, max_bytes, ssl_context):
    """GET over TLS to ``address`` only (the checked one); SNI and certificate name are the host
    name. http.client never follows a redirect."""
    import http.client
    import socket
    import time

    parts = urllib.parse.urlsplit(url)
    port = parts.port or 443
    deadline = time.monotonic() + float(timeout)
    raw = socket.create_connection((address, port), timeout=timeout)
    try:
        tls = ssl_context.wrap_socket(raw, server_hostname=server_hostname)
    except BaseException:
        raw.close()
        raise
    conn = http.client.HTTPSConnection(server_hostname, port, timeout=timeout, context=ssl_context)
    conn.sock = tls
    try:
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn.request("GET", path, headers={"Host": parts.netloc, "Accept": "application/json"})
        tls.settimeout(max(0.1, deadline - time.monotonic()))
        resp = conn.getresponse()
        body = resp.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise ValueError("discovery document larger than the limit")
        return resp.status, dict(resp.getheaders()), body
    except http.client.HTTPException as exc:
        raise OSError("bad HTTP answer") from exc
    finally:
        conn.close()


def _ldap_targets(component) -> list[tuple[str, int]]:
    """Every (host, port) of the LDAP connection URL. Reads ``connectionUrl`` only, never the bind
    credential."""
    if not isinstance(component, dict) or component.get("providerId") != "ldap":
        return []
    raw = (component.get("config") or {}).get("connectionUrl")
    url_text = raw[0] if isinstance(raw, list) and raw else raw if isinstance(raw, str) else ""
    targets: list[tuple[str, int]] = []
    for part in str(url_text or "").split():
        try:
            u = urllib.parse.urlsplit(part)
            scheme = (u.scheme or "").lower()
            if scheme not in ("ldap", "ldaps") or not u.hostname:
                continue
            target = (u.hostname, int(u.port or (636 if scheme == "ldaps" else 389)))
        except ValueError:
            continue
        if target not in targets:
            targets.append(target)
    return targets


def _host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def directory_targets(component) -> dict:
    """Upgrade pre-check (§7.1, ruling R3b): the directory addresses only. The host dials them with
    the source bound to SWG_MGMT_IP (appliance-cli/internal/update/directory_probe.go); nothing
    connects from this container, whose source address is not the one the upgrade changes."""
    targets = _ldap_targets(component)
    return {"applicable": bool(targets), "targets": [_host_port(h, p) for h, p in targets]}


def directory_probe(component, *, connect, mgmt_ip: str) -> dict:
    """The probe body with its health-row sentence: can any address of the LDAP connection URL be
    reached? Any one answering is enough. Reads ``connectionUrl`` only, never the bind credential.
    The upgrade pre-check does not run it here (R3b): the host dials from SWG_MGMT_IP."""
    targets = _ldap_targets(component)
    if not targets:
        return {"applicable": False, "reachable": False, "unreached": [], "detail": ""}
    unreached: list[str] = []
    for host, port in targets:
        try:
            connect(host, port, 5.0)
        except OSError:
            unreached.append(f"{host}:{port}")
    reachable = len(unreached) < len(targets)
    detail = ""
    if not reachable:
        detail = (
            f"directory not reachable from the management address {mgmt_ip or '(not set)'}: "
            f"allow it in the firewall ({', '.join(unreached)})"
        )
    return {"applicable": True, "reachable": reachable, "unreached": unreached, "detail": detail}


# --- Live broker steps (realm admin; Lab G) ---


def _ensure_client_mapper(models: str, token: str, mappers: list[dict], want: dict) -> str:
    """Create, correct or replace one admin-ui protocol mapper by name."""
    current = next((m for m in mappers if m.get("name") == want["name"]), None)
    if current is not None:
        cur_cfg = current.get("config") or {}
        same_kind = current.get("protocolMapper") == want["protocolMapper"]
        if same_kind and all(str(cur_cfg.get(k, "")) == v for k, v in want["config"].items()):
            return "unchanged"
        mid = current.get("id")
        if same_kind and mid:
            body = {**current, **want, "id": mid, "config": {**cur_cfg, **want["config"]}}
            code, raw = _req(f"{models}/{mid}", "PUT", token=token, data=body)
            if code not in (200, 204):
                raise SystemExit(f"Update admin-ui mapper {want['name']} failed: HTTP {code} {raw}")
            return "updated"
        if mid:
            code, raw = _req(f"{models}/{mid}", "DELETE", token=token)
            if code not in (200, 204):
                raise SystemExit(f"Remove admin-ui mapper {want['name']} (wrong kind) failed: HTTP {code} {raw}")
    code, raw = _req(models, "POST", token=token, data=want)
    if code not in (201, 204):
        raise SystemExit(f"Add admin-ui mapper {want['name']} failed: HTTP {code} {raw}")
    return "created" if current is None else "replaced"


def _ensure_broker_flow(admin_api: str, token: str) -> None:
    alias = BROKER_FIRST_LOGIN_FLOW_ALIAS
    code, raw = _req(f"{admin_api}/authentication/flows", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List authentication flows failed: HTTP {code} {raw}")
    flows = json.loads(raw) if raw.strip() else []
    if not any(f.get("alias") == alias for f in flows):
        rep = {k: v for k, v in broker_first_login_flow_representation().items() if k != "executions"}
        code, raw = _req(f"{admin_api}/authentication/flows", "POST", token=token, data=rep)
        if code not in (201, 204):
            raise SystemExit(f"Create flow {alias} failed: HTTP {code} {raw}")
    execs_url = f"{admin_api}/authentication/flows/{urllib.parse.quote(alias)}/executions"
    code, raw = _req(execs_url, "GET", token=token)
    if code != 200:
        raise SystemExit(f"Read flow {alias} failed: HTTP {code} {raw}")
    execs = json.loads(raw) if raw.strip() else []
    if not execs:
        code, raw = _req(f"{execs_url}/execution", "POST", token=token, data={"provider": _BROKER_CREATE_IF_UNIQUE})
        if code not in (201, 204):
            raise SystemExit(f"Add {_BROKER_CREATE_IF_UNIQUE} to {alias} failed: HTTP {code} {raw}")
        code, raw = _req(execs_url, "GET", token=token)
        execs = json.loads(raw) if code == 200 and raw.strip() else []
    for e in execs:
        if e.get("providerId") == _BROKER_CREATE_IF_UNIQUE and e.get("requirement") != "REQUIRED":
            code, raw = _req(execs_url, "PUT", token=token, data={**e, "requirement": "REQUIRED"})
            if code not in (200, 202, 204):
                raise SystemExit(f"Set {alias} step REQUIRED failed: HTTP {code} {raw}")
    code, raw = _req(execs_url, "GET", token=token)
    execs = json.loads(raw) if code == 200 and raw.strip() else []
    offences = broker_flow_offences(execs)
    if offences:
        raise SystemExit(f"first broker login flow {alias} was changed: {'; '.join(offences)}")


def _ensure_broker_profile_attribute(admin_api: str, token: str) -> None:
    code, raw = _req(f"{admin_api}/users/profile", "GET", token=token)
    if code != 200:
        raise SystemExit(f"Read user profile failed: HTTP {code} {raw}")
    profile = json.loads(raw) if raw.strip() else {}
    attrs = [a for a in profile.get("attributes") or [] if a.get("name") != BROKER_GROUPS_ATTRIBUTE]
    current = next((a for a in profile.get("attributes") or [] if a.get("name") == BROKER_GROUPS_ATTRIBUTE), None)
    want = broker_user_profile_attribute()
    if current is not None and all(current.get(k) == v for k, v in want.items() if k in ("multivalued", "permissions")):
        return
    profile["attributes"] = attrs + [want]
    code, raw = _req(f"{admin_api}/users/profile", "PUT", token=token, data=profile)
    if code not in (200, 204):
        raise SystemExit(f"Update user profile failed: HTTP {code} {raw}")


def ensure_broker_static_objects(admin_api: str, token: str, internal_id: str, mappers: list[dict]) -> None:
    """§3.1, on every run: our first-broker-login flow (drift fails the run), the admin-only
    attribute, and the admin-ui broker claim set."""
    _ensure_broker_flow(admin_api, token)
    _ensure_broker_profile_attribute(admin_api, token)
    models = f"{admin_api}/clients/{internal_id}/protocol-mappers/models"
    for want in admin_ui_broker_claim_mapper_representations():
        _ensure_client_mapper(models, token, mappers, want)


def apply_broker_request(admin_api: str, token: str, req: dict) -> None:
    """Write the full requested revision: the provider and exactly its two mappers, or remove it."""
    alias = req["alias"]
    inst = f"{admin_api}/identity-provider/instances/{urllib.parse.quote(alias)}"
    if not req["present"]:
        code, raw = _req(inst, "DELETE", token=token)
        if code not in (200, 204, 404):
            raise SystemExit(f"Remove identity provider failed: HTTP {code} {raw}")
        return
    s = req["settings"]
    rep = broker_identity_provider_representation(
        alias=alias,
        display_name=s["display_name"],
        issuer=s["issuer"],
        authorization_url=s["authorization_url"],
        token_url=s["token_url"],
        jwks_url=s["jwks_url"],
        client_id=s["client_id"],
        client_secret=s["client_secret"],
        enabled=req["enabled"],
    )
    code, raw = _req(inst, "GET", token=token)
    if code == 404:
        code, raw = _req(f"{admin_api}/identity-provider/instances", "POST", token=token, data=rep)
        if code not in (201, 204):
            raise SystemExit(f"Create identity provider failed: HTTP {code}")
    elif code == 200:
        current = json.loads(raw) if raw.strip() else {}
        body = {**rep, "internalId": current.get("internalId")}
        code, raw = _req(inst, "PUT", token=token, data=body)
        if code not in (200, 204):
            raise SystemExit(f"Update identity provider failed: HTTP {code}")
    else:
        raise SystemExit(f"Read identity provider failed: HTTP {code}")
    code, raw = _req(f"{inst}/mappers", "GET", token=token)
    if code != 200:
        raise SystemExit(f"List identity provider mappers failed: HTTP {code} {raw}")
    live = json.loads(raw) if raw.strip() else []
    wanted = {m["name"]: m for m in broker_mapper_representations(alias)}
    for m in live:
        want = wanted.get(m.get("name"))
        if want and m.get("identityProviderMapper") == want["identityProviderMapper"] and all(
            str((m.get("config") or {}).get(k)) == v for k, v in want["config"].items()
        ):
            wanted.pop(m["name"])
            continue
        code, raw = _req(f"{inst}/mappers/{m.get('id')}", "DELETE", token=token)
        if code not in (200, 204):
            raise SystemExit(f"Remove identity provider mapper {m.get('name')} failed: HTTP {code} {raw}")
    for want in wanted.values():
        code, raw = _req(f"{inst}/mappers", "POST", token=token, data=want)
        if code not in (201, 204):
            raise SystemExit(f"Add identity provider mapper {want['name']} failed: HTTP {code} {raw}")


def _read_request_file(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.loads(fh.read(64 * 1024))


def _run_broker_apply(args) -> int:
    import contextlib

    try:
        raw = _read_request_file(args.apply_broker_request)
    except (OSError, ValueError):
        print(json.dumps(broker_apply_summary({}, state="failed", detail="the request file cannot be read")))
        return 1
    try:
        req = parse_broker_request(raw)
    except ValueError as exc:
        print(json.dumps(broker_apply_summary(raw, state="failed", detail=f"request refused: {exc}")))
        return 1
    try:
        with contextlib.redirect_stdout(sys.stderr):
            password = _master_password(os.environ, args.master_password_file)
            if not password:
                raise SystemExit("the identity service admin password is not available to keycloak-init")
            base = args.base_url.rstrip("/")
            token = master_token(base, args.master_user, password)
            admin_api = f"{base}/admin/realms/{args.realm}"
            if req["present"]:
                q = urllib.parse.urlencode({"clientId": args.client_id})
                code, body = _req(f"{admin_api}/clients?{q}", "GET", token=token)
                found = json.loads(body) if code == 200 and body.strip() else []
                if not found:
                    raise SystemExit("the admin-ui client is missing; run keycloak-init once first")
                internal_id = found[0]["id"]
                code, body = _req(f"{admin_api}/clients/{internal_id}/protocol-mappers/models", "GET", token=token)
                mappers = json.loads(body) if code == 200 and body.strip() else []
                ensure_broker_static_objects(admin_api, token, internal_id, mappers)
            apply_broker_request(admin_api, token, req)
    except (urllib.error.URLError, OSError):
        print(json.dumps(broker_apply_summary(raw, state="failed", detail="Keycloak is not answering")))
        return 1
    except SystemExit as exc:
        print(json.dumps(broker_apply_summary(raw, state="failed", detail=str(exc.code))))
        return 1
    print(json.dumps(broker_apply_summary(raw, state="applied")))
    return 0


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read(256 * 1024)
    except OSError:
        return ""


def _run_broker_test(args) -> int:
    """Never reads the master password: the Test needs no Keycloak call."""
    try:
        raw = _read_request_file(args.test_broker_request)
    except (OSError, ValueError):
        print(json.dumps(_broker_failed(None, "the request file cannot be read")))
        return 1
    try:
        req = parse_broker_test_request(raw)
    except ValueError as exc:
        print(json.dumps(_broker_failed(raw.get("revision") if isinstance(raw, dict) else None, f"refused: {exc}")))
        return 1
    nets = local_networks_from_routes(_read_text("/proc/net/route")) + local_networks_from_ipv6_routes(
        _read_text("/proc/net/ipv6_route")
    )
    out = broker_discovery_test(req, resolve=_broker_resolve, fetch=_broker_fetch, local_networks=nets)
    print(json.dumps(out))
    return 0 if out.get("ok") else 1


def _run_directory_targets(args) -> int:
    """Upgrade pre-check: read the LDAP component as realm admin and print its addresses only.
    No connection from here (R3b): the host dials them from SWG_MGMT_IP."""
    import contextlib

    try:
        with contextlib.redirect_stdout(sys.stderr):
            password = _master_password(os.environ, args.master_password_file)
            if not password:
                raise SystemExit("the identity service admin password is not available to keycloak-init")
            base = args.base_url.rstrip("/")
            token = master_token(base, args.master_user, password)
            q = urllib.parse.urlencode({"type": "org.keycloak.storage.UserStorageProvider"})
            code, body = _req(f"{base}/admin/realms/{args.realm}/components?{q}", "GET", token=token)
            if code != 200:
                raise SystemExit(f"List user storage failed: HTTP {code}")
            comps = json.loads(body) if body.strip() else []
    except (urllib.error.URLError, OSError, SystemExit, ValueError) as exc:
        print(json.dumps({"error": type(exc).__name__}))
        return 1
    component = next((c for c in comps if c.get("providerId") == "ldap"), None)
    print(json.dumps(directory_targets(component)))
    return 0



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
        if name.startswith("--client-s"):
            # W9-4: the provider's client secret travels only in the staged request file.
            raise SystemExit(
                "refused: a client secret is never a command-line argument; it comes only in the staged "
                "request file (--apply-broker-request)."
            )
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
    p.add_argument(
        "--apply-broker-request",
        default="",
        help="W9-4: apply the company identity provider request in this file (staged by the host agent).",
    )
    p.add_argument(
        "--test-broker-request",
        default="",
        help="W9-4: Test the provider in this file from here (no Keycloak call, no master password).",
    )
    p.add_argument(
        "--directory-targets",
        action="store_true",
        help="W9-4: print the LDAP directory addresses as JSON (upgrade pre-check; the host dials them).",
    )
    _refuse_password_argument(sys.argv[1:])
    args = p.parse_args()
    if args.test_broker_request:
        raise SystemExit(_run_broker_test(args))
    if args.apply_broker_request:
        raise SystemExit(_run_broker_apply(args))
    if args.directory_targets:
        raise SystemExit(_run_directory_targets(args))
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
    ensure_broker_static_objects(admin_api, token, internal_id, mappers)
    print(
        f"Company sign-in objects: flow {BROKER_FIRST_LOGIN_FLOW_ALIAS!r} (create or refuse, never link), "
        f"admin-only attribute {BROKER_GROUPS_ATTRIBUTE!r}, admin-ui claims identity_provider/idp_groups/auth_time"
    )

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
