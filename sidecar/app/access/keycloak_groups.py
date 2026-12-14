"""A1 — optional Keycloak realm groups as Access Control subjects (no second LDAP bind).

Uses the scoped directory client (client_credentials), not the master admin password.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from .. import config

logger = logging.getLogger(__name__)


def _directory_client_id() -> str:
    return (os.getenv("KEYCLOAK_DIRECTORY_CLIENT_ID") or "ai-swg-directory").strip() or "ai-swg-directory"


def _directory_client_secret() -> str:
    return (os.getenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET") or "").strip()


async def _directory_token(client: httpx.AsyncClient) -> str:
    """Realm access token via ai-swg-directory client_credentials (same as directory federation)."""
    secret = _directory_client_secret()
    if not secret:
        raise RuntimeError("keycloak_directory_client_secret_missing")
    realm = (config.KEYCLOAK_REALM or "ai-swg").strip() or "ai-swg"
    url = f"{config.KEYCLOAK_ADMIN_URL}/realms/{realm}/protocol/openid-connect/token"
    resp = await client.post(
        url,
        data={
            "grant_type": "client_credentials",
            "client_id": _directory_client_id(),
            "client_secret": secret,
        },
    )
    resp.raise_for_status()
    token = (resp.json() or {}).get("access_token")
    if not token:
        raise RuntimeError("keycloak_directory_token_missing")
    return str(token)


def keycloak_groups_enabled() -> bool:
    # W2-PF6: with single sign-on off there is no Keycloak to ask (SWG_SSO_ENABLED, parse_sso_enabled).
    # FF_ACCESS_KEYCLOAK_GROUPS keeps its meaning: when on (and SSO on + admin URL), groups are used.
    # The directory client secret is required to call Keycloak (master admin password is never used).
    if not getattr(config, "SWG_SSO_ENABLED", False):
        return False
    return (
        bool(getattr(config, "FF_ACCESS_KEYCLOAK_GROUPS", False))
        and bool(getattr(config, "KEYCLOAK_ADMIN_URL", None))
        and bool(_directory_client_secret())
    )


async def list_keycloak_groups(*, limit: int = 200) -> list[dict[str, Any]]:
    """Flat list of realm groups (id + path/name). Read-only; not ADUC."""
    if not keycloak_groups_enabled():
        return []
    realm = (config.KEYCLOAK_REALM or "ai-swg").strip() or "ai-swg"
    out: list[dict[str, Any]] = []

    async def _walk(groups: list[dict[str, Any]], depth: int = 0) -> None:
        for g in groups:
            if len(out) >= limit:
                return
            gid = str(g.get("id") or "").strip()
            if not gid:
                continue
            out.append(
                {
                    "id": gid,
                    "name": str(g.get("name") or gid),
                    "path": str(g.get("path") or g.get("name") or gid),
                    "source": "keycloak",
                }
            )
            subs = g.get("subGroups") or []
            if isinstance(subs, list) and subs and depth < 6:
                await _walk(subs, depth + 1)

    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            token = await _directory_token(client)
            resp = await client.get(
                f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{realm}/groups",
                headers={"Authorization": f"Bearer {token}"},
                params={"briefRepresentation": "false", "max": max(1, min(limit, 500))},
            )
            resp.raise_for_status()
            raw = resp.json() or []
            if isinstance(raw, list):
                await _walk(raw)
    except Exception as exc:
        logger.warning("keycloak groups list failed: %s", exc)
        return []
    return out[:limit]


async def resolve_keycloak_group_members(group_id: str) -> tuple[list[str], list[str]]:
    """Return (subjects, predicates) for a Keycloak group id."""
    gid = (group_id or "").strip()
    if not gid:
        return [], ["keycloak group id empty"]
    if not keycloak_groups_enabled():
        return [], ["keycloak groups FF off"]
    realm = (config.KEYCLOAK_REALM or "ai-swg").strip() or "ai-swg"
    predicates = [f"keycloak:{gid}"]
    subjects: list[str] = []
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            token = await _directory_token(client)
            headers = {"Authorization": f"Bearer {token}"}
            # Group metadata for path honesty
            meta = await client.get(
                f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{realm}/groups/{gid}",
                headers=headers,
            )
            if meta.status_code == 200:
                path = str((meta.json() or {}).get("path") or gid)
                predicates = [f"keycloak:{path}"]
            resp = await client.get(
                f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{realm}/groups/{gid}/members",
                headers=headers,
                params={"max": 5000},
            )
            resp.raise_for_status()
            members = resp.json() or []
            if not isinstance(members, list):
                return [], predicates + ["members payload not a list"]
            for m in members:
                if not isinstance(m, dict):
                    continue
                for key in ("username", "email"):
                    val = str(m.get(key) or "").strip()
                    if val:
                        subjects.append(val)
                        break
            if len(members) >= 5000:
                predicates.append("truncated=true member list capped at 5000")
    except Exception as exc:
        logger.warning("keycloak group members failed id=%s: %s", gid, exc)
        return [], predicates + [f"keycloak members error: {exc}"]
    subjects = sorted({s for s in subjects if s}, key=str.casefold)
    return subjects, predicates
