"""Shared DLP channel policy snapshot (web / email / endpoint)."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any, Literal

from .. import database
from ..redis_call import redis_call_or_none
from .sensitivity import SensitivityClass

Channel = Literal["web", "email", "endpoint"]
Action = Literal["allow", "log", "justify", "block", "encrypt"]

DEFAULT_MATRIX: dict[str, dict[str, Action]] = {
    "Public": {"web": "allow", "email": "allow", "endpoint": "allow"},
    "Internal": {"web": "log", "email": "log", "endpoint": "log"},
    "Confidential": {"web": "block", "email": "justify", "endpoint": "justify"},
    "Restricted": {"web": "block", "email": "block", "endpoint": "block"},
}

# Per dest_class channel mode for endpoint agent (contracts: dlp.channels).
ChannelMode = Literal["off", "audit", "warn", "block", "block_override"]

DEFAULT_CHANNELS: dict[str, ChannelMode] = {
    "usb": "block_override",
    "network_share": "block",
    "sync_folder": "block",
    "burn": "block",
    "print": "warn",
    "clipboard": "audit",
    "email_client": "audit",
    "bluetooth": "block",
    "rdp_clipboard": "audit",
    "screenshot": "audit",
    "restricted_app": "block",
    "browser_upload": "off",
    "other": "audit",
}

DEFAULT_MARKERS = [
    "CONFIDENTIAL",
    "INTERNAL USE ONLY",
    "RESTRICTED",
]


def _cache_key(tenant_id: str) -> str:
    return f"swg:dlp:policy:{tenant_id}"


def default_policy(tenant_id: str = "global") -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "version": 1,
        "matrix": DEFAULT_MATRIX,
        "channels": dict(DEFAULT_CHANNELS),
        "company_markers": list(DEFAULT_MARKERS),
        "sync_folder_roots": [
            "OneDrive",
            "Dropbox",
            "Box",
            "Google Drive",
        ],
        "endpoint": {
            "visibility": True,
            "enforce": False,
            "require_justification": True,
            "watermark_outbound": False,
            "encrypt_to_usb": False,
        },
        # Optional device-group overlays: { "group_id": { "channels": {...}, "matrix": {...} } }
        "device_groups": {},
        "updated_at": datetime.now(UTC).isoformat(),
    }


async def get_policy(tenant_id: str) -> dict[str, Any]:
    from .. import database as db

    redis = db.redis_client
    if redis is not None:
        raw = await redis_call_or_none(redis.get, _cache_key(tenant_id))
        if raw:
            try:
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                return json.loads(raw)
            except Exception:
                pass

    coll = database.authenticated_collection("dlp_policies")
    if coll is not None:
        doc = await coll.find_one({"tenant_id": tenant_id})
        if doc:
            policy = {k: v for k, v in doc.items() if k != "_id"}
            await _cache_set(tenant_id, policy)
            return policy
    return default_policy(tenant_id)


async def _cache_set(tenant_id: str, policy: dict[str, Any]) -> None:
    redis = database.redis_client
    if redis is None:
        return
    await redis_call_or_none(
        redis.set,
        _cache_key(tenant_id),
        json.dumps(policy, default=str),
        ex=300,
    )


async def save_policy(tenant_id: str, patch: dict[str, Any]) -> dict[str, Any]:
    current = await get_policy(tenant_id)
    if "matrix" in patch and isinstance(patch["matrix"], dict):
        current["matrix"] = patch["matrix"]
    if "channels" in patch and isinstance(patch["channels"], dict):
        current["channels"] = {str(k): str(v) for k, v in patch["channels"].items()}
    if "device_groups" in patch and isinstance(patch["device_groups"], dict):
        current["device_groups"] = patch["device_groups"]
    if "company_markers" in patch and isinstance(patch["company_markers"], list):
        current["company_markers"] = [str(x) for x in patch["company_markers"] if str(x).strip()]
    if "sync_folder_roots" in patch and isinstance(patch["sync_folder_roots"], list):
        current["sync_folder_roots"] = [str(x) for x in patch["sync_folder_roots"]]
    if "endpoint" in patch and isinstance(patch["endpoint"], dict):
        current.setdefault("endpoint", {}).update(patch["endpoint"])
    current["tenant_id"] = tenant_id
    current["version"] = int(current.get("version") or 1) + 1
    current["updated_at"] = datetime.now(UTC).isoformat()
    current["ts"] = time.time()

    coll = database.authenticated_collection("dlp_policies")
    if coll is None:
        raise RuntimeError("MongoDB not available")
    await coll.update_one({"tenant_id": tenant_id}, {"$set": current}, upsert=True)
    await _cache_set(tenant_id, current)
    return current


def action_for(
    policy: dict[str, Any],
    *,
    sensitivity_class: SensitivityClass | str,
    channel: Channel | str,
) -> Action:
    matrix = policy.get("matrix") or DEFAULT_MATRIX
    row = matrix.get(sensitivity_class) or DEFAULT_MATRIX.get(str(sensitivity_class)) or {}
    action = row.get(channel) or "log"
    if action not in ("allow", "log", "justify", "block", "encrypt"):
        return "log"
    return action  # type: ignore[return-value]
