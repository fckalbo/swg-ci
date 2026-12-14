"""Redis stream for posture scan jobs (dlp-worker pattern)."""

from __future__ import annotations

import base64
import json
import logging
from typing import Any

from .. import config, database

logger = logging.getLogger(__name__)


def stream_name() -> str:
    return str(getattr(config, "SAAS_POSTURE_STREAM_NAME", None) or "saas:posture:scan")


def consumer_group() -> str:
    return str(getattr(config, "SAAS_POSTURE_CONSUMER_GROUP", None) or "saas_posture_workers")


def worker_external() -> bool:
    return bool(getattr(config, "SAAS_POSTURE_WORKER_EXTERNAL", False))


def _redis():
    return getattr(database, "redis_client", None)


async def ensure_group() -> bool:
    r = _redis()
    if r is None:
        return False
    try:
        await r.xgroup_create(stream_name(), consumer_group(), id="0", mkstream=True)
        return True
    except Exception as exc:  # noqa: BLE001
        if "BUSYGROUP" in str(exc).upper():
            return True
        logger.debug("saas posture xgroup_create: %s", exc)
        return False


def _serialize_candidate(cand: dict[str, Any]) -> dict[str, str]:
    """Flatten candidate for XADD — never include raw PEM; sim content as b64 only."""
    payload = {
        "item_id": str(cand.get("item_id") or ""),
        "drive_id": str(cand.get("drive_id") or ""),
        "name": str(cand.get("name") or ""),
        "owner_upn": str(cand.get("owner_upn") or ""),
        "share_scope": str(cand.get("share_scope") or ""),
        "size_bytes": str(int(cand.get("size_bytes") or 0)),
        "mime_type": str(cand.get("mime_type") or ""),
        "web_url": str(cand.get("web_url") or ""),
        "tenant_id": str(cand.get("tenant_id") or "global"),
        "finding_kind": str(cand.get("finding_kind") or "external_share_sensitive"),
    }
    raw = cand.get("_sim_content")
    if isinstance(raw, (bytes, bytearray)):
        payload["content_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
    elif cand.get("content_b64"):
        payload["content_b64"] = str(cand["content_b64"])
    return payload


async def enqueue_candidates(tenant_id: str, candidates: list[dict[str, Any]]) -> dict[str, Any]:
    """XADD scan jobs. Returns {enqueued, redis_ok}."""
    r = _redis()
    if r is None:
        return {"enqueued": 0, "redis_ok": False, "reason": "redis_unavailable"}
    await ensure_group()
    n = 0
    for cand in candidates:
        body = dict(cand)
        body["tenant_id"] = tenant_id
        fields = _serialize_candidate(body)
        # Keep a JSON blob for forward-compat
        fields["json"] = json.dumps({k: v for k, v in fields.items() if k != "json"})
        try:
            await r.xadd(stream_name(), fields, maxlen=int(getattr(config, "SAAS_POSTURE_STREAM_MAXLEN", 10000) or 10000))
            n += 1
        except Exception as exc:  # noqa: BLE001
            logger.warning("saas posture xadd failed: %s", exc)
            return {"enqueued": n, "redis_ok": False, "reason": "xadd_failed"}
    return {"enqueued": n, "redis_ok": True}


async def stream_xlen() -> int | None:
    r = _redis()
    if r is None:
        return None
    try:
        return int(await r.xlen(stream_name()))
    except Exception:
        return None


async def read_jobs(*, consumer: str, count: int = 5, block_ms: int = 1000) -> list[tuple[str, dict[str, Any]]]:
    """XREADGROUP → list of (msg_id, candidate_dict)."""
    r = _redis()
    if r is None:
        return []
    await ensure_group()
    try:
        rows = await r.xreadgroup(
            consumer_group(),
            consumer,
            streams={stream_name(): ">"},
            count=count,
            block=block_ms,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("xreadgroup posture: %s", exc)
        return []
    out: list[tuple[str, dict[str, Any]]] = []
    if not rows:
        return out
    for _stream, messages in rows:
        for msg_id, fields in messages:
            cand: dict[str, Any]
            raw_json = fields.get("json") or fields.get(b"json")
            if raw_json:
                try:
                    if isinstance(raw_json, bytes):
                        raw_json = raw_json.decode("utf-8")
                    cand = json.loads(raw_json)
                except Exception:
                    cand = {k.decode() if isinstance(k, bytes) else k: (v.decode() if isinstance(v, bytes) else v) for k, v in fields.items()}
            else:
                cand = {k.decode() if isinstance(k, bytes) else k: (v.decode() if isinstance(v, bytes) else v) for k, v in fields.items()}
            if cand.get("content_b64") and "_sim_content" not in cand:
                try:
                    cand["_sim_content"] = base64.b64decode(cand["content_b64"])
                except Exception:
                    pass
            if "size_bytes" in cand:
                try:
                    cand["size_bytes"] = int(cand["size_bytes"])
                except Exception:
                    cand["size_bytes"] = 0
            out.append((str(msg_id), cand))
    return out


async def ack(msg_id: str) -> None:
    r = _redis()
    if r is None:
        return
    try:
        await r.xack(stream_name(), consumer_group(), msg_id)
    except Exception as exc:  # noqa: BLE001
        logger.debug("xack posture: %s", exc)
