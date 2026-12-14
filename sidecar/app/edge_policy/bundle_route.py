"""Data-plane route: full L1 policy bundle for Envoy Wasm HTTP fetch (future)."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request

from .. import config
from ..auth import Identity, get_current_identity

logger = logging.getLogger(__name__)

router = APIRouter()


async def _live_ai_guard() -> dict | None:
    """The live ``ai_guard`` payload, or None (key left out, one warning) on any error."""
    try:
        from ..ai_pack import gate
        from ..ai_pack.catalogue import guard_plugin_payload, load_catalogue
        from ..ai_pack.policy_store import current_policy

        if not gate.ai_guard_available():
            return guard_plugin_payload(load_catalogue(), enabled=False)
        pol = await current_policy()
        return guard_plugin_payload(load_catalogue(), enabled=True, apps_policy=pol["apps"])
    except Exception as exc:  # noqa: BLE001 - the bundle never fails because of the AI policy
        logger.warning("edge policy bundle: ai_guard left out (%s)", type(exc).__name__)
        return None
_ENVOY_WASM_SERVICE_SUB = "envoy-wasm"


#: path -> (mtime_ns, size, outer, inner): the snapshot file parsed once per change (W2-PF8: the filter now
#: asks every 5 s per worker).
_SNAPSHOT_CACHE: dict[str, tuple[int, int, dict, dict]] = {}
_HAVE_VERSION_HEADER = "x-amastan-have-version"


def _snapshot(path: Path) -> tuple[dict, dict] | None:
    """(outer, inner) of ``wasm_plugin_config.json``; None when missing or unreadable (logged)."""
    try:
        st = path.stat()
    except OSError:
        logger.warning("edge policy bundle: wasm_plugin_config.json missing")
        return None
    key = str(path)
    hit = _SNAPSHOT_CACHE.get(key)
    if hit is not None and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
        return hit[2], hit[3]
    try:
        outer = json.loads(path.read_text(encoding="utf-8"))
        inner_raw = outer.get("policy_bundle") or ""
        inner = json.loads(inner_raw) if isinstance(inner_raw, str) else inner_raw
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        logger.warning("edge policy bundle read failed: %s", exc)
        return None
    if not isinstance(inner, dict):
        logger.warning("edge policy bundle invalid snapshot payload (not a dict)")
        return None
    _SNAPSHOT_CACHE[key] = (st.st_mtime_ns, st.st_size, outer, inner)
    return outer, inner


@router.get("/edge-policy/bundle")
async def edge_policy_bundle(request: Request, principal: Identity = Depends(get_current_identity)):
    """Return inline PluginPolicyBundle JSON for Wasm (envoy-wasm JWT only).

    W2-PF8 (R28): the filter asks every 5 s and sends the version it has (``x-amastan-have-version``);
    when that is the current one the snapshot is left out. Port lists and the AI guard are on every answer.
    """
    if (principal.user_id or "").strip() != _ENVOY_WASM_SERVICE_SUB:
        raise HTTPException(status_code=403, detail="Wasm service identity required")

    body: dict = {}

    ai_guard = await _live_ai_guard()
    if ai_guard is not None:
        body["ai_guard"] = ai_guard

    from .snapshot_builder import effective_connect_ports, effective_http_ports

    http_ports = await effective_http_ports()
    if http_ports is not None:
        body["http_ports"] = http_ports
    connect_ports = await effective_connect_ports()
    if connect_ports is not None:
        body["connect_ports"] = connect_ports

    wasm_path = Path(config.EDGE_POLICY_DIR or "/etc/envoy/policy") / "wasm_plugin_config.json"
    snap = _snapshot(wasm_path)
    if snap is None:
        body["version"] = 0
        body["bundle"] = None
        return body
    outer, inner = snap

    body["version"] = inner.get("version")
    body["content_hash"] = outer.get("content_hash")
    # F-159 / F-166: every answer carries the path-hash key and appeal base (even when the
    # snapshot body is omitted for an unchanged version).
    if outer.get("path_hash_key"):
        body["path_hash_key"] = outer.get("path_hash_key")
    if outer.get("appeal_base_url") is not None:
        body["appeal_base_url"] = outer.get("appeal_base_url") or ""
    have = (request.headers.get(_HAVE_VERSION_HEADER) or "").strip()
    same = bool(have) and have.isdigit() and str(inner.get("version")) == have
    body["bundle"] = None if same else inner
    return body