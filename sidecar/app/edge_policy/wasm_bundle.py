"""Build Envoy Wasm plugin configuration with inline L1 policy bundle (Phase 1.5 + R10b)."""

from __future__ import annotations

import base64
import json
import logging
import os
import secrets
from pathlib import Path
from typing import Any

from .. import config
from ..block_page_i18n import edge_block_texts
from ..classify_service_token import resolve_classify_service_token
from .suffix_compiler import L1WasmPayload
from ..wasm_yaml_compact import merge_repo_wasm_extras

logger = logging.getLogger(__name__)

# Outer Wasm keys that change on every edge snapshot and travel over
# ``/edge-policy/bundle``. They must never force an LDS rewrite of listeners.yaml
# (W2-PF24 / N15; F-308). Structural outer fields (JWT, enforce, block_texts, …)
# stay outside this set. Named once here; ``wasm_envoy_patch`` imports it.
# ``path_hash_key`` rotates with the snapshot/generation (F-159) and must not rewrite LDS.
PER_SNAPSHOT_WASM_OUTER_KEYS = frozenset({"policy_bundle", "content_hash", "path_hash_key"})

_PATH_HASH_KEY_BYTES = 32

#: W11-S05 round 2 (F5): the most of a ``/edge-policy/bundle`` answer the Wasm filter reads
#: (``MAX_BUNDLE_FETCH_BODY``, my-wasm-filter/src/policy_snapshot.rs; a test keeps the two equal). A longer
#: answer is not read there (``swg_wasm_bundle_over_limit``), so the builder never publishes one.
MAX_BUNDLE_FETCH_BODY = 10 * 1024 * 1024
#: Room kept for the rest of the answer around the snapshot (``ai_guard``, port lists, content hash, path-hash
#: key, appeal base; bundle_route.py). A test checks the shipped AI catalogue fits in it.
BUNDLE_ENVELOPE_RESERVE_BYTES = 64 * 1024
#: The builder warns from this share of the limit on (the margin before builds stop publishing).
BUNDLE_SIZE_WARN_FRACTION = 0.9


def path_hash_key_for_generation(
    generation: int | None, *, store_dir: Path | None = None
) -> str:
    """Stable hex key for one policy generation; new random key when generation is unknown.

    The sidecar keeps the key next to the edge snapshot (``.path_hash_key.<generation>``) so
    it can match paths it was asked about across restarts (F-159). A generation bump writes a
    new file; missing generation yields an ephemeral key.
    """
    if generation is None:
        return secrets.token_hex(_PATH_HASH_KEY_BYTES)
    if store_dir is not None:
        try:
            store_dir.mkdir(parents=True, exist_ok=True)
            path = store_dir / f".path_hash_key.{int(generation)}"
            if path.is_file():
                existing = path.read_text(encoding="ascii").strip()
                if len(existing) >= 32:
                    return existing
            fresh = secrets.token_hex(_PATH_HASH_KEY_BYTES)
            path.write_text(fresh, encoding="ascii")
            return fresh
        except OSError:
            logger.debug("path_hash_key: store_dir unusable, using ephemeral key", exc_info=True)
    return secrets.token_hex(_PATH_HASH_KEY_BYTES)


def _file_scan_module_on() -> bool:
    try:
        from ..modules import module_enabled

        return bool(module_enabled("filescan")) and bool(config.FF_FILE_SCAN_ENABLED)
    except Exception:
        return False


def _appeal_tls_connect_ip_for_wasm() -> str:
    """SWG_DATA_IP only when usable for CONNECT :8443 (same rule as connect_policy).

    Kept local so importing this module does not pull connect_policy (and its Redis/auth
    edge) into every Wasm config build path.
    """
    import ipaddress

    raw = (getattr(config, "SWG_DATA_IP", "") or "").strip()
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if not isinstance(addr, ipaddress.IPv4Address):
        return ""
    if addr.is_unspecified or addr.is_loopback:
        return ""
    return str(addr)


def _ai_guard_payload() -> dict[str, Any]:
    """The AI guard section of the plugin config; off (and one warning) on any error."""
    try:
        from ..ai_pack import catalogue, gate

        return catalogue.guard_plugin_payload(
            catalogue.load_catalogue(), enabled=gate.ai_guard_available()
        )
    except Exception as exc:
        logger.warning("ai_guard plugin config unavailable, leaving it off: %s", exc)
        return {"enabled": False, "workers": 2, "apps": []}


def build_policy_bundle_inner(
    *,
    version: int,
    suffix_bytes: bytes,
    allow_exact_bytes: bytes | None = None,
    block_exact_bytes: bytes | None = None,
    allow_bloom_bytes: bytes | None = None,
    block_bloom_bytes: bytes | None = None,
    override_exact_bytes: bytes | None = None,
    bloom_bits: int | None = None,
    bloom_hashes: int | None = None,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> dict[str, Any]:
    """The ``PluginPolicyBundle`` (the snapshot the filter reads; ``policy_bundle`` in the outer JSON)."""
    bits = bloom_bits if bloom_bits is not None else config.EDGE_POLICY_BLOOM_BITS
    hashes = bloom_hashes if bloom_hashes is not None else config.EDGE_POLICY_BLOOM_HASHES
    inner: dict[str, Any] = {
        "version": version,
        "suffix_b64": base64.standard_b64encode(suffix_bytes).decode("ascii"),
        "bloom_bits": bits,
        "bloom_hashes": hashes,
    }
    if allow_exact_bytes:
        inner["allow_exact_b64"] = base64.standard_b64encode(allow_exact_bytes).decode("ascii")
    if block_exact_bytes:
        inner["block_exact_b64"] = base64.standard_b64encode(block_exact_bytes).decode("ascii")
    if allow_bloom_bytes:
        inner["allow_bloom_b64"] = base64.standard_b64encode(allow_bloom_bytes).decode("ascii")
    if block_bloom_bytes:
        inner["block_bloom_b64"] = base64.standard_b64encode(block_bloom_bytes).decode("ascii")
    # W2-PF23: optional; old filters ignore unknown keys / missing field.
    if override_exact_bytes:
        inner["override_exact_b64"] = base64.standard_b64encode(override_exact_bytes).decode("ascii")
    # W4-H: edge host-clock expiry; filter stops honouring the allow without a rebuild.
    if allow_expires:
        inner["allow_expires"] = {str(k): int(v) for k, v in allow_expires.items()}
    # W11 s07a: a timed tenant wildcard base's end time (base -> unix ms), checked for the suffix that matched.
    # Absent with none, so the bundle is as before; old filters ignore it.
    if suffix_allow_expires:
        inner["suffix_allow_expires"] = {str(k): int(v) for k, v in sorted(suffix_allow_expires.items())}
    # W11-S05: scoped hosts (``scoped_set.scoped_bundle_fields``); none for an empty set, old filters ignore them.
    if scoped_fields:
        inner.update(scoped_fields)
    return inner


def served_bundle_bytes(inner: dict[str, Any]) -> int:
    """Bytes of a ``/edge-policy/bundle`` answer carrying this snapshot, at most (W11-S05 round 2, F5).

    The route sends ``inner`` back as compact JSON with UTF-8 text (FastAPI's ``JSONResponse``), never longer than
    the ASCII-escaped ``policy_bundle`` string measured here, plus the envelope reserve.
    """
    return len(json.dumps(inner, separators=(",", ":")).encode("utf-8")) + BUNDLE_ENVELOPE_RESERVE_BYTES


def _l1_payload_bundle_bytes(payload: L1WasmPayload) -> dict[str, Any]:
    """The ``L1WasmPayload`` fields as ``build_wasm_plugin_config_payload`` takes them."""
    return {
        "suffix_bytes": payload.suffix_bytes,
        "allow_exact_bytes": payload.allow_exact_bytes,
        "block_exact_bytes": payload.block_exact_bytes,
        "allow_bloom_bytes": payload.allow_bloom_bytes,
        "block_bloom_bytes": payload.block_bloom_bytes,
        "override_exact_bytes": (
            payload.override_exact_bytes
            if (payload.override_exact_meta or {}).get("count", 0) > 0
            else None
        ),
        "bloom_bits": payload.bloom_bits,
        "bloom_hashes": payload.bloom_hashes,
    }


def l1_payload_bundle_kwargs(
    payload: L1WasmPayload,
    *,
    version: int,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> dict[str, Any]:
    """``build_policy_bundle_inner``'s arguments for the snapshot ``write_wasm_plugin_config`` writes for ``payload``."""
    return {
        "version": version,
        "allow_expires": allow_expires,
        "scoped_fields": scoped_fields,
        "suffix_allow_expires": suffix_allow_expires,
        **_l1_payload_bundle_bytes(payload),
    }


def served_bundle_bytes_for_l1_payload(
    payload: L1WasmPayload,
    *,
    version: int,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> int:
    """``served_bundle_bytes`` of the snapshot ``write_wasm_plugin_config`` would publish for this payload."""
    inner = build_policy_bundle_inner(
        **l1_payload_bundle_kwargs(
            payload,
            version=version,
            allow_expires=allow_expires,
            scoped_fields=scoped_fields,
            suffix_allow_expires=suffix_allow_expires,
        )
    )
    return served_bundle_bytes(inner)


def build_wasm_plugin_config_payload(
    *,
    version: int,
    suffix_bytes: bytes,
    policy_dir: str | None = None,
    shadow: bool | None = None,
    enforce: bool | None = None,
    fail_open: bool | None = None,
    allow_exact_bytes: bytes | None = None,
    block_exact_bytes: bytes | None = None,
    allow_bloom_bytes: bytes | None = None,
    block_bloom_bytes: bytes | None = None,
    override_exact_bytes: bytes | None = None,
    bloom_bits: int | None = None,
    bloom_hashes: int | None = None,
    content_hash: str | None = None,
    policy_generation: int | None = None,
    path_hash_key: str | None = None,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Outer Envoy plugin JSON with embedded ``PluginPolicyBundle`` JSON string."""
    store = Path(policy_dir or config.EDGE_POLICY_DIR or "/etc/envoy/policy")
    key = (path_hash_key or "").strip() or path_hash_key_for_generation(
        policy_generation, store_dir=store
    )
    appeal_base = (getattr(config, "APPEAL_BASE_URL", "") or "").strip().rstrip("/")
    inner = build_policy_bundle_inner(
        version=version,
        suffix_bytes=suffix_bytes,
        allow_exact_bytes=allow_exact_bytes,
        block_exact_bytes=block_exact_bytes,
        allow_bloom_bytes=allow_bloom_bytes,
        block_bloom_bytes=block_bloom_bytes,
        override_exact_bytes=override_exact_bytes,
        bloom_bits=bloom_bits,
        bloom_hashes=bloom_hashes,
        allow_expires=allow_expires,
        scoped_fields=scoped_fields,
        suffix_allow_expires=suffix_allow_expires,
    )
    outer: dict[str, Any] = {
        "policy_dir": (policy_dir or config.EDGE_POLICY_DIR or "/etc/envoy/policy").strip(),
        "shadow": config.EDGE_POLICY_SHADOW if shadow is None else shadow,
        "enforce": config.EDGE_POLICY_ENFORCE if enforce is None else enforce,
        "fail_open": config.fail_open_on_degraded(wasm=True) if fail_open is None else fail_open,
        "appeal_bypass_host": config.APPEAL_BYPASS_HOST,
        # W3-R1 r8: CONNECT :8443 hole keys on SWG_DATA_IP only (never APPEAL_BYPASS_HOST).
        "appeal_tls_connect_ip": _appeal_tls_connect_ip_for_wasm(),
        # F-166: absolute appeal base for filter local-page links (never the blocked origin).
        "appeal_base_url": appeal_base,
        # F-159: per-appliance path-hash key (rotated with policy generation).
        "path_hash_key": key,
        # E1: Wasm must not L1-allow-skip these hosts (CONNECT already deferred; HTTP GET too).
        "saas_rbi_hosts": ",".join(sorted(getattr(config, "DLP_SAAS_RBI_HOSTS", None) or ())),
        "upload_body_tap": config.WASM_UPLOAD_BODY_TAP,
        "upload_verify_kill": config.WASM_UPLOAD_VERIFY_KILL,
        "upload_tap_one_in_n": config.WASM_UPLOAD_TAP_ONE_IN_N,
        "dlp_tap_redis_stream": config.DLP_TAP_REDIS_STREAM,
        "verdict_cache_ttl_ms": config.WASM_VERDICT_CACHE_TTL_MS,
        # HTTPS inspection: Wasm routes CONNECT tunnels marked "inspect" to the TLS bump.
        "tls_inspect": bool(config.TLS_INSPECTION_ENABLED),
        # Download scanning (render-envoy-configs.py fills the Envoy Lua with these): on
        # only when the edition has file scanning; the sidecar still decides per file.
        "file_scan_enabled": _file_scan_module_on(),
        "file_scan_max_bytes": int(config.MAX_SCAN_SIZE_MB) * 1024 * 1024,
        "ai_guard": _ai_guard_payload(),
        # W2-PF4: what the filter shows when it must answer without the sidecar (no form, no appeal).
        "block_texts": edge_block_texts(),
        "policy_bundle": json.dumps(inner, separators=(",", ":")),
    }
    # W2-PF23-r2: /edge-policy/bundle reads content_hash from this outer file (not current.json).
    # W2-PF24: content_hash is per-snapshot (see PER_SNAPSHOT_WASM_OUTER_KEYS); it must not
    # appear in the LDS comparison that decides whether to rewrite listeners.yaml.
    if content_hash:
        outer["content_hash"] = content_hash
    return outer


def build_wasm_plugin_config_from_l1_payload(
    payload: L1WasmPayload,
    *,
    version: int,
    policy_dir: str | None = None,
    shadow: bool | None = None,
    enforce: bool | None = None,
    fail_open: bool | None = None,
    content_hash: str | None = None,
    policy_generation: int | None = None,
    path_hash_key: str | None = None,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build outer plugin JSON from a compiled ``L1WasmPayload``."""
    return build_wasm_plugin_config_payload(
        version=version,
        policy_dir=policy_dir,
        shadow=shadow,
        enforce=enforce,
        fail_open=fail_open,
        **_l1_payload_bundle_bytes(payload),
        content_hash=content_hash,
        policy_generation=policy_generation,
        path_hash_key=path_hash_key,
        allow_expires=allow_expires,
        scoped_fields=scoped_fields,
        suffix_allow_expires=suffix_allow_expires,
    )


def write_wasm_plugin_config(
    out_dir: Path,
    *,
    version: int,
    suffix_bytes: bytes,
    shadow: bool | None = None,
    enforce: bool | None = None,
    l1_payload: L1WasmPayload | None = None,
    content_hash: str | None = None,
    policy_generation: int | None = None,
    path_hash_key: str | None = None,
    allow_expires: dict[str, int] | None = None,
    scoped_fields: dict[str, Any] | None = None,
    fail_open: bool | None = None,
    suffix_allow_expires: dict[str, int] | None = None,
) -> Path:
    """Write ``wasm_plugin_config.json`` for Envoy listener patching.

    ``fail_open`` None is ``config.fail_open_on_degraded(wasm=True)``; the snapshot builder passes the value it
    recorded for the version (W11 s05b round 2), so the record and the published file cannot differ.
    """
    if l1_payload is not None:
        payload = build_wasm_plugin_config_from_l1_payload(
            l1_payload,
            version=version,
            policy_dir=str(out_dir),
            shadow=shadow,
            enforce=enforce,
            fail_open=fail_open,
            content_hash=content_hash,
            policy_generation=policy_generation,
            path_hash_key=path_hash_key,
            allow_expires=allow_expires,
            scoped_fields=scoped_fields,
            suffix_allow_expires=suffix_allow_expires,
        )
    else:
        payload = build_wasm_plugin_config_payload(
            version=version,
            suffix_bytes=suffix_bytes,
            policy_dir=str(out_dir),
            shadow=shadow,
            enforce=enforce,
            fail_open=fail_open,
            content_hash=content_hash,
            policy_generation=policy_generation,
            path_hash_key=path_hash_key,
            allow_expires=allow_expires,
            scoped_fields=scoped_fields,
            suffix_allow_expires=suffix_allow_expires,
        )
    out_dir.mkdir(parents=True, exist_ok=True)
    dest = out_dir / "wasm_plugin_config.json"
    existing_edge: dict[str, Any] | None = None
    if dest.is_file():
        try:
            existing_edge = json.loads(dest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing_edge = None
    payload = merge_repo_wasm_extras(payload, existing_edge)
    existing_jwt = ""
    if isinstance(existing_edge, dict):
        existing_jwt = str(existing_edge.get("classify_jwt") or "")
    payload["classify_jwt"] = resolve_classify_service_token(existing_jwt)
    _atomic_write_json(dest, payload)
    inner = json.loads(payload["policy_bundle"])
    logger.info(
        "Wrote Wasm plugin config %s (version=%s suffix_bytes=%s allow_exact_b64=%s "
        "block_exact_b64=%s allow_bloom_b64=%s block_bloom_b64=%s enforce=%s shadow=%s)",
        dest,
        version,
        len(suffix_bytes),
        bool(inner.get("allow_exact_b64")),
        bool(inner.get("block_exact_b64")),
        bool(inner.get("allow_bloom_b64")),
        bool(inner.get("block_bloom_b64")),
        payload["enforce"],
        payload["shadow"],
    )

    return dest


def renew_classify_jwt_in_wasm_plugin_config(out_dir: Path) -> bool:
    """Re-mint ``classify_jwt`` in an existing ``wasm_plugin_config.json`` when it is due.

    The policy in the file is not touched. True when a new token was written. A token that
    cannot be minted leaves the file as it is: an empty token would switch the filter's
    decision batches and policy refresh off.
    """
    dest = out_dir / "wasm_plugin_config.json"
    try:
        payload = json.loads(dest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict):
        return False
    existing = str(payload.get("classify_jwt") or "")
    token = resolve_classify_service_token(existing)
    if not token or token == existing:
        return False
    payload["classify_jwt"] = token
    _atomic_write_json(dest, payload)
    logger.info("Renewed the filter's classify token in %s (policy unchanged)", dest)
    return True


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON via tmp + fsync + replace."""
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    fd = os.open(tmp, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
