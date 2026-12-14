"""Patch Envoy listener YAML with inline Wasm plugin config after snapshot builds.

W2-PF20 / N8: every rewrite of ``listeners.yaml`` is an LDS update. Envoy then builds a new
listener (and new Wasm VMs, one per worker thread) while the previous listener still drains.
QA measured ~5 MiB retained per update and three cgroup OOM kills at 512 MiB under a burst of
46 version bumps. The filter already pulls the latest snapshot over HTTP every 5 s
(``BUNDLE_FETCH_STEADY_MS``), so a policy-only change must not rewrite listeners.yaml: the HTTP
path delivers the new version (PF12), and memory stays at the single-listener baseline.
Structural changes (classify JWT, enforce/shadow, missing block) still patch once.

W2-PF20 round 2: ``listeners.yaml`` must not embed the L1 list snapshot. After round 1 a
policy-only bump leaves the file at the last structural write; the usual structural writer is
JWT renewal (~12 min with defaults) — far past PF12's ~10 s. A restarted Envoy would Allow
from a removed entry until its first HTTP fetch. Omitting ``policy_bundle`` keeps L1 unloaded
until that fetch (Rust: ``a_ports_only_bundle_with_no_snapshot_keeps_l1_unloaded``). LDS
coalescing is cross-process (sidecar runs several workers; an asyncio.Lock is one per process).
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Literal

from .. import config
from ..async_runtime import run_blocking
from .envoy_reload import trigger_envoy_policy_reload
from .listeners_yaml_io import listeners_yaml_lock, write_text_atomic
from .wasm_bundle import PER_SNAPSHOT_WASM_OUTER_KEYS
from ..wasm_yaml_compact import compact_wasm_payload_for_envoy_yaml

logger = logging.getLogger(__name__)

PatchState = Literal["patched", "unchanged", "missing_block"]

_DEFAULT_PATCH_SCRIPT = Path("/app/scripts/patch-envoy-wasm-plugin-config.sh")

# At most one structural LDS write runs at a time across *all* sidecar workers; a concurrent
# caller marks pending (in-memory + on disk) and the lock holder flushes the latest on-disk
# config once more. Policy-only bumps never take this path (see apply_wasm_plugin_envoy_patch),
# so a burst of list/override changes cannot stack listener generations in Envoy.
_lds_lock = asyncio.Lock()
_lds_pending_version: int | None = None
_LDS_SESSION_LOCK_SUFFIX = ".lds.lock"
_LDS_PENDING_SUFFIX = ".lds.pending"


def _resolve_patch_script() -> Path | None:
    explicit = (config.EDGE_POLICY_PATCH_SCRIPT or "").strip()
    if explicit:
        path = Path(explicit)
        return path if path.is_file() else None
    if _DEFAULT_PATCH_SCRIPT.is_file():
        return _DEFAULT_PATCH_SCRIPT
    root = (config.SCRIPTS_ROOT or "").strip()
    if root:
        candidate = Path(root).resolve() / "scripts" / "patch-envoy-wasm-plugin-config.sh"
        if candidate.is_file():
            return candidate
    return None


def _bundle_version_from_wasm_config(wasm_path: Path) -> int | None:
    try:
        outer = json.loads(wasm_path.read_text(encoding="utf-8"))
        inner = json.loads(outer.get("policy_bundle") or "{}")
        version = inner.get("version")
        return int(version) if version is not None else None
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def _lds_session_lock_path(listeners_path: Path) -> Path:
    """Exclusive flock covering one structural LDS write + pending flush (cross-process)."""
    return listeners_path.with_name(listeners_path.name + _LDS_SESSION_LOCK_SUFFIX)


def _lds_pending_path(listeners_path: Path) -> Path:
    """Marker another worker leaves when it finds the LDS session lock busy."""
    return listeners_path.with_name(listeners_path.name + _LDS_PENDING_SUFFIX)


def _mark_lds_pending(listeners_path: Path, version: int | None) -> None:
    path = _lds_pending_path(listeners_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("" if version is None else str(version), encoding="utf-8")


def _take_lds_pending(listeners_path: Path) -> int | None:
    """Read and clear the cross-process pending marker. None when absent or empty."""
    path = _lds_pending_path(listeners_path)
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
    if not raw:
        return -1  # present but no version — still means "flush once more"
    try:
        return int(raw)
    except ValueError:
        return -1


def _try_acquire_lds_session_lock(listeners_path: Path) -> int | None:
    """Non-blocking exclusive flock. Returns an open fd, or None if another holder has it."""
    lock_path = _lds_session_lock_path(listeners_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def _release_lds_session_lock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _compact_wasm_line(wasm_cfg_path: Path) -> str:
    """Inline plugin JSON for listeners.yaml: outer fields without the L1 list snapshot.

    Round 2 (N8): embedding ``policy_bundle`` made a restarted Envoy serve a list as old as
    the last structural patch (JWT renewal ≈ 12 min). With no snapshot the filter keeps L1
    unloaded until ``/edge-policy/bundle`` succeeds (≤ 5 s; PF12).

    W2-PF24 / N15: ``content_hash`` may still appear on a structural write (same value as the
    last snapshot). It must not *decide* an LDS update — see ``_outer_wasm_fields`` and
    ``PER_SNAPSHOT_WASM_OUTER_KEYS``. Omitting it from every writer (including
    ``admin_network._edge_policy_wasm_config_json``) is a sibling follow-up; the filter does
    not read inline ``content_hash`` (HTTP ``/edge-policy/bundle`` is the authority).
    """
    payload = json.loads(wasm_cfg_path.read_text(encoding="utf-8"))
    compact = compact_wasm_payload_for_envoy_yaml(payload)
    # policy_bundle is the only per-snapshot key that must never be embedded (stale L1 on
    # restart). Other per-snapshot keys are ignored by listeners_outer_fields_match.
    compact.pop("policy_bundle", None)
    return json.dumps(compact, separators=(",", ":"))


def _wasm_inline_json_from_yaml_text(text: str) -> dict[str, Any] | None:
    """Parse the Wasm ``value: |`` JSON object embedded in listeners/envoy YAML, if present."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "value: |" not in line or i + 1 >= len(lines):
            continue
        next_line = lines[i + 1]
        if "policy_dir" not in next_line:
            continue
        raw = next_line.strip()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _outer_wasm_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Structural outer fields only — excludes every per-snapshot key (W2-PF24 / N15)."""
    return {k: v for k, v in payload.items() if k not in PER_SNAPSHOT_WASM_OUTER_KEYS}


def listeners_outer_fields_match(wasm_cfg_path: Path, yaml_path: Path) -> bool:
    """True when YAML already has a Wasm block whose structural outer fields match disk.

    A match means only per-snapshot data (``policy_bundle``, ``content_hash``, …) changed:
    the filter learns that over HTTP within 5 s, so rewriting listeners.yaml (an LDS update)
    is refused.
    """
    if not yaml_path.is_file() or not wasm_cfg_path.is_file():
        return False
    try:
        want = json.loads(wasm_cfg_path.read_text(encoding="utf-8"))
        have = _wasm_inline_json_from_yaml_text(yaml_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return False
    if not isinstance(want, dict) or have is None:
        return False
    return _outer_wasm_fields(want) == _outer_wasm_fields(have)


def listeners_yaml_embeds_policy_snapshot(yaml_path: Path) -> bool:
    """True when the Wasm ``value: |`` block still carries a non-empty ``policy_bundle``.

    Round 2 strips that field on every structural write. A leftover from round 1 must force
    one more LDS write even when outer fields already match.
    """
    if not yaml_path.is_file():
        return False
    try:
        have = _wasm_inline_json_from_yaml_text(yaml_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError):
        return False
    if have is None:
        return False
    bundle = have.get("policy_bundle")
    if bundle is None:
        return False
    if isinstance(bundle, str):
        stripped = bundle.strip()
        return bool(stripped) and stripped not in ("{}", "null")
    return bool(bundle)


def _wasm_inline_line_in_yaml(text: str, compact: str) -> bool:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "value: |" not in line or i + 1 >= len(lines):
            continue
        next_line = lines[i + 1]
        if "policy_dir" not in next_line:
            continue
        indent = re.match(r"^(\s+)", next_line)
        pad = indent.group(1) if indent else "                  "
        return next_line == f"{pad}{compact}"
    return False


def inspect_wasm_config_in_yaml_file(wasm_cfg_path: Path, yaml_path: Path) -> PatchState:
    """Return whether listeners YAML already embeds the current Wasm JSON (no write)."""
    if not yaml_path.is_file():
        return "missing_block"
    compact = _compact_wasm_line(wasm_cfg_path)
    text = yaml_path.read_text(encoding="utf-8")
    if _wasm_inline_line_in_yaml(text, compact):
        return "unchanged"
    return "patched"


def inspect_wasm_config_in_yaml_files(
    wasm_cfg_path: Path,
    listeners_path: Path,
    envoy_yaml_path: Path | None = None,
) -> dict[str, PatchState]:
    out: dict[str, PatchState] = {"listeners": "missing_block", "envoy_yaml": "missing_block"}
    if not wasm_cfg_path.is_file():
        return out
    if listeners_path.is_file():
        out["listeners"] = inspect_wasm_config_in_yaml_file(wasm_cfg_path, listeners_path)
    if envoy_yaml_path and envoy_yaml_path.is_file():
        out["envoy_yaml"] = inspect_wasm_config_in_yaml_file(wasm_cfg_path, envoy_yaml_path)
    return out


_CLASSIFY_JWT_RE = re.compile(r'"classify_jwt"\s*:\s*"([^"]*)"')


def listeners_carry_classify_jwt_of(wasm_cfg_path: Path) -> bool:
    """True when ``listeners.yaml`` hands the filter the same token as ``wasm_cfg_path``.

    True without a look when ``LISTENERS_YAML_PATH`` is unset (no file to patch). A file that
    cannot be read or compared counts as not in step, so the caller runs the patch, which logs
    what is wrong. Only the token is compared, never shown.
    """
    listeners = (config.LISTENERS_YAML_PATH or "").strip()
    if not listeners:
        return True
    try:
        want = str(json.loads(wasm_cfg_path.read_text(encoding="utf-8")).get("classify_jwt") or "")
        found = _CLASSIFY_JWT_RE.findall(Path(listeners).read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError):
        return False
    return bool(want) and found == [want]


def patch_wasm_config_into_yaml_file(wasm_cfg_path: Path, yaml_path: Path) -> PatchState:
    """Replace the Wasm plugin ``value: |`` JSON line; skip write when byte-identical."""
    if not yaml_path.is_file():
        return "missing_block"
    compact = _compact_wasm_line(wasm_cfg_path)
    with listeners_yaml_lock(yaml_path):
        text = yaml_path.read_text(encoding="utf-8")
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if "value: |" not in line or i + 1 >= len(lines):
                continue
            next_line = lines[i + 1]
            if "policy_dir" not in next_line:
                continue
            indent = re.match(r"^(\s+)", next_line)
            pad = indent.group(1) if indent else "                  "
            new_line = f"{pad}{compact}"
            if next_line == new_line:
                return "unchanged"
            lines[i + 1] = new_line
            new_text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
            if new_text == text:
                return "unchanged"
            write_text_atomic(yaml_path, new_text)
            return "patched"
    return "missing_block"


def patch_wasm_config_into_yaml_files(
    wasm_cfg_path: Path,
    listeners_path: Path,
    envoy_yaml_path: Path | None = None,
) -> dict[str, PatchState]:
    """Patch listeners (required) and optional static ``envoy.yaml`` Wasm blocks."""
    out: dict[str, PatchState] = {"listeners": "missing_block", "envoy_yaml": "missing_block"}
    if not wasm_cfg_path.is_file():
        return out
    if listeners_path.is_file():
        out["listeners"] = patch_wasm_config_into_yaml_file(wasm_cfg_path, listeners_path)
    if envoy_yaml_path and envoy_yaml_path.is_file():
        out["envoy_yaml"] = patch_wasm_config_into_yaml_file(wasm_cfg_path, envoy_yaml_path)
    return out


def invoke_patch_script(script: Path, wasm_cfg_path: Path, listeners_path: Path) -> dict[str, Any]:
    """Run the shell patch helper (best-effort; skips Docker restart in-container)."""
    env = os.environ.copy()
    env["ENVOY_PATCH_NO_RESTART"] = "1"
    env["LISTENERS_YAML"] = str(listeners_path)
    if config.ENVOY_YAML_PATH:
        env["ENVOY_YAML"] = config.ENVOY_YAML_PATH
    try:
        proc = subprocess.run(
            [str(script), str(wasm_cfg_path)],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
            cwd=str(script.resolve().parent.parent),
        )
        ok = proc.returncode == 0
        if not ok:
            logger.warning(
                "patch-envoy-wasm-plugin-config.sh exited %s stderr=%s",
                proc.returncode,
                (proc.stderr or "")[-800:],
            )
        else:
            logger.info(
                "patch-envoy-wasm-plugin-config.sh ok wasm_config=%s listeners=%s",
                wasm_cfg_path,
                listeners_path,
            )
        return {
            "ok": ok,
            "exit_code": proc.returncode,
            "stdout_tail": (proc.stdout or "")[-400:],
            "stderr_tail": (proc.stderr or "")[-400:],
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("patch-envoy-wasm-plugin-config.sh failed: %s", exc)
        return {"ok": False, "error": str(exc)[:200]}


async def _run_lds_yaml_patch(
    *,
    wasm_path: Path,
    listeners_path: Path,
    envoy_yaml_path: Path | None,
    version: int | None,
    bundle_version: int | None,
) -> dict[str, Any]:
    """Write listeners/envoy YAML when a structural change requires an LDS update."""
    result: dict[str, Any] = {
        "ok": False,
        "snapshot_version": version,
        "bundle_version": bundle_version,
        "listeners": str(listeners_path),
    }
    try:
        inspect = await run_blocking(
            inspect_wasm_config_in_yaml_files,
            wasm_path,
            listeners_path,
            envoy_yaml_path,
        )
        result["inspect"] = inspect
        if inspect.get("listeners") == "unchanged" and (
            not envoy_yaml_path or inspect.get("envoy_yaml") in ("unchanged", "missing_block")
        ):
            result["ok"] = True
            result["skipped_reload"] = True
            result["reason"] = "wasm_yaml_unchanged"
            logger.info(
                "Wasm Envoy YAML unchanged (bundle_version=%s); skip drain/reload",
                bundle_version,
            )
            return result

        script = _resolve_patch_script()
        if script and inspect.get("listeners") != "unchanged":
            result["script"] = await run_blocking(
                invoke_patch_script, script, wasm_path, listeners_path
            )

        post = await run_blocking(
            patch_wasm_config_into_yaml_files,
            wasm_path,
            listeners_path,
            envoy_yaml_path,
        )
        result["patched"] = post
        listeners_changed = post.get("listeners") == "patched"
        envoy_changed = post.get("envoy_yaml") == "patched"
        if listeners_changed or envoy_changed:
            result["ok"] = True
            logger.info(
                "Patched Wasm plugin config into %s (bundle_version=%s listeners=%s envoy=%s)",
                listeners_path,
                bundle_version,
                post.get("listeners"),
                post.get("envoy_yaml"),
            )
        elif post.get("listeners") == "unchanged":
            result["ok"] = True
            result["skipped_reload"] = True
            result["reason"] = "wasm_yaml_unchanged"
            logger.info(
                "Wasm Envoy YAML unchanged after patch attempt (bundle_version=%s)",
                bundle_version,
            )
        else:
            logger.warning(
                "Could not locate Wasm configuration block in %s (bundle_version=%s)",
                listeners_path,
                bundle_version,
            )
    except OSError as exc:
        logger.warning(
            "Wasm plugin YAML patch failed listeners=%s: %s",
            listeners_path,
            exc,
            exc_info=True,
        )
        result["error"] = str(exc)[:200]

    if result.get("ok") and not result.get("skipped_reload"):
        await trigger_envoy_policy_reload()
        logger.info(
            "Automated Wasm Envoy patch complete snapshot_v=%s bundle_v=%s (no Envoy admin call)",
            version,
            bundle_version,
        )
    elif not result.get("ok"):
        logger.warning(
            "Automated Wasm Envoy patch incomplete snapshot_v=%s bundle_v=%s — "
            "policy files on disk; retry patch script or set LISTENERS_YAML_PATH",
            version,
            bundle_version,
        )
    return result


async def _flush_lds_pending(
    *,
    wasm_path: Path,
    listeners_path: Path,
    envoy_yaml_path: Path | None,
    first: dict[str, Any],
) -> dict[str, Any]:
    """After a structural write, flush in-memory and cross-process pending once more."""
    global _lds_pending_version

    pending = _lds_pending_version
    _lds_pending_version = None
    file_pending = await run_blocking(_take_lds_pending, listeners_path)
    if pending is None and file_pending is None:
        return first
    if pending is None:
        pending = file_pending if file_pending is not None and file_pending >= 0 else None

    embeds = await run_blocking(listeners_yaml_embeds_policy_snapshot, listeners_path)
    outer_ok = await run_blocking(listeners_outer_fields_match, wasm_path, listeners_path)
    if envoy_yaml_path and envoy_yaml_path.is_file():
        outer_ok = outer_ok and await run_blocking(
            listeners_outer_fields_match, wasm_path, envoy_yaml_path
        )
        embeds = embeds or await run_blocking(
            listeners_yaml_embeds_policy_snapshot, envoy_yaml_path
        )
    if outer_ok and not embeds:
        first["coalesced_pending_skipped"] = "policy_via_http_refresh"
        return first

    latest = await _run_lds_yaml_patch(
        wasm_path=wasm_path,
        listeners_path=listeners_path,
        envoy_yaml_path=envoy_yaml_path,
        version=pending if pending is not None and pending >= 0 else first.get("snapshot_version"),
        bundle_version=_bundle_version_from_wasm_config(wasm_path)
        or (pending if pending is not None and pending >= 0 else first.get("bundle_version")),
    )
    latest["coalesced_after"] = first.get("bundle_version")
    return latest


async def apply_wasm_plugin_envoy_patch(version: int | None = None) -> dict[str, Any]:
    """
    Push ``wasm_plugin_config.json`` into Envoy YAML when a structural change requires it.

    Policy-only version bumps skip the YAML write: the Wasm filter fetches the new snapshot
    over HTTP within 5 s (PF12). That keeps Envoy memory at one listener generation under any
    burst of list/override changes (W2-PF20 / N8).

    Structural changes (JWT, enforce/shadow, missing block, leftover embedded snapshot) still
    rewrite listeners.yaml — without embedding ``policy_bundle``. Concurrent structural
    writers coalesce across processes: at most one LDS write runs, then one more that carries
    the latest on-disk config.

    Never raises — snapshot rebuild must complete even when patch/reload fails.
    """
    global _lds_pending_version

    if not config.EDGE_POLICY_AUTO_PATCH_WASM:
        return {"skipped": True, "reason": "auto_patch_disabled"}

    listeners = (config.LISTENERS_YAML_PATH or "").strip()
    if not listeners:
        logger.info("LISTENERS_YAML_PATH unset; skipping automated Wasm Envoy patch")
        return {"skipped": True, "reason": "listeners_path_unset"}

    wasm_path = Path(config.EDGE_POLICY_DIR) / "wasm_plugin_config.json"
    listeners_path = Path(listeners)
    envoy_yaml_path = Path(config.ENVOY_YAML_PATH) if config.ENVOY_YAML_PATH else None

    if not wasm_path.is_file():
        logger.warning("wasm_plugin_config.json missing at %s; skip Envoy patch", wasm_path)
        return {"ok": False, "reason": "wasm_config_missing", "wasm_path": str(wasm_path)}

    bundle_version = _bundle_version_from_wasm_config(wasm_path) or version
    result: dict[str, Any] = {
        "ok": False,
        "snapshot_version": version,
        "bundle_version": bundle_version,
        "listeners": str(listeners_path),
    }

    # Byte-identical inline config: nothing to do.
    inspect = await run_blocking(
        inspect_wasm_config_in_yaml_files,
        wasm_path,
        listeners_path,
        envoy_yaml_path,
    )
    result["inspect"] = inspect
    if inspect.get("listeners") == "unchanged" and (
        not envoy_yaml_path or inspect.get("envoy_yaml") in ("unchanged", "missing_block")
    ):
        result["ok"] = True
        result["skipped_reload"] = True
        result["reason"] = "wasm_yaml_unchanged"
        logger.info(
            "Wasm Envoy YAML unchanged (bundle_version=%s); skip drain/reload",
            bundle_version,
        )
        return result

    # Policy snapshot only: keep the current listener generation; HTTP refresh re-keys L2.
    # A leftover embedded policy_bundle (pre-round-2 shape) is structural and must be stripped
    # once — otherwise a restarted Envoy can Allow from a removed list entry until the next
    # JWT renewal (~12 min). That one write is not a policy-only bump.
    outer_listeners = await run_blocking(listeners_outer_fields_match, wasm_path, listeners_path)
    outer_envoy = True
    if envoy_yaml_path and envoy_yaml_path.is_file():
        outer_envoy = await run_blocking(listeners_outer_fields_match, wasm_path, envoy_yaml_path)
    embeds = await run_blocking(listeners_yaml_embeds_policy_snapshot, listeners_path)
    if envoy_yaml_path and envoy_yaml_path.is_file():
        embeds = embeds or await run_blocking(
            listeners_yaml_embeds_policy_snapshot, envoy_yaml_path
        )
    if outer_listeners and outer_envoy and not embeds:
        result["ok"] = True
        result["skipped_reload"] = True
        result["reason"] = "policy_via_http_refresh"
        logger.info(
            "Wasm policy bundle v%s changed; listeners.yaml outer fields unchanged — "
            "skip LDS (filter refreshes via HTTP within 5 s)",
            bundle_version,
        )
        return result

    pending_version = bundle_version if bundle_version is not None else version

    # Same-process coalesce (asyncio.Lock is one per worker process).
    if _lds_lock.locked():
        _lds_pending_version = pending_version
        await run_blocking(_mark_lds_pending, listeners_path, pending_version)
        result["ok"] = True
        result["skipped_reload"] = True
        result["reason"] = "lds_coalesced"
        logger.info(
            "LDS write coalesced (bundle_version=%s); in-flight writer will flush latest",
            bundle_version,
        )
        return result

    # Cross-process coalesce: another sidecar worker may already hold the LDS session.
    session_fd = await run_blocking(_try_acquire_lds_session_lock, listeners_path)
    if session_fd is None:
        await run_blocking(_mark_lds_pending, listeners_path, pending_version)
        result["ok"] = True
        result["skipped_reload"] = True
        result["reason"] = "lds_coalesced"
        logger.info(
            "LDS write coalesced across processes (bundle_version=%s); "
            "holder will flush latest",
            bundle_version,
        )
        return result

    try:
        async with _lds_lock:
            first = await _run_lds_yaml_patch(
                wasm_path=wasm_path,
                listeners_path=listeners_path,
                envoy_yaml_path=envoy_yaml_path,
                version=version,
                bundle_version=bundle_version,
            )
            return await _flush_lds_pending(
                wasm_path=wasm_path,
                listeners_path=listeners_path,
                envoy_yaml_path=envoy_yaml_path,
                first=first,
            )
    finally:
        await run_blocking(_release_lds_session_lock, session_fd)
