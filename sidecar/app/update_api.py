"""Offline appliance update status / upload / verify / start API (W4-U).

Superadmin only. Audit via ``guarded_admin_change``. The sidecar never touches
the host directly: it reaches the root host agent over its Unix socket
(``/run/amastan-agent``, the same path as System › Settings › Remote access and System › Service status ›
Use new disk space). The agent unpacks an uploaded update file into a root-only
slot under ``/var/lib/amastan/update/upload/``, runs ``amastan update verify``
(read-only, pinned cosign key) and starts the allowlisted ``amastan-priv
update-apply`` / ``update-rollback`` verbs. Host apply/rollback stays behind an
injectable runner for tests.

Pre-checks match Go ``update.SharedPreCheck`` (backup ≤ 30 min, health, disk via
host, licence, CA, HA peer, edition via host): a probe that cannot run refuses
(fail closed). Console/CLI use the Go implementation; this module mirrors the
checklist for the HTTP entry point and the host Apply re-runs SharedPreCheck.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, model_validator

from .admin_audit_chain import guarded_admin_change
from .auth import Identity
from .rbac import require_role
from . import database
from . import host_agent_client
from .pilot.agent_package import _appliance_ca_status
from .tasks.redact import redact_task_record
from .update_upload import UPDATE_UPLOAD_MAX_BYTES, TarRefused, TarStreamChecker

logger = logging.getLogger(__name__)

router = APIRouter(tags=["update"])

# CTO ruling: N = 30 minutes.
BACKUP_MAX_AGE_SECONDS = 30 * 60
PINNED_COSIGN_PUB = "/etc/amastan/release/cosign.pub"
UPDATE_ROOT = Path("/var/lib/amastan/update")
DEFAULT_UPDATE_BIN = "/usr/local/bin/amastan"
UPLOAD_ROOT = UPDATE_ROOT / "upload"
_UPLOAD_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_UPLOAD_PATH_RE = re.compile(r"^/var/lib/amastan/update/upload/([a-f0-9]{32})$")
_UPLOAD_CONTENT_TYPES = ("application/x-tar", "application/octet-stream")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._+-]")
# Upload streams for minutes; verify hashes gigabytes; apply/rollback only start a host unit.
_AGENT_UPLOAD_TIMEOUT = httpx.Timeout(connect=2.0, read=3600.0, write=3600.0, pool=5.0)
_AGENT_VERIFY_TIMEOUT = 1800.0
_AGENT_START_TIMEOUT = 1800.0
_AGENT_STATUS_TIMEOUT = 5.0
_AGENT_PASS_CODES = frozenset({400, 404, 409, 411, 413, 429, 507})
# One upload at a time per worker; the host agent also allows only one.
_upload_lock = asyncio.Lock()

# Test-only overrides (set via setters — never plain production env; P4).
_state_path_override: Path | None = None
_update_bin_override: str | None = None

# Injectable host runner: tests replace this. Never a product "test mode" switch.
HostRunner = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]
_host_runner: HostRunner | None = None


def set_host_runner_for_test(runner: HostRunner | None) -> None:
    """Unit tests only — replace the host apply/rollback runner."""
    global _host_runner
    _host_runner = runner


def set_state_path_for_test(path: Path | None) -> None:
    """Unit tests only — relocate state.json without a product env switch."""
    global _state_path_override
    _state_path_override = path


def set_update_bin_for_test(path: str | None) -> None:
    """Unit tests only — relocate amastan binary without a product env switch."""
    global _update_bin_override
    _update_bin_override = path


class StartBody(BaseModel):
    path: str | None = Field(
        None, min_length=1, description="Bundle directory already under /var/lib/amastan/update/"
    )
    upload_id: str | None = Field(None, pattern=r"^[a-f0-9]{32}$", description="Update file uploaded on this page")
    action: str = Field("apply", pattern="^(apply|verify)$")

    @model_validator(mode="after")
    def _one_target(self) -> "StartBody":
        if bool(self.path) == bool(self.upload_id):
            raise ValueError("give exactly one of path or upload_id")
        return self


class VerifyBody(BaseModel):
    upload_id: str = Field(..., pattern=r"^[a-f0-9]{32}$")


class RollbackBody(BaseModel):
    confirm: bool = False


def _state_path() -> Path:
    if _state_path_override is not None:
        return _state_path_override
    return UPDATE_ROOT / "state.json"


def _update_bin() -> str:
    if _update_bin_override:
        return _update_bin_override
    return DEFAULT_UPDATE_BIN


def _read_state() -> dict[str, Any]:
    path = _state_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"phase": "idle"}
    except OSError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail="update state unreadable") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail="update state corrupt") from exc
    if not isinstance(doc, dict):
        return {"phase": "idle"}
    return doc


async def _latest_backup_age_seconds() -> tuple[bool, float | None]:
    coll = getattr(database, "backups_meta_collection", None)
    if coll is None:
        # Probe cannot run → fail closed.
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="Make a configuration backup first (or one taken in the last 30 minutes). Nothing was changed.",
        )
    try:
        doc = await coll.find_one({}, sort=[("created_at", -1)])
    except Exception as exc:  # noqa: BLE001 — refuse closed
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=f"backup probe failed: {exc}. Nothing was changed.",
        ) from exc
    if not doc:
        return False, None
    created = doc.get("created_at")
    if isinstance(created, datetime):
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age = time.time() - created.timestamp()
        return True, age
    if isinstance(created, (int, float)):
        return True, time.time() - float(created)
    return False, None


async def _licence_ok() -> tuple[bool, str]:
    try:
        from .licensing.guard import get_license_context
        from .licensing.schema import LicenseStatus

        ctx = await get_license_context()
        if ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
            return True, ctx.status.value
        return False, ctx.status.value
    except Exception as exc:  # noqa: BLE001 — refuse closed
        return False, str(exc)


async def _health_ok() -> tuple[bool, str]:
    """Require process /health (Redis+Mongo) and dataplane Envoy /ready (edge_ready)."""
    try:
        r = database.redis_client
        if r is None:
            return False, "redis missing"
        await r.ping()
    except Exception as exc:  # noqa: BLE001
        return False, f"redis: {exc}"
    try:
        client = getattr(database, "mongo_client", None)
        if client is None:
            return False, "mongo missing"
        await client.admin.command("ping")
    except Exception as exc:  # noqa: BLE001
        return False, f"mongo: {exc}"
    envoy_a = (os.getenv("DASHBOARD_ENVOY_A_ADMIN") or "http://envoy-a:9901").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=2.0) as http:
            resp = await http.get(f"{envoy_a}/ready")
            if resp.status_code >= 400:
                return False, "envoy-a not ready"
    except Exception as exc:  # noqa: BLE001
        return False, f"envoy-a probe failed: {exc}"
    return True, "ok"


async def _ha_peer_ok() -> tuple[bool, str]:
    layout = (os.getenv("SWG_LAYOUT") or "").strip().lower()
    if not layout:
        return False, "SWG_LAYOUT unreadable"
    if layout in ("standard", "lite"):
        return True, "n/a"
    envoy_b = (os.getenv("DASHBOARD_ENVOY_B_ADMIN") or "http://envoy-b:9901").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=2.0) as http:
            resp = await http.get(f"{envoy_b}/ready")
            if resp.status_code >= 400:
                return False, "envoy-b /ready not green"
    except Exception as exc:  # noqa: BLE001
        return False, f"envoy-b probe failed: {exc}"
    return True, "envoy-b ready"


async def run_shared_prechecks() -> None:
    """Refuse start when any SharedPreCheck probe fails — no host writes.

    Mirrors Go ``update.SharedPreCheck`` for the API entry point; host Apply
    re-runs the same gate. A probe that cannot run refuses (fail closed).
    """
    ok, age = await _latest_backup_age_seconds()
    if not ok:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="Make a configuration backup first (or one taken in the last 30 minutes). Nothing was changed.",
        )
    assert age is not None
    if age > BACKUP_MAX_AGE_SECONDS:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="Make a configuration backup first (or one taken in the last 30 minutes). Nothing was changed.",
        )
    try:
        ca_ok, ca_msg = _appliance_ca_status()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"CA probe failed: {exc}") from exc
    if not ca_ok:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"CA not usable: {ca_msg}")
    lic_ok, lic_msg = await _licence_ok()
    if not lic_ok:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"licence refused: {lic_msg}")
    health_ok, health_msg = await _health_ok()
    if not health_ok:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=f"The appliance is not healthy enough to update ({health_msg}). Nothing was changed.",
        )
    ha_ok, ha_msg = await _ha_peer_ok()
    if not ha_ok:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=f"HA peer not ready: {ha_msg}. Nothing was changed.",
        )


# Back-compat name used by older tests / imports.
run_sidecar_prechecks = run_shared_prechecks


def _confine_update_path(path: str) -> str:
    """Path must sit under the update upload root: no symlink, no ``..``.

    When the path already exists it must be a non-symlink directory (bundle tree).
    Missing paths are allowed through so the host verify can refuse; we never
    follow symlinks into or out of the upload root.
    """
    p = Path(path)
    if ".." in p.parts:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="path refuses ..")
    text = str(p)
    if not (text == str(UPDATE_ROOT) or text.startswith(str(UPDATE_ROOT) + "/")):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="path must be under /var/lib/amastan/update/",
        )
    # Refuse any symlink component that already exists under the update tree.
    cur = Path("/")
    for part in p.parts[1:]:
        cur = cur / part
        try:
            if cur.is_symlink():
                raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="path refuses symlinks")
        except HTTPException:
            raise
        except OSError:
            break
    if p.exists():
        if p.is_symlink() or not p.is_dir():
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail="path must be a non-symlink directory under /var/lib/amastan/update/",
            )
    return text


def _agent_error(exc: Exception, fallback: str) -> HTTPException:
    """Map a host-agent failure to an HTTP error; the agent's refusal codes and detail are kept.

    A 401 from the agent (its socket token) is an appliance fault, never the
    operator's session: it becomes 503 so the console does not sign the user out.
    """
    resp = getattr(exc, "response", None)
    code = getattr(resp, "status_code", None)
    if isinstance(code, int) and code in _AGENT_PASS_CODES:
        detail: Any = fallback
        try:
            detail = resp.json().get("detail", fallback)
        except Exception:  # noqa: BLE001
            pass
        return HTTPException(status_code=code, detail=str(detail)[:500])
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=f"{fallback}: the appliance host agent did not answer",
    )


def _upload_id_from_path(path: str) -> str:
    m = _UPLOAD_PATH_RE.match(path)
    if not m:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="Only an update file uploaded on this page can be started from the Admin UI. "
            "Use the appliance console (amastan update) for a bundle copied by other means.",
        )
    return m.group(1)


async def _default_host_runner(action: str, body: dict[str, Any]) -> dict[str, Any]:
    """Production runner: the root host agent (amastan-agent) over its Unix socket."""
    try:
        if action == "verify":
            out = await host_agent_client.host_agent_request(
                "POST",
                "/v1/update/verify",
                json={"upload_id": _upload_id_from_path(body["path"])},
                timeout=_AGENT_VERIFY_TIMEOUT,
            )
        elif action == "apply":
            out = await host_agent_client.host_agent_request(
                "POST",
                "/v1/update/apply",
                json={"upload_id": _upload_id_from_path(body["path"])},
                timeout=_AGENT_START_TIMEOUT,
            )
        elif action == "rollback":
            out = await host_agent_client.host_agent_request(
                "POST", "/v1/update/rollback", json={"confirm": True}, timeout=_AGENT_START_TIMEOUT
            )
        else:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="unknown action")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 — mapped, never a silent pass
        raise _agent_error(exc, f"update {action} refused") from exc
    return {"exit": 0, "result": out}


async def _agent_status() -> dict[str, Any] | None:
    try:
        out = await host_agent_client.host_agent_request(
            "GET", "/v1/update/status", timeout=_AGENT_STATUS_TIMEOUT
        )
    except Exception as exc:  # noqa: BLE001 — status shows host_available false
        logger.info("update status: host agent unavailable: %s", exc)
        return None
    return out if isinstance(out, dict) else None


def _redacted_task(task: Any) -> dict[str, Any] | None:
    if not isinstance(task, dict):
        return None
    return redact_task_record(dict(task))


def _declared_length(request: Request) -> int:
    raw = (request.headers.get("content-length") or "").strip()
    if not raw:
        raise HTTPException(status.HTTP_411_LENGTH_REQUIRED, detail="the update file size (Content-Length) is required")
    if not raw.isdigit():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="bad Content-Length")
    length = int(raw)
    if length <= 0:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="empty update file")
    if length > UPDATE_UPLOAD_MAX_BYTES:
        raise HTTPException(
            413,
            detail=f"update file is larger than {UPDATE_UPLOAD_MAX_BYTES} bytes",
        )
    return length


def _audit_filename(raw: str | None) -> str:
    name = Path((raw or "").strip()).name
    return _SAFE_FILENAME_RE.sub("_", name)[:128] or "-"


async def _checked_chunks(request: Request, length: int, checker: TarStreamChecker) -> AsyncIterator[bytes]:
    """Yield the request body while checking it; hold back the last chunk until every check passed.

    A refusal raises before the host has the declared length, so the agent sees a
    cut-off upload and removes its slot: a refused file is never kept.
    """
    received = 0
    held: bytes | None = None
    async for chunk in request.stream():
        if not chunk:
            continue
        received += len(chunk)
        if received > length:
            raise TarRefused("more data than the declared size")
        checker.feed(chunk)
        if held is not None:
            yield held
        held = chunk
    if received != length:
        raise TarRefused(f"upload cut off: {received} of {length} bytes arrived")
    checker.finish()
    if held is not None:
        yield held


@router.get("/api/update/status")
async def update_status(principal: Identity = Depends(require_role("superadmin"))) -> dict[str, Any]:
    """Current update phase, installed version, update file and Long task (superadmin).

    Read from the host agent; ``host_available`` is false when it cannot answer
    (then the page offers no upload or apply, only the console path).
    """
    _ = principal
    host = await _agent_status()
    st = host if host is not None else _read_state()
    version = (os.getenv("AMASTAN_PRODUCT_IMAGE_TAG") or "").strip() or "unknown"
    release_version = (
        (host or {}).get("installed_version")
        or (os.getenv("AMASTAN_RELEASE_VERSION") or "").strip()
        or st.get("last_applied_version")
    )
    return {
        "host_available": host is not None,
        "phase": st.get("phase") or "idle",
        "installed_image_tag": version,
        "installed_release_version": release_version,
        # The slot rollback restores (host: previous/release.env): previous_kept, and the version
        # it records (None = unknown). previous_kept None: the host did not say (down or older).
        "previous_version": st.get("previous_version") or None,
        "previous_kept": host.get("previous_kept") if host is not None else None,
        # Host: rolling back would change something (false when the kept slot records the version
        # running now). None: the host did not say (down or older; the page then compares versions).
        "rollback_available": host.get("rollback_available") if host is not None else None,
        # The last update confirmed healthy (kept while a newer one runs, fails or rolls back).
        "last_applied_version": st.get("last_applied_version") or None,
        "last_applied_sha256": st.get("last_applied_sha256") or None,
        "task_id": st.get("task_id"),
        # Same redaction as the Tasks API (host_import): the record's error.detail is free text.
        "task": _redacted_task((host or {}).get("task")),
        "upload": (host or {}).get("upload"),
        "busy": bool((host or {}).get("busy")),
        "upload_max_bytes": UPDATE_UPLOAD_MAX_BYTES,
        # standard/lite = one node (filtering offline during the restart); other layouts are HA.
        "layout": (os.getenv("SWG_LAYOUT") or "").strip().lower() or None,
        "pinned_key": PINNED_COSIGN_PUB,
        "backup_max_age_seconds": BACKUP_MAX_AGE_SECONDS,
        "agent_apply": False,  # round 2: never apply agent
        "honest_ha": "peer carries traffic if healthy; never zero downtime",
    }


@router.post("/api/update/upload", status_code=status.HTTP_201_CREATED)
async def update_upload(
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Receive an update file (POSIX tar of the signed bundle) and hand it to the host agent.

    Superadmin only (same bar as backup upload). Size-capped before any byte is
    read, streamed (never held in memory or written in the container), tar
    headers checked on the way, audited (started → completed / failed). The
    signature is checked by Verify and again by Apply on the host.
    """
    length = _declared_length(request)
    ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    if ctype not in _UPLOAD_CONTENT_TYPES:
        raise HTTPException(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="send the update file as application/x-tar"
        )
    if _upload_lock.locked():
        raise HTTPException(status.HTTP_409_CONFLICT, detail="another update file is being uploaded")
    filename = _audit_filename(request.headers.get("x-amastan-filename"))

    async def perform() -> dict[str, Any]:
        checker = TarStreamChecker()
        try:
            out = await host_agent_client.host_agent_upload(
                "/v1/update/upload",
                _checked_chunks(request, length, checker),
                length=length,
                timeout=_AGENT_UPLOAD_TIMEOUT,
            )
        except TarRefused as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=f"update file refused: {exc}") from exc
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 — mapped below
            raise _agent_error(exc, "update upload refused") from exc
        upload_id = str(out.get("upload_id") or "")
        if not _UPLOAD_ID_RE.match(upload_id):
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, detail="host agent returned no upload id")
        return {
            "upload_id": upload_id,
            "bytes": out.get("bytes"),
            "members": out.get("members"),
            "uploaded_at": out.get("uploaded_at"),
        }

    async with _upload_lock:
        return await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=principal.tenant_id or "global",
            action="update.upload",
            started_details={"filename": filename, "bytes": length},
            perform=perform,
            completed_details=lambda r: {"upload_id": r["upload_id"], "members": r.get("members")},
        )


@router.post("/api/update/verify")
async def update_verify(
    body: VerifyBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Check an uploaded update file on the host (``amastan update verify``; read-only).

    Pinned cosign key, member digests, SBOM, version newer than installed. No
    pre-checks here: nothing is changed. Apply runs every check again.
    """
    path = f"{UPLOAD_ROOT}/{body.upload_id}"

    async def perform() -> dict[str, Any]:
        runner = _host_runner or _default_host_runner
        return await runner("verify", {"path": path})

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="update.verify",
        started_details={"upload_id": body.upload_id},
        perform=perform,
        completed_details=lambda r: {"exit": r.get("exit"), "upload_id": body.upload_id},
    )
    if int(out.get("exit", 1)) != 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=(out.get("stderr") or out.get("stdout") or "update file refused").strip()[:500],
        )
    result = out.get("result") if isinstance(out.get("result"), dict) else {}
    return {
        "ok": True,
        "upload_id": body.upload_id,
        "release_version": result.get("release_version"),
        "edition": result.get("edition"),
        "agent_deferred": bool(result.get("agent_deferred")),
        "warnings": _verify_warnings(result.get("warnings")),
    }


def _verify_warnings(raw: Any) -> list[dict[str, str]]:
    """W9-4 §7.1: the pre-check warnings of ``amastan update verify`` (never a refusal), as text
    only, so the page shows them before Install. Malformed entries are dropped, never echoed."""
    if not isinstance(raw, list):
        return []
    out: list[dict[str, str]] = []
    for item in raw:
        if isinstance(item, dict) and isinstance(item.get("key"), str) and isinstance(item.get("msg"), str):
            out.append({"key": item["key"][:100], "msg": item["msg"][:1000]})
        if len(out) >= 10:
            break
    return out


@router.post("/api/update/start")
async def update_start(
    body: StartBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Pre-check then start verify/apply on the host (superadmin).

    Pre-check refuse still writes an audit row (started → failed) and makes no
    host apply writes.
    """
    path = _confine_update_path(body.path if body.path else f"{UPLOAD_ROOT}/{body.upload_id}")

    async def perform() -> dict[str, Any]:
        await run_shared_prechecks()
        runner = _host_runner or _default_host_runner
        return await runner(body.action, {"path": path})

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="update.start",
        started_details={"path": path, "update_action": body.action},
        perform=perform,
        completed_details=lambda r: {"exit": r.get("exit"), "update_action": body.action},
    )
    if int(out.get("exit", 1)) != 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=(out.get("stderr") or out.get("stdout") or "update refused").strip()[:500],
        )
    return {"ok": True, "result": out, "agent_deferred": True}


@router.post("/api/update/rollback")
async def update_rollback(
    body: RollbackBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Start rollback to the one previous slot (superadmin)."""
    if not body.confirm:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="confirm required")

    async def perform() -> dict[str, Any]:
        runner = _host_runner or _default_host_runner
        return await runner("rollback", {})

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="update.rollback",
        started_details={"confirm": True},
        perform=perform,
        completed_details=lambda r: {"exit": r.get("exit")},
    )
    if int(out.get("exit", 1)) != 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=(out.get("stderr") or out.get("stdout") or "rollback refused").strip()[:500],
        )
    return {"ok": True, "result": out}
