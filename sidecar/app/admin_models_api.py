"""Admin API: Triton model tarball export/import and hot reload."""

from __future__ import annotations

import io
import logging
import os
import shutil
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import StreamingResponse

from . import config, database
from .admin_audit_chain import append_admin_audit_entry
from .auth import Identity
from .modules import require_module
from .rbac import require_role

logger = logging.getLogger(__name__)



def _safe_extract_tarball(tar: tarfile.TarFile, dest: Path) -> None:
    dest = dest.resolve()
    if sys.version_info >= (3, 12):
        tar.extractall(dest, filter="data")
        return
    for member in tar.getmembers():
        if member.issym() or member.islnk():
            raise tarfile.TarError("symlinks and hard links are not allowed")
        if not (member.isfile() or member.isdir()):
            raise tarfile.TarError(f"unsupported member type: {member.name}")
        target = (dest / member.name).resolve()
        if not (str(target) == str(dest) or str(target).startswith(str(dest) + os.sep)):
            raise tarfile.TarError("path traversal in member name")
        tar.extract(member, path=dest, set_attrs=False)


# Edge AI model admin (export / import / reload). The /classify data path is not here.
router = APIRouter(tags=["admin-models"], dependencies=[require_module("ai-edge")])

_ALLOWED_MODELS = frozenset({"edge_ai", "heavy_ai"})


def _models_root() -> Path:
    root = (os.getenv("SWG_MODELS_ROOT") or "/models").strip() or "/models"
    return Path(root).resolve()


def _model_files_dir(model_name: str) -> Path:
    if model_name not in _ALLOWED_MODELS:
        raise HTTPException(status_code=422, detail=f"model must be one of {sorted(_ALLOWED_MODELS)}")
    return _models_root() / model_name / "1" / "model_files"


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


@router.get("/admin/models/status")
async def models_status(principal: Identity = Depends(require_role("superadmin"))):
    """Return Triton repository index and on-disk model directory stats."""
    _ = principal
    root = _models_root()
    out: dict[str, Any] = {"models_root": str(root), "models": {}}
    for name in sorted(_ALLOWED_MODELS):
        mf = _model_files_dir(name)
        files = list(mf.rglob("*")) if mf.is_dir() else []
        out["models"][name] = {
            "path": str(mf),
            "exists": mf.is_dir(),
            "file_count": sum(1 for p in files if p.is_file()),
            "bytes": sum(p.stat().st_size for p in files if p.is_file()),
        }

    triton_base = (config.TRITON_URL or "http://triton:8000").rstrip("/")
    if not triton_base.startswith("http"):
        triton_base = f"http://{triton_base}"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(f"{triton_base}/v2/repository/index")
            if resp.status_code < 400:
                data = resp.json()
                out["triton_index"] = data if isinstance(data, list) else []
            else:
                out["triton_index_error"] = f"HTTP {resp.status_code}"
    except httpx.HTTPError as exc:
        out["triton_index_error"] = str(exc)[:200]
    return out


@router.get("/admin/models/{model_name}/export")
async def models_export(model_name: str, principal: Identity = Depends(require_role("admin"))):
    """Stream model_files/ as a gzip tarball."""
    mf = _model_files_dir(model_name)
    if not mf.is_dir():
        raise HTTPException(status_code=404, detail=f"model directory not found: {mf}")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path in sorted(mf.rglob("*")):
            if path.is_file():
                arc = path.relative_to(mf).as_posix()
                tar.add(path, arcname=arc)
    buf.seek(0)
    filename = f"{model_name}-model-files.tar.gz"
    return StreamingResponse(
        buf,
        media_type="application/gzip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/admin/models/{model_name}/import")
async def models_import(
    model_name: str,
    file: UploadFile = File(...),
    confirm: bool = Query(False),
    principal: Identity = Depends(require_role("superadmin")),
):
    """Replace model_files/ from an uploaded tarball (requires confirm=true)."""
    if not confirm:
        raise HTTPException(status_code=400, detail="destructive import requires confirm=true query parameter")
    mf = _model_files_dir(model_name)
    mf.parent.mkdir(parents=True, exist_ok=True)

    raw = await file.read()
    if not raw:
        raise HTTPException(status_code=422, detail="empty upload")

    with tempfile.TemporaryDirectory(prefix="swg-model-import-") as tmp:
        tmp_path = Path(tmp)
        archive = tmp_path / "upload.tar.gz"
        archive.write_bytes(raw)
        extract_root = tmp_path / "extract"
        extract_root.mkdir()
        try:
            with tarfile.open(archive, mode="r:gz") as tar:
                for member in tar.getmembers():
                    if member.name.startswith("/") or ".." in Path(member.name).parts:
                        raise HTTPException(status_code=422, detail="invalid path in tarball")
                try:
                    _safe_extract_tarball(tar, extract_root)
                except tarfile.TarError as exc:
                    raise HTTPException(status_code=422, detail=f"unsafe tarball: {exc}") from exc
        except tarfile.TarError as exc:
            raise HTTPException(status_code=422, detail=f"invalid tarball: {exc}") from exc

        entries = [p for p in extract_root.iterdir() if p.name != "."]
        if len(entries) == 1 and entries[0].is_dir():
            src = entries[0]
        else:
            src = extract_root

        backup: str | None = None
        if mf.is_dir():
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_path = mf.parent / f"model_files.bak.{ts}"
            shutil.move(str(mf), str(backup_path))
            backup = str(backup_path)

        shutil.copytree(src, mf)

    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="model_import",
        details={"model": model_name, "backup": backup, "filename": file.filename or ""},
    )

    reload_result = await _triton_reload(model_name)
    return {"status": "imported", "model": model_name, "backup": backup, "triton_reload": reload_result}


@router.post("/admin/models/{model_name}/reload")
async def models_reload(
    model_name: str,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Hot-reload one Triton model from the repository."""
    result = await _triton_reload(model_name)
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="model_reload",
        details={"model": model_name, "triton": result},
    )
    return {"status": "reload_requested", "model": model_name, "triton": result}


async def _triton_reload(model_name: str) -> dict[str, Any]:
    if model_name not in _ALLOWED_MODELS:
        raise HTTPException(status_code=422, detail=f"model must be one of {sorted(_ALLOWED_MODELS)}")
    triton_base = (config.TRITON_URL or "http://triton:8000").rstrip("/")
    if not triton_base.startswith("http"):
        triton_base = f"http://{triton_base}"
    url = f"{triton_base}/v2/repository/models/{model_name}/load"
    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            resp = await client.post(url)
            return {"url": url, "status_code": resp.status_code, "ok": 200 <= resp.status_code < 300}
    except httpx.HTTPError as exc:
        logger.warning("Triton reload failed for %s: %s", model_name, exc)
        return {"url": url, "ok": False, "error": str(exc)[:200]}
