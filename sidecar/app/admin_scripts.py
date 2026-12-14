"""Superadmin-only maintenance script runner (allowlisted, async, Mongo audit)."""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from . import config, database
from .async_runtime import create_tracked_task
from .auth import Identity
from .rbac import require_role

router = APIRouter(tags=["admin-scripts"])

_SCRIPT_NO_ARGS = frozenset({"seed_milvus", "retrain_edge", "download_deberta", "test_similarity"})
_SCRIPT_FLAG_ALLOWLIST: dict[str, frozenset[str]] = {
    "generate_jwt": frozenset({"--sub", "--tenant_id", "--roles", "--private_key_path", "--exp_minutes"}),
}
_SCRIPT_FLAGS_WITH_VALUE = frozenset(
    {"--sub", "--tenant_id", "--roles", "--private_key_path", "--exp_minutes"},
)
_DOMAIN_ARG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

def _http_generate_jwt_allowed() -> bool:
    """``generate_jwt`` over HTTP is break-glass only (DEV_MODE + explicit env flag)."""
    return config.DEV_MODE and config.ALLOW_HTTP_GENERATE_JWT


SCRIPT_REGISTRY: dict[str, dict[str, Any]] = {
    "generate_jwt": {
        "category": "runnable",
        "description": "Print a JWT (host CLI only in production; HTTP disabled unless DEV_MODE + ALLOW_HTTP_GENERATE_JWT).",
        "relpath": "scripts/generate_jwt.py",
        "timeout_seconds": 60,
        "args_hint": "--sub ops --tenant_id global --roles admin,auditor",
        "http_disabled_by_default": True,
    },
    "cert_generator": {
        "category": "runnable",
        "description": "Generate or renew TLS certificates for Envoy MITM (optional domain argument).",
        "relpath": "scripts/cert_generator.py",
        "timeout_seconds": 120,
        "args_hint": "swg.local",
    },
    "seed_milvus": {
        "category": "ml",
        "description": "Seed Milvus vector collection with OpenPhish baseline embeddings.",
        "relpath": "scripts/seed_milvus.py",
        "timeout_seconds": 600,
        "args_hint": "(no arguments)",
    },
    "retrain_edge": {
        "category": "ml",
        "description": "Retrain Edge AI from Mongo feedback and hot-reload Triton edge_ai.",
        "relpath": "scripts/ml/retrain_edge.py",
        "timeout_seconds": 3600,
        "args_hint": "(no arguments)",
    },
    "download_deberta": {
        "category": "ml",
        "description": "Download or update Heavy AI DeBERTa model files under models/heavy_ai.",
        "relpath": "scripts/download_deberta.py",
        "timeout_seconds": 3600,
        "args_hint": "(no arguments)",
    },
    "test_similarity": {
        "category": "ml",
        "description": "Ad-hoc Milvus similarity smoke test (requires Milvus + embeddings).",
        "relpath": "scripts/test_similarity.py",
        "timeout_seconds": 300,
        "args_hint": "(no arguments)",
    },
}


class ScriptRunRequest(BaseModel):
    """Allowlisted CLI arguments for a maintenance script run."""

    args: list[str] = Field(default_factory=list)


def _scripts_base() -> Path | None:
    """Resolved ``SCRIPTS_ROOT`` directory, or ``None`` if unset/invalid."""
    root = (config.SCRIPTS_ROOT or "").strip()
    if not root:
        return None
    p = Path(root).resolve()
    return p if p.is_dir() else None


def _script_path(entry: dict[str, Any]) -> Path | None:
    """Resolve an allowlisted script path under ``SCRIPTS_ROOT`` (path traversal safe)."""
    base = _scripts_base()
    if base is None:
        return None
    full = (base / Path(entry["relpath"])).resolve()
    try:
        full.relative_to(base)
    except ValueError:
        return None
    return full if full.is_file() else None


def _py_exe() -> str:
    """Python interpreter used for subprocess script execution."""
    return os.getenv("PYTHON_EXECUTABLE", "python3")


def _validate_script_args(script_name: str, args: list[str]) -> None:
    """Reject disallowed or malformed arguments for the named script."""
    if script_name in _SCRIPT_NO_ARGS:
        if args:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"{script_name} does not accept arguments",
            )
        return
    if script_name == "cert_generator":
        if len(args) > 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="cert_generator accepts at most one domain argument",
            )
        if args:
            dom = args[0]
            if dom.startswith("-") or not _DOMAIN_ARG_RE.match(dom):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid domain argument",
                )
        return
    allowed_flags = _SCRIPT_FLAG_ALLOWLIST.get(script_name)
    if allowed_flags is None:
        if args:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown script argument configuration for {script_name}",
            )
        return
    i = 0
    while i < len(args):
        tok = args[i]
        if not tok.startswith("-"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unexpected argument: {tok}",
            )
        if tok not in allowed_flags:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Disallowed argument: {tok}",
            )
        if tok in _SCRIPT_FLAGS_WITH_VALUE:
            if i + 1 >= len(args) or args[i + 1].startswith("-"):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Missing value for {tok}",
                )
            val = args[i + 1]
            if any(c in val for c in (";", "|", "&", "`", "\n", "\r")):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid argument value",
                )
            i += 2
        else:
            i += 1


async def _finish_mock(task_id: str, script_name: str, args: list[str], user_id: str, note: str) -> None:
    """Mark a script execution as completed with mock stdout (no subprocess)."""
    coll = database.script_executions_collection
    await coll.update_one(
        {"task_id": task_id},
        {
            "$set": {
                "status": "completed",
                "completed_at": datetime.now(timezone.utc),
                "exit_code": 0,
                "stdout": note + "\n",
                "stderr": "",
                "script_name": script_name,
                "args": args,
                "user_id": user_id,
            }
        },
    )


async def _run_subprocess_task(
    task_id: str,
    script_name: str,
    script_path: Path,
    args: list[str],
    user_id: str,
    timeout: int,
    cwd: Path,
) -> None:
    """Run an allowlisted script subprocess and persist stdout/stderr to MongoDB."""
    coll = database.script_executions_collection
    await coll.update_one(
        {"task_id": task_id},
        {"$set": {"status": "running", "started_at": datetime.now(timezone.utc)}},
    )
    proc = await asyncio.create_subprocess_exec(
        _py_exe(),
        str(script_path),
        *args,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        rc = proc.returncode if proc.returncode is not None else -1
        out = (stdout_b or b"").decode("utf-8", errors="replace")[-200_000:]
        err = (stderr_b or b"").decode("utf-8", errors="replace")[-200_000:]
        st = "completed" if rc == 0 else "failed"
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()
        out, err, rc, st = "", "subprocess timeout", -1, "timeout"
    except Exception as exc:  # noqa: BLE001
        out, err, rc, st = "", str(exc), -1, "failed"

    await coll.update_one(
        {"task_id": task_id},
        {
            "$set": {
                "status": st,
                "completed_at": datetime.now(timezone.utc),
                "exit_code": rc,
                "stdout": out,
                "stderr": err,
            }
        },
    )


@router.get("/admin/scripts/registry")
async def list_scripts(_principal: Identity = Depends(require_role("superadmin"))):
    """List allowlisted maintenance scripts and last execution metadata."""
    coll = database.script_executions_collection
    base = _scripts_base()
    out: list[dict[str, Any]] = []
    for name, meta in SCRIPT_REGISTRY.items():
        last = await coll.find_one({"script_name": name}, sort=[("started_at", -1)])
        last_ts = last.get("started_at") if last else None
        if hasattr(last_ts, "isoformat"):
            last_ts = last_ts.isoformat()
        path_ok = _script_path(meta) is not None if base else False
        http_allowed = True
        if name == "generate_jwt":
            http_allowed = _http_generate_jwt_allowed()
        out.append(
            {
                "name": name,
                "category": meta.get("category", "runnable"),
                "description": meta["description"],
                "relpath": meta["relpath"],
                "args_hint": meta.get("args_hint"),
                "last_execution_at": last_ts,
                "last_status": (last or {}).get("status"),
                "executable_on_host": bool(path_ok and base),
                "mock_only": bool(config.ADMIN_SCRIPTS_MOCK or not base),
                "http_runnable": http_allowed,
            }
        )
    return {"scripts": out}


@router.post("/admin/scripts/{script_name}/run")
@router.post("/admin/scripts/{script_name}")
async def run_script(
    script_name: str,
    body: ScriptRunRequest,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Queue an allowlisted script run (subprocess or mock) and return ``task_id``."""
    if script_name not in SCRIPT_REGISTRY:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown script")
    if script_name == "generate_jwt" and not _http_generate_jwt_allowed():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="generate_jwt is disabled over the HTTP API; use scripts/generate_jwt.py on the host",
        )
    _validate_script_args(script_name, body.args)
    meta = SCRIPT_REGISTRY[script_name]
    task_id = str(uuid.uuid4())
    coll = database.script_executions_collection
    now = datetime.now(timezone.utc)
    await coll.insert_one(
        {
            "task_id": task_id,
            "script_name": script_name,
            "args": body.args,
            "user_id": principal.user_id,
            "status": "queued",
            "started_at": now,
            "completed_at": None,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
        }
    )

    note = (
        "MOCK: set SCRIPTS_ROOT to repo root and mount scripts into the sidecar, "
        "or disable ADMIN_SCRIPTS_MOCK to run on the host.\n"
    )

    if config.ADMIN_SCRIPTS_MOCK or _scripts_base() is None:
        create_tracked_task(
            _finish_mock(
                task_id,
                script_name,
                body.args,
                principal.user_id,
                note + "(ADMIN_SCRIPTS_MOCK or SCRIPTS_ROOT unset)",
            ),
            name=f"admin_script_mock:{script_name}",
        )
        return {"task_id": task_id, "note": "mock_or_no_scripts_root"}

    sp = _script_path(meta)
    cwd = _scripts_base()
    if sp is None or cwd is None:
        create_tracked_task(
            _finish_mock(
                task_id,
                script_name,
                body.args,
                principal.user_id,
                note + "(script file not found under SCRIPTS_ROOT)",
            ),
            name=f"admin_script_missing:{script_name}",
        )
        return {"task_id": task_id, "note": "script_file_missing"}

    timeout = int(meta.get("timeout_seconds", 300))
    create_tracked_task(
        _run_subprocess_task(
            task_id,
            script_name,
            sp,
            body.args,
            principal.user_id,
            timeout,
            cwd,
        ),
        name=f"admin_script:{script_name}",
    )
    return {"task_id": task_id}


@router.get("/admin/scripts/executions")
async def list_executions(limit: int = 50, _principal: Identity = Depends(require_role("superadmin"))):
    """List recent script execution records from MongoDB."""
    coll = database.script_executions_collection
    lim = min(max(limit, 1), 200)
    cur = coll.find().sort("started_at", -1).limit(lim)
    rows = await cur.to_list(length=lim)

    def serialise(doc: dict[str, Any]) -> dict[str, Any]:
        """Convert Mongo datetimes to ISO strings for JSON responses."""
        doc = dict(doc)
        doc.pop("_id", None)
        for k in ("started_at", "completed_at"):
            if doc.get(k) is not None and hasattr(doc[k], "isoformat"):
                doc[k] = doc[k].isoformat()
        return doc

    return {"executions": [serialise(r) for r in rows]}
