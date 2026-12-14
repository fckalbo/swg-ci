"""Static runbook wrapper — records one audit row per run. No arbitrary shell."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .. import config, database
from ..redis_call import redis_call

logger = logging.getLogger(__name__)

HONESTY = (
    "Static YAML runbooks — not shell; not SOAR; one audit row per run. "
    "Not a second CLI. Does not mutate Windows agent proxy/PAC/enroll. "
    "Does not replace IT staff."
)

_RUNS_KEY = "swg:runbooks:runs:{tenant}"


def _catalog_dir() -> Path:
    raw = getattr(config, "RUNBOOKS_DIR", None) or ""
    if raw:
        return Path(str(raw))
    # sidecar container: /app/../config/runbooks or repo-relative via env
    candidates = [
        Path("/app/config/runbooks"),
        Path(__file__).resolve().parents[3] / "config" / "runbooks",
        Path("config/runbooks"),
    ]
    for p in candidates:
        if p.is_dir():
            return p
    return candidates[-1]


def _claims() -> dict[str, bool]:
    return {
        "arbitrary_shell": False,
        "second_cli": False,
        "replaces_it_staff": False,
        "agent_mutating": False,
        "soar": False,
        "playbook_engine": False,
    }


def load_catalog() -> list[dict[str, Any]]:
    root = _catalog_dir()
    items: list[dict[str, Any]] = []
    if not root.is_dir():
        return items
    for path in sorted(root.glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception as exc:
            logger.debug("runbook load skip %s: %s", path, exc)
            continue
        if not isinstance(data, dict):
            continue
        name = str(data.get("name") or path.stem)
        steps = data.get("steps") or []
        if not isinstance(steps, list):
            steps = []
        items.append(
            {
                "name": name,
                "title": str(data.get("title") or name),
                "description": str(data.get("description") or ""),
                "steps": steps,
                "path": str(path),
            }
        )
    return items


def catalog_status() -> dict[str, Any]:
    items = load_catalog()
    return {
        "status": "ok" if items else "empty",
        "configured": bool(items),
        "count": len(items),
        "assembly": "v1-lc-d",
        "runbooks": [
            {
                "name": i["name"],
                "title": i["title"],
                "description": i.get("description") or "",
                "steps": i["steps"],
                "step_count": len(i["steps"]),
            }
            for i in items
        ],
        "honesty": HONESTY,
        "claims": _claims(),
    }


async def list_runs(*, tenant_id: str = "global", limit: int = 50) -> dict[str, Any]:
    key = _RUNS_KEY.format(tenant=tenant_id)
    runs: list[dict[str, Any]] = []
    if database.redis_client is not None:
        try:
            raw_list = await redis_call(database.redis_client.lrange, key, 0, max(0, limit - 1))
            for raw in raw_list or []:
                try:
                    runs.append(json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore")))
                except Exception:
                    continue
        except Exception as exc:
            logger.debug("runbook list skipped: %s", exc)
    return {
        "runs": runs,
        "count": len(runs),
        "honesty": HONESTY,
        "claims": _claims(),
        **catalog_status(),
    }


async def run_runbook(
    *,
    name: str,
    tenant_id: str = "global",
    actor: str = "operator",
    confirm: bool = False,
) -> dict[str, Any]:
    if not confirm:
        raise ValueError("--confirm required")
    n = (name or "").strip()
    catalog = {i["name"]: i for i in load_catalog()}
    if n not in catalog:
        raise ValueError(f"unknown runbook: {n} (known: {sorted(catalog)})")
    rb = catalog[n]
    # Validate steps are allowlisted verbs only (no shell).
    allowed = frozenset(
        {
            "show.honesty",
            "show.preflight",
            "show.dlp.queue.status",
            "noop",
        }
    )
    sub_actions: list[dict[str, Any]] = []
    for step in rb["steps"]:
        if not isinstance(step, dict):
            raise ValueError("invalid step")
        verb = str(step.get("verb") or "").strip()
        if verb not in allowed:
            raise ValueError(f"runbook step verb not allowlisted: {verb}")
        sub_actions.append({"verb": verb, "ok": True, "detail": step.get("detail") or "recorded"})
    row = {
        "runbook": n,
        "title": rb["title"],
        "actor": (actor or "operator")[:128],
        "ts": datetime.now(timezone.utc).isoformat(),
        "sub_actions": sub_actions,
        "honesty": HONESTY,
        "claims": _claims(),
    }
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    key = _RUNS_KEY.format(tenant=tenant_id)
    await redis_call(database.redis_client.lpush, key, json.dumps(row, sort_keys=True))
    await redis_call(database.redis_client.ltrim, key, 0, 199)
    return {"ok": True, "run": row, "honesty": HONESTY, "claims": _claims()}
