"""Probe and evaluate against OPA (compose-internal only)."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from .. import config
from .metrics import bump_opa, set_opa_up

logger = logging.getLogger(__name__)


async def ping_opa(*, timeout: float | None = None) -> bool:
    base = (config.OPA_URL or "").rstrip("/")
    if not base:
        set_opa_up(False)
        return False
    to = float(timeout if timeout is not None else config.OPA_TIMEOUT_SECONDS)
    try:
        async with httpx.AsyncClient(timeout=to) as client:
            r = await client.get(f"{base}/health")
        ok = r.status_code < 500
        set_opa_up(ok)
        return ok
    except Exception as exc:
        logger.debug("opa ping failed: %s", exc)
        set_opa_up(False)
        return False


async def evaluate(
    input_doc: dict[str, Any],
    *,
    path: str | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """POST to OPA Data API. Returns {allow, reason, raw}."""
    base = (config.OPA_URL or "").rstrip("/")
    package_path = (path or config.OPA_POLICY_PATH or "amastan/policy/allow").strip().strip("/")
    to = float(timeout if timeout is not None else config.OPA_TIMEOUT_SECONDS)
    url = f"{base}/v1/data/{package_path}"
    try:
        async with httpx.AsyncClient(timeout=to) as client:
            r = await client.post(url, json={"input": input_doc or {}})
        if r.status_code >= 500:
            bump_opa("error")
            return {"allow": False, "reason": "opa_unavailable", "raw": None, "fail_open": True}
        body = r.json() if r.content else {}
        result = body.get("result")
        allow = bool(result) if result is not None else False
        bump_opa("allow" if allow else "deny")
        return {
            "allow": allow,
            "reason": None if allow else "opa_deny",
            "raw": result,
            "fail_open": False,
            "path": package_path,
        }
    except Exception as exc:
        logger.debug("opa evaluate failed: %s", exc)
        bump_opa("error")
        set_opa_up(False)
        return {"allow": False, "reason": "opa_unavailable", "raw": None, "fail_open": True, "error": str(exc)[:200]}


async def put_policy(
    policy_id: str,
    rego: str,
    *,
    timeout: float | None = None,
) -> dict[str, Any]:
    """PUT Rego into OPA Policy API (compose-internal only; fail-open on unreachable).

    Does not write the RO ``config/opa/policies`` bind-mount. Never publishes :8181.
    """
    base = (config.OPA_URL or "").rstrip("/")
    pid = (policy_id or "").strip().strip("/") or "amastan-readable"
    to = float(timeout if timeout is not None else config.OPA_TIMEOUT_SECONDS)
    url = f"{base}/v1/policies/{pid}"
    try:
        async with httpx.AsyncClient(timeout=to) as client:
            r = await client.put(
                url,
                content=(rego or "").encode("utf-8"),
                headers={"Content-Type": "text/plain"},
            )
        if r.status_code >= 500:
            bump_opa("error")
            set_opa_up(False)
            return {
                "ok": False,
                "fail_open": True,
                "error": "opa_unavailable",
                "status_code": r.status_code,
            }
        if r.status_code >= 400:
            bump_opa("error")
            detail = (r.text or "")[:300]
            return {
                "ok": False,
                "fail_open": False,
                "error": "opa_policy_reject",
                "status_code": r.status_code,
                "detail": detail,
            }
        set_opa_up(True)
        return {"ok": True, "fail_open": False, "policy_id": pid, "status_code": r.status_code}
    except Exception as exc:
        logger.debug("opa put_policy failed: %s", exc)
        bump_opa("error")
        set_opa_up(False)
        return {
            "ok": False,
            "fail_open": True,
            "error": "opa_unavailable",
            "detail": str(exc)[:200],
        }
