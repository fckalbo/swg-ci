"""Sidecar → mail-engine client. Off when MAIL_ENGINE_URL is empty (mail profile not running)."""

from __future__ import annotations

import os
from typing import Any

import httpx


class MailEngineUnavailable(RuntimeError):
    pass


class MailEngineAnswer(ValueError):
    """The engine refused the call (4xx). Still a ValueError (callers answer 422 as before); carries
    the engine's status and detail for the routes that pass them on (W9-5b: 404, 409)."""

    def __init__(self, status_code: int, detail: Any) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(str(detail)[:300])


def engine_url() -> str:
    return (os.getenv("MAIL_ENGINE_URL") or "").strip().rstrip("/")


def enabled() -> bool:
    return bool(engine_url() and (os.getenv("MAIL_ENGINE_TOKEN") or "").strip())


async def call(method: str, path: str, *, json: Any = None, params: dict | None = None,
               actor: str = "", timeout: float = 10.0) -> Any:
    if not enabled():
        raise MailEngineUnavailable("mail engine is not enabled on this appliance")
    headers = {"X-SWG-Internal-Token": os.getenv("MAIL_ENGINE_TOKEN", "").strip()}
    if actor:
        headers["X-SWG-Actor"] = actor[:120]
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            r = await client.request(method, f"{engine_url()}{path}", json=json, params=params, headers=headers)
    except httpx.HTTPError as exc:
        raise MailEngineUnavailable(f"mail engine unreachable: {type(exc).__name__}") from exc
    if r.status_code >= 500:
        raise MailEngineUnavailable(f"mail engine error {r.status_code}")
    if r.status_code >= 400:
        detail = r.json().get("detail") if r.headers.get("content-type", "").startswith("application/json") else r.text
        raise MailEngineAnswer(r.status_code, detail)
    return r.json()


async def send(**payload: Any) -> dict[str, Any]:
    """Used by reports / notification router. Test sends wait for retries, so allow a longer timeout."""
    return await call("POST", "/v1/send", json=payload, timeout=90.0)
