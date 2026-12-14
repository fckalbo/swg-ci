"""HTTP 422 responses that name fields and reasons without echoing submitted values."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.status import HTTP_422_UNPROCESSABLE_ENTITY

_RESPONSE_KEYS = frozenset({"loc", "msg", "type"})
_CTX_DROP_KEYS = frozenset({"input", "value", "given"})


def _scrub_ctx(ctx: Any) -> dict[str, Any] | None:
    if not isinstance(ctx, Mapping):
        return None
    out: dict[str, Any] = {}
    for key, val in ctx.items():
        if key in _CTX_DROP_KEYS:
            continue
        if isinstance(val, Mapping):
            nested = _scrub_ctx(val)
            if nested:
                out[key] = nested
        elif isinstance(val, (str, int, float, bool)) or val is None:
            out[key] = val
    return out or None


def sanitize_validation_errors(errors: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return FastAPI-style validation detail without caller-supplied values."""
    out: list[dict[str, Any]] = []
    for raw in errors:
        item = {k: raw[k] for k in _RESPONSE_KEYS if k in raw}
        ctx = _scrub_ctx(raw.get("ctx"))
        if ctx:
            item["ctx"] = ctx
        out.append(item)
    return out


async def request_validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    return JSONResponse(
        status_code=HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": sanitize_validation_errors(exc.errors())},
    )


def register_validation_error_handler(app: FastAPI) -> None:
    app.add_exception_handler(RequestValidationError, request_validation_exception_handler)