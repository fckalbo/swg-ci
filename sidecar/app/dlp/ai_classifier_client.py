"""Async Unix domain socket client for the Edge AI classifier service."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import httpx

from .. import config

logger = logging.getLogger(__name__)


class AiClassifierFault(Exception):
    """Edge AI classifier unreachable, timed out, or returned an error payload."""

    def __init__(self, *, code: str, message: str, transient: bool = True) -> None:
        self.code = code
        self.message = message
        self.transient = transient
        super().__init__(message)


@dataclass(frozen=True)
class AiScanRequest:
    file_path: str
    tenant_id: str
    correlation_id: str
    channel: str = "web"
    filename: str | None = None
    dest_host: str | None = None
    content_length: int | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "task": "scan",
            "file_path": self.file_path,
            "tenant_id": self.tenant_id,
            "correlation_id": self.correlation_id,
            "channel": self.channel,
        }
        if self.filename:
            payload["filename"] = self.filename
        if self.dest_host:
            payload["dest_host"] = self.dest_host
        if self.content_length is not None:
            payload["content_length"] = self.content_length
        return payload


@dataclass(frozen=True)
class AiScanResponse:
    status: str
    score: float | None = None
    reason: str | None = None
    raw: dict[str, Any] | None = None

    @property
    def blocked(self) -> bool:
        return self.status.lower() in ("blocked", "block")

    @property
    def allowed(self) -> bool:
        return self.status.lower() in ("allowed", "allow")


def _infer_timeout() -> httpx.Timeout:
    seconds = max(0.05, config.SWG_AI_INFER_TIMEOUT_MS / 1000.0)
    connect = min(0.15, seconds)
    return httpx.Timeout(seconds, connect=connect)


def _uds_transport() -> httpx.AsyncHTTPTransport:
    return httpx.AsyncHTTPTransport(uds=config.SWG_AI_CLASSIFIER_SOCKET)


async def request_ai_scan(req: AiScanRequest) -> AiScanResponse:
    """POST structured scan task to ``/v1/scan`` over the classifier UDS."""
    if not config.SWG_AI_CLASSIFIER_ENABLED:
        raise AiClassifierFault(code="disabled", message="Edge AI classifier disabled", transient=False)

    try:
        async with httpx.AsyncClient(
            transport=_uds_transport(),
            base_url="http://swg-ai-classifier",
            timeout=_infer_timeout(),
        ) as client:
            resp = await client.post("/v1/scan", json=req.to_payload())
            if resp.status_code >= 500:
                raise AiClassifierFault(
                    code="upstream_error",
                    message=f"AI classifier HTTP {resp.status_code}",
                    transient=True,
                )
            if resp.status_code >= 400:
                detail = resp.text[:256]
                raise AiClassifierFault(
                    code="bad_request",
                    message=f"AI classifier rejected scan: {detail}",
                    transient=False,
                )
            data: dict[str, Any] = resp.json()
    except httpx.TimeoutException as exc:
        raise AiClassifierFault(
            code="timeout",
            message=f"AI infer exceeded {config.SWG_AI_INFER_TIMEOUT_MS}ms",
            transient=True,
        ) from exc
    except httpx.HTTPError as exc:
        raise AiClassifierFault(
            code="transport_error",
            message=str(exc),
            transient=True,
        ) from exc
    except OSError as exc:
        raise AiClassifierFault(
            code="socket_error",
            message=str(exc),
            transient=True,
        ) from exc
    except ValueError as exc:
        raise AiClassifierFault(
            code="invalid_response",
            message="AI classifier returned non-JSON body",
            transient=True,
        ) from exc

    status = str(data.get("status") or "").strip()
    if not status:
        raise AiClassifierFault(
            code="invalid_response",
            message="AI classifier response missing status",
            transient=True,
        )

    score_raw = data.get("score")
    score = float(score_raw) if score_raw is not None else None
    reason = str(data.get("reason")).strip() if data.get("reason") is not None else None
    return AiScanResponse(status=status, score=score, reason=reason, raw=data)


async def ai_classifier_health_ok() -> bool:
    """Best-effort health probe (used by ops; scan path uses request_ai_scan)."""
    if not config.SWG_AI_CLASSIFIER_ENABLED:
        return False
    try:
        async with httpx.AsyncClient(
            transport=_uds_transport(),
            base_url="http://swg-ai-classifier",
            timeout=httpx.Timeout(2.0, connect=0.5),
        ) as client:
            resp = await client.get("/health")
            return resp.status_code == 200
    except Exception:
        return False
