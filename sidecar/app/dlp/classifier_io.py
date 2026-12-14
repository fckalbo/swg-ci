"""Safe JSON boundary parsing for DLP ingress text chunks."""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)

_ERROR_VERDICT = "error"


_MAX_CHUNK_BYTES = 4096


def parse_dlp_chunk_json(raw: bytes | str | None) -> dict[str, Any]:
    """Deserialize one DLP text chunk; return a safe error verdict on malformed input."""
    if raw is None:
        logger.warning("DLP chunk parse rejected empty payload")
        return {"verdict": _ERROR_VERDICT, "reason": "empty_chunk"}

    if isinstance(raw, bytes) and len(raw) > _MAX_CHUNK_BYTES:
        logger.warning("DLP chunk parse rejected oversize payload bytes=%s", len(raw))
        return {"verdict": _ERROR_VERDICT, "reason": "payload_too_large"}

    try:
        if isinstance(raw, bytes):
            text = raw.decode("utf-8")
        else:
            text = str(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        logger.warning("DLP chunk decode failed token=%s", type(exc).__name__)
        return {"verdict": _ERROR_VERDICT, "reason": "decode_failed"}

    if len(text.encode("utf-8")) > _MAX_CHUNK_BYTES:
        logger.warning("DLP chunk parse rejected oversize text bytes=%s", len(text.encode("utf-8")))
        return {"verdict": _ERROR_VERDICT, "reason": "payload_too_large"}

    text = text.strip()
    if not text:
        logger.warning("DLP chunk parse rejected whitespace-only payload")
        return {"verdict": _ERROR_VERDICT, "reason": "empty_chunk"}

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("DLP chunk JSON malformed token=JSONDecodeError msg=%s", exc.msg)
        return {"verdict": _ERROR_VERDICT, "reason": "malformed_json", "detail": exc.msg}
    except (ValueError, IndexError) as exc:
        logger.warning("DLP chunk JSON malformed token=%s", type(exc).__name__)
        return {"verdict": _ERROR_VERDICT, "reason": "malformed_json", "detail": str(exc)[:120]}

    if not isinstance(parsed, dict):
        logger.warning("DLP chunk JSON root must be object got=%s", type(parsed).__name__)
        return {"verdict": _ERROR_VERDICT, "reason": "expected_object"}

    return parsed
