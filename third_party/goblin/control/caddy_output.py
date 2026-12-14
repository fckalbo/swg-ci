"""Parse Caddy CLI stderr (JSON info lines + trailing Error:)."""

from __future__ import annotations

import json
import re

from .appliance_sim_logs import sanitize_log_text

_ERROR_LINE_RE = re.compile(r"^(Error:|error:)", re.IGNORECASE)


def summarize_caddy_stderr(stderr: str, *, max_bytes: int = 2048) -> str:
    """Keep the last meaningful lines (skip JSON level=info); cap and redact."""
    lines = (stderr or "").splitlines()
    significant: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
                if str(obj.get("level") or "").lower() == "info":
                    continue
                msg = str(obj.get("msg") or stripped)
                significant.append(msg)
                continue
            except json.JSONDecodeError:
                pass
        significant.append(stripped)
    tail = significant[-8:] if significant else [ln.strip() for ln in lines if ln.strip()][-3:]
    text = sanitize_log_text("\n".join(tail).strip())
    if len(text.encode("utf-8")) > max_bytes:
        text = text.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
    return text


def proxy_unavailable_reason(stderr: str) -> str:
    """Single-line reason for HTTP 503 (prefer Error: / permission denied)."""
    summarized = summarize_caddy_stderr(stderr, max_bytes=4096)
    for line in summarized.splitlines():
        low = line.lower()
        if _ERROR_LINE_RE.match(line) or "permission denied" in low or "failed" in low:
            return line.strip()[:500]
    first = (summarized.splitlines() or [stderr.strip() or "proxy unavailable"])[0]
    return first.strip()[:500]