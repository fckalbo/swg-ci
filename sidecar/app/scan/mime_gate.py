"""PR15 MIME allow/skip gate for response-body file scan (ext_proc → /scan/file).

Hard-skip HTML/JS/CSS/JSON/image/font. Allowlisted binary MIME types and
Content-Disposition: attachment. Upload/request body scanning is out of scope.
"""

from __future__ import annotations

from typing import Any

# Merge-75 / merge-77 allowlist (prefix match for openxmlformats-*)
_ALLOW_EXACT = {
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/x-tar",
    "application/x-msdownload",
    "application/x-executable",
    "application/vnd.ms-office",
    "application/msword",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
}
_ALLOW_PREFIX = (
    "application/vnd.openxmlformats-",
    "application/x-dosexec",
)

_SKIP_EXACT = {
    "text/html",
    "text/css",
    "text/plain",
    "application/javascript",
    "text/javascript",
    "application/json",
    "application/xml",
    "text/xml",
}
_SKIP_PREFIX = (
    "image/",
    "font/",
    "audio/",
    "video/",
    "text/",
)


def _normalize_ct(content_type: str | None) -> str:
    raw = (content_type or "").strip().lower()
    if not raw:
        return ""
    # strip parameters: application/pdf; charset=utf-8
    return raw.split(";", 1)[0].strip()


def is_attachment(content_disposition: str | None) -> bool:
    cd = (content_disposition or "").strip().lower()
    return "attachment" in cd


def should_skip_mime(content_type: str | None) -> tuple[bool, str]:
    """Return (skip, reason). Skip means never call /scan/file."""
    ct = _normalize_ct(content_type)
    if not ct:
        return False, "no_content_type"
    if ct in _SKIP_EXACT or any(ct.startswith(p) for p in _SKIP_PREFIX):
        if ct.startswith("text/") and ct not in ("text/html", "text/css", "text/plain", "text/javascript", "text/xml"):
            return True, "mime_skip_text"
        if ct in _SKIP_EXACT or any(ct.startswith(p) for p in _SKIP_PREFIX):
            return True, "mime_skip"
    return False, ""


def should_scan_response(
    *,
    content_type: str | None,
    content_disposition: str | None = None,
    request_method: str | None = None,
) -> dict[str, Any]:
    """Decide whether response body may be scanned.

    Upload/request scanning is HOLD — only response path is eligible.
    """
    method = (request_method or "GET").strip().upper()
    # Defense: never treat request-like methods as download scan triggers here;
    # the Envoy filter must only invoke this on response. If callers pass POST
    # as the *downstream request* method for a download, that is still OK —
    # upload HOLD is enforced by never buffering request bodies in the filter.
    skip, reason = should_skip_mime(content_type)
    if skip:
        return {
            "scan": False,
            "reason": reason or "mime_skip",
            "content_type": _normalize_ct(content_type),
            "attachment": is_attachment(content_disposition),
            "request_method": method,
        }

    ct = _normalize_ct(content_type)
    attachment = is_attachment(content_disposition)
    allowed = False
    if ct in _ALLOW_EXACT or any(ct.startswith(p) for p in _ALLOW_PREFIX):
        allowed = True
    elif attachment and ct and not should_skip_mime(ct)[0]:
        # Content-Disposition: attachment with non-skip MIME
        allowed = True
    elif attachment and not ct:
        allowed = True  # attachment with missing CT → treat as octet-stream candidate

    if not allowed:
        return {
            "scan": False,
            "reason": "mime_not_allowlisted",
            "content_type": ct,
            "attachment": attachment,
            "request_method": method,
        }
    return {
        "scan": True,
        "reason": "allow",
        "content_type": ct or "application/octet-stream",
        "attachment": attachment,
        "request_method": method,
    }
