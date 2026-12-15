"""Redact secrets from task free-text before storage or API responses."""

from __future__ import annotations

import re
from typing import Any

# Planted and real-looking secrets: bearer tokens, sk-*, API keys, password=, PEM headers.
_SECRET_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
    re.compile(r"(?i)(password\s*[=:]\s*)(\S+)"),
    re.compile(r"(?i)(passwd\s*[=:]\s*)(\S+)"),
    re.compile(r"(?i)(secret\s*[=:]\s*)(\S+)"),
    re.compile(r"(?i)(token\s*[=:]\s*)(\S+)"),
    re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)(\S+)"),
    re.compile(r"\bsk-(?:live|test|proj)-[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
)

# Structural / identity keys: never rewrite these string values.
_EXCLUDED_KEYS = frozenset(
    {
        "id",
        "state",
        "kind",
        "started_at",
        "updated_at",
        "ended_at",
        "started_by",
        "source",
        "key",  # i18n key ids
    }
)


def redact_error_detail(detail: str | None) -> str:
    """Return detail with secret-looking substrings replaced by ***."""
    return redact_free_text(detail)


def redact_free_text(text: str | None) -> str:
    """Redact secret-looking substrings in any free-text field."""
    out = "" if text is None else str(text)
    if not out:
        return ""
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(lambda m: f"{m.group(1)}***", out)
        else:
            out = pat.sub("***", out)
    return out


def redact_string_leaves(node: Any, *, parent_key: str | None = None) -> Any:
    """Recursively redact every string leaf; skip id/state/kind/timestamps/key."""
    if isinstance(node, str):
        if parent_key in _EXCLUDED_KEYS:
            return node
        return redact_free_text(node)
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            key = str(k)
            out[key] = redact_string_leaves(v, parent_key=key)
        return out
    if isinstance(node, list):
        return [redact_string_leaves(v, parent_key=parent_key) for v in node]
    if isinstance(node, tuple):
        return tuple(redact_string_leaves(v, parent_key=parent_key) for v in node)
    return node


def _redact_i18n(node: Any) -> Any:
    if not isinstance(node, dict):
        return node
    out = dict(node)
    params = out.get("params")
    if isinstance(params, dict):
        out["params"] = redact_string_leaves(params)
    return out


def redact_task_record(row: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow-copied task dict with free-text fields redacted."""
    data = dict(row)
    if isinstance(data.get("now"), dict):
        data["now"] = _redact_i18n(data["now"])
    if isinstance(data.get("title"), dict):
        data["title"] = _redact_i18n(data["title"])
    if isinstance(data.get("waiting_on"), dict):
        data["waiting_on"] = _redact_i18n(data["waiting_on"])
    err = data.get("error")
    if isinstance(err, dict):
        err = dict(err)
        if "detail" in err:
            err["detail"] = redact_free_text(err.get("detail"))
        if isinstance(err.get("next"), dict):
            err["next"] = _redact_i18n(err["next"])
        data["error"] = err
    steps = data.get("steps")
    if isinstance(steps, list):
        cleaned_steps = []
        for step in steps:
            if not isinstance(step, dict):
                cleaned_steps.append(step)
                continue
            s = dict(step)
            if isinstance(s.get("name"), dict):
                s["name"] = _redact_i18n(s["name"])
            elif isinstance(s.get("name"), str):
                s["name"] = redact_free_text(s["name"])
            cleaned_steps.append(s)
        data["steps"] = cleaned_steps
    if data.get("result") is not None:
        data["result"] = redact_string_leaves(data["result"])
    if data.get("measure") is not None:
        data["measure"] = redact_string_leaves(data["measure"])
    if data.get("scope") is not None:
        data["scope"] = redact_string_leaves(data["scope"])
    return data
