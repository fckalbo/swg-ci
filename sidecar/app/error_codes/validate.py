"""Catalog validation (unique codes, EN/FR text present)."""

from __future__ import annotations

import re

from .catalog import ERROR_CATALOG, _CODE_RE
from .types import ErrorCodeEntry

_REQUIRED_TEXT = (
    "message_en",
    "message_fr",
    "what_to_check_en",
    "what_to_check_fr",
    "support_detail_en",
    "support_detail_fr",
)


def validate_catalog(entries: dict[str, ErrorCodeEntry] | None = None) -> list[str]:
    """Return a list of validation errors; empty means the catalog is valid."""
    catalog = entries if entries is not None else ERROR_CATALOG
    errors: list[str] = []
    seen_codes: set[str] = set()
    seen_notify: dict[str, str] = {}
    for key, entry in catalog.items():
        if key != entry.code:
            errors.append(f"dict key {key!r} != entry.code {entry.code!r}")
        if not _CODE_RE.match(entry.code):
            errors.append(f"bad code format: {entry.code!r}")
        if entry.code in seen_codes:
            errors.append(f"duplicate code {entry.code}")
        seen_codes.add(entry.code)

        for field in _REQUIRED_TEXT:
            val = getattr(entry, field, "")
            if not (val or "").strip():
                errors.append(f"{entry.code}: empty {field}")

        if entry.notification_event_id:
            prev = seen_notify.get(entry.notification_event_id)
            if prev:
                errors.append(
                    f"duplicate notification_event_id {entry.notification_event_id!r} ({prev}, {entry.code})"
                )
            seen_notify[entry.notification_event_id] = entry.code

        if entry.selftest_id:
            st = entry.selftest_id.upper()
            if not re.match(r"^ST-\d{2}$", st):
                errors.append(f"{entry.code}: bad selftest_id {entry.selftest_id!r}")

        if entry.severity not in ("info", "warning", "critical"):
            errors.append(f"{entry.code}: invalid severity {entry.severity!r}")

    return errors
