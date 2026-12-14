"""AMS error catalog validation and lookup helpers."""

from __future__ import annotations

import pytest

from sidecar.app.error_codes.catalog import (
    ERROR_CATALOG,
    code_for_notification,
    get_code_entry,
)
from sidecar.app.error_codes.validate import validate_catalog


def test_catalog_validates_clean():
    assert validate_catalog() == []


def test_catalog_unique_codes_and_bilingual():
    codes = set()
    for entry in ERROR_CATALOG.values():
        assert entry.code not in codes
        codes.add(entry.code)
        assert entry.message_en.strip()
        assert entry.message_fr.strip()
        assert entry.what_to_check_en.strip()
        assert entry.what_to_check_fr.strip()


def test_catalog_non_emitted_codes():
    assert ERROR_CATALOG["AMS-3001"].emitted is False
    assert ERROR_CATALOG["AMS-3002"].emitted is False
    assert ERROR_CATALOG["AMS-4002"].emitted is False
    assert ERROR_CATALOG["AMS-1001"].emitted is True
    assert ERROR_CATALOG["AMS-6005"].emitted is True
    assert ERROR_CATALOG["AMS-7001"].emitted is True


def test_unknown_code_rejected():
    with pytest.raises(KeyError):
        get_code_entry("AMS-9999")


def test_notification_map_covers_catalog_events():
    for entry in ERROR_CATALOG.values():
        if not entry.notification_event_id:
            continue
        assert code_for_notification(entry.notification_event_id) == entry.code


def test_catalog_validate_catches_duplicate_notification():
    from sidecar.app.error_codes.types import ErrorCodeEntry

    bad = dict(ERROR_CATALOG)
    bad["AMS-9998"] = ErrorCodeEntry(
        code="AMS-9998",
        area="identity",
        severity="warning",
        message_en="x",
        message_fr="x",
        what_to_check_en="x",
        what_to_check_fr="x",
        support_detail_en="x",
        support_detail_fr="x",
        notification_event_id="identity.ldap_unreachable",
    )
    errs = validate_catalog(bad)
    assert any("duplicate notification" in e for e in errs)
