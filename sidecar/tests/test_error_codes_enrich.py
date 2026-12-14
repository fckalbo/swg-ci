"""Log line AMS code extraction and enrichment."""

from __future__ import annotations

import json

from sidecar.app.error_codes.enrich import enrich_log_row, extract_ams_code


def test_extract_from_operator_error_json():
    line = json.dumps({"msg": "operator_error", "ams_code": "AMS-1001", "detail": "ldap down"})
    assert extract_ams_code(line) == "AMS-1001"


def test_extract_ignores_bare_token_in_plain_text():
    assert extract_ams_code("something failed AMS-2002 on host") is None


def test_extract_ignores_json_without_operator_error_msg():
    assert extract_ams_code(json.dumps({"ams_code": "AMS-1001", "msg": "other"})) is None


def test_enrich_adds_operator_view():
    row = enrich_log_row(
        {
            "ts": "2024-01-01T00:00:00Z",
            "line": json.dumps({"ams_code": "AMS-4001", "msg": "operator_error"}),
            "container": "swg-sidecar-a",
        }
    )
    assert row["ams_code"] == "AMS-4001"
    assert row["operator"]["message_en"]
    assert row["operator"]["message_fr"]
    assert "support_detail" not in row["operator"]


def test_enrich_ignores_untrusted_inline_code():
    row = enrich_log_row({"line": "AMS-9999 unknown"})
    assert "ams_code" not in row
    assert "operator" not in row
