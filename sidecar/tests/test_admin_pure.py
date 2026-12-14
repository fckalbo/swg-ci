"""Pure helpers in admin.py."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from bson import ObjectId

from sidecar.app.admin import _paginate_sorted_domains, _principal_tenant, _serialization_ready, extract_domain
from sidecar.app.auth import Identity


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("HTTPS://FOO.COM/path", "foo.com"),
        ("bar.org", "bar.org"),
    ],
)
def test_extract_domain(raw: str, expected: str) -> None:
    """Verify extract domain."""
    assert extract_domain(raw) == expected


def test_principal_tenant_admin() -> None:
    """Verify principal tenant admin."""
    p = Identity(tenant_id="", user_id="u", claims={}, roles=[])
    assert _principal_tenant(p) == "global"


def test_serialization_ready_objectid() -> None:
    """Verify serialization ready objectid."""
    doc = {"_id": ObjectId(), "ts": datetime(2024, 1, 1, tzinfo=UTC)}
    out = _serialization_ready(doc)
    assert isinstance(out["_id"], str)
    assert "2024" in out["ts"]


def test_serialization_ready_nested_list_with_objectid() -> None:
    """Verify serialization ready nested list with objectid."""
    doc = {"nested": [{"_id": ObjectId()}]}
    out = _serialization_ready(doc)
    assert isinstance(out["nested"][0]["_id"], str)


def test_extract_domain_strips_port() -> None:
    """Verify extract domain strips port."""
    assert extract_domain("https://host.example:8443/path") == "host.example"


@pytest.mark.parametrize("page", [0, -3, 1])
def test_paginate_sorted_domains_page_clamped(page: int) -> None:
    """Verify paginate sorted domains page clamped."""
    s = {"a.com", "z.com"}
    out, total = _paginate_sorted_domains(s, page=page, page_size=1, q="")
    assert total == 2
    assert len(out) == 1
