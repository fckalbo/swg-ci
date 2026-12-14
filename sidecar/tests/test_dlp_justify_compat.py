"""JustifyBody accepts missing path (Wave 1b-05 — no opaque 422)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sidecar.app.pilot.dlp_routes import JustifyBody


def test_justify_without_path_is_valid() -> None:
    body = JustifyBody(
        correlation_id="corr-12345678",
        justification="business need",
    )
    assert body.path == ""
    assert body.dest_class == "usb"


def test_justify_with_path_still_works() -> None:
    body = JustifyBody(
        correlation_id="corr-12345678",
        path=r"C:\\Users\\a\\secret.docx",
        justification="ticket-42",
        dest_class="usb",
        sensitivity_class="Confidential",
    )
    assert "secret.docx" in body.path


def test_justify_short_text_still_rejected() -> None:
    with pytest.raises(ValidationError):
        JustifyBody(correlation_id="corr-12345678", justification="no")
