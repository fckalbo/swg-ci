"""sidecar.pii_redactor: Luhn, redact_text, set_config."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import sidecar.pii_redactor as pr


def test_luhn_valid_known() -> None:
    """Verify luhn valid known."""
    assert pr._luhn_checksum("4532015112830366") is True


def test_luhn_invalid() -> None:
    """Verify luhn invalid."""
    assert pr._luhn_checksum("4532015112830367") is False


def test_redact_text_password_and_email() -> None:
    """Verify redact text password and email."""
    pr.set_config(enabled=True, mask="[X]")
    s = pr.redact_text('login password=secret123 user@test.com')
    assert "secret123" not in s
    assert "[X]" in s or pr.EMAIL_MASK in s


def test_redact_text_disabled_returns_unchanged() -> None:
    """Verify redact text disabled returns unchanged."""
    pr.set_config(enabled=False)
    raw = "password=keep token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aa.bb"
    assert pr.redact_text(raw) == raw
    pr.set_config(enabled=True)


def test_redact_credit_card_luhn() -> None:
    """Verify redact credit card luhn."""
    pr.set_config(enabled=True, mask="[CARD]")
    pan = "4532015112830366"
    out = pr.redact_text(f"card {pan} end")
    assert pan not in out
    assert "[CARD]" in out


def test_redact_text_empty_when_disabled() -> None:
    """Verify redact text empty when disabled."""
    pr.set_config(enabled=False)
    assert pr.redact_text("") == ""
    pr.set_config(enabled=True)


def test_redact_text_fail_closed_on_regex_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify redact text fail closed on regex error."""
    pr.set_config(enabled=True, mask="[X]")

    def boom(*_a, **_k):
        raise RuntimeError("regex boom")

    fake_pw = MagicMock()
    fake_pw.sub = boom
    monkeypatch.setattr(pr, "PASSWORD_QUERY_RE", fake_pw)
    raw = "safe text only"
    assert pr.redact_text(raw) == pr.REDACTION_ERROR


def test_luhn_single_digit_false() -> None:
    """Verify luhn single digit false."""
    assert pr._luhn_checksum("4") is False
