"""F-016 password policy (length, common list, username substring)."""

from __future__ import annotations

import pytest

from sidecar.app.password_policy import PasswordPolicyError, validate_password


def test_a_run_of_eights_refused() -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password("aaaaaaaa", "alice")


def test_password1234_refused() -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password("Password1234", "alice")


def test_contains_username_refused() -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password("alice-long-pass-99", "alice")


def test_strong_password_accepted() -> None:
    validate_password("correct-horse-battery-1", "alice")