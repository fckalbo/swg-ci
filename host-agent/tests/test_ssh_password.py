"""Unit tests for operator password status / verify helpers."""

from __future__ import annotations

from unittest import mock

import pytest

from swg_host_agent import ssh_ops


def test_operator_password_set_empty_or_locked(monkeypatch: pytest.MonkeyPatch) -> None:
    for field in ("", "*", "!", "!!", "!*", "!$6$abc"):
        monkeypatch.setattr(ssh_ops, "_shadow_password_field", lambda _u, f=field: f)
        assert ssh_ops.operator_password_set() is False


def test_operator_password_set_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ssh_ops, "_shadow_password_field", lambda _u: "$6$rounds=5000$saltsalt$abcdef")
    assert ssh_ops.operator_password_set() is True


def test_verify_when_unset_allows_empty_current(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ssh_ops, "operator_password_set", lambda: False)
    monkeypatch.setattr(ssh_ops, "_shadow_password_field", lambda _u: "")
    assert ssh_ops.verify_operator_password("") is True


def test_verify_uses_crypt_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ssh_ops, "_shadow_password_field", lambda _u: "$6$salt$hash")
    monkeypatch.setattr(ssh_ops, "operator_password_set", lambda: True)
    monkeypatch.setattr(ssh_ops, "_crypt_check", lambda pw, stored: pw == "TestPass9!" and stored.startswith("$6$"))
    assert ssh_ops.verify_operator_password("TestPass9!") is True
    assert ssh_ops.verify_operator_password("wrong-password") is False


def test_rotate_requires_current_when_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ssh_ops, "operator_password_set", lambda: True)
    monkeypatch.setattr(ssh_ops, "verify_operator_password", lambda _p: False)
    with pytest.raises(ValueError, match="current password"):
        ssh_ops.rotate_operator_password("NewPass99!", confirm_password="NewPass99!", current_password="bad")


def test_rotate_confirm_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ssh_ops, "operator_password_set", lambda: False)
    with pytest.raises(ValueError, match="confirmation"):
        ssh_ops.rotate_operator_password("NewPass99!", confirm_password="OtherPass9")


def test_rotate_ok_without_current_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ssh_ops, "operator_password_set", lambda: False)
    monkeypatch.setattr(ssh_ops, "_audit", lambda _m: None)

    class _Proc:
        returncode = 0
        stderr = ""

    with mock.patch("subprocess.run", return_value=_Proc()):
        out = ssh_ops.rotate_operator_password(
            "NewPass99!", confirm_password="NewPass99!", current_password=None
        )
    assert out["ok"] is True
    assert out["password_set"] is True
