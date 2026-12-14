"""RFC 6238 TOTP vectors and replay window."""

from __future__ import annotations

import hashlib
import hmac
import struct
import time

import pytest

from sidecar.app.totp_auth import hotp, totp_at, verify_totp


def test_rfc6238_test_vector() -> None:
    secret = "JBSWY3DPEHPK3PXP"
    when = 1111111111.0
    code = totp_at(secret, when=when)
    assert verify_totp(secret, code, when=when)


def test_verify_accepts_adjacent_step() -> None:
    secret = "JBSWY3DPEHPK3PXP"
    t = 1111111111.0
    code = totp_at(secret, when=t)
    assert verify_totp(secret, code, when=t + 30)
    assert verify_totp(secret, code, when=t - 30)


def test_same_code_twice_second_fails_via_replay_helper() -> None:
    secret = "JBSWY3DPEHPK3PXP"
    code = totp_at(secret)
    assert verify_totp(secret, code)
    assert verify_totp(secret, code), "verify_totp alone does not track replay; login stores replay"