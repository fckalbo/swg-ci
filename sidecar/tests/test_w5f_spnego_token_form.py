"""W5F / F5: the Windows-login test accepts a bare Kerberos token, not only SPNEGO.

Live on lab1 (19 Dec): a bare Kerberos GSS token (what a Kerberos-only client library hands out) sent
as-is made Keycloak's SPNEGO authenticator throw a NullPointerException; the probe then saw Keycloak's
200 page and reported ``login_form``, which reads like "the ticket was refused". Browsers send SPNEGO
(RFC 4178 NegTokenInit) with the Kerberos token inside, which Keycloak accepts.

The probe now wraps a bare Kerberos token in SPNEGO before sending it. Keycloak still checks the
ticket; success still needs the 302 with code + state. Everything else is sent unchanged, except NTLM,
which Keycloak cannot accept and which means the PC did not use Kerberos at all.

The DER reader below is written independently of the product code on purpose.
"""

from __future__ import annotations

import asyncio
import base64
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from sidecar.app import admin_keycloak_kerberos as kerb_mod
from sidecar.app import config as config_mod

_ORIGIN = "https://admin.example.test:8443"
_REDIRECT = f"{_ORIGIN}/callback"
_REAL_ASYNC_CLIENT = httpx.AsyncClient

# OID values as DER content bytes.
_KRB5_OID = bytes.fromhex("2a864886f712010202")  # 1.2.840.113554.1.2.2
_SPNEGO_OID = bytes.fromhex("2b0601050502")  # 1.3.6.1.5.5.2


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(out)]) + out


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _read_tlv(buf: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """Return (tag, value, next_pos). Strict: definite lengths only, no trailing reads past end."""
    tag = buf[pos]
    first = buf[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        assert 1 <= n <= 4, "indefinite or oversize length"
        length = int.from_bytes(buf[pos : pos + n], "big")
        assert length >= 0x80, "non-minimal long-form length"
        pos += n
    value = buf[pos : pos + length]
    assert len(value) == length, "length runs past the buffer"
    return tag, value, pos + length


def _bare_krb5(inner_len: int = 40) -> bytes:
    """GSS InitialContextToken with the Kerberos OID, TOK_ID 01 00 and fake AP-REQ bytes."""
    body = _tlv(0x06, _KRB5_OID) + b"\x01\x00" + bytes((i * 7) % 256 for i in range(inner_len))
    return _tlv(0x60, body)


def _spnego_parts(token: bytes) -> tuple[list[bytes], bytes]:
    """Parse a SPNEGO NegTokenInit; return (mechTypes OIDs, mechToken)."""
    tag, app, end = _read_tlv(token)
    assert tag == 0x60 and end == len(token)
    tag, oid, pos = _read_tlv(app)
    assert tag == 0x06 and oid == _SPNEGO_OID
    tag, ctx0, end2 = _read_tlv(app, pos)
    assert tag == 0xA0 and end2 == len(app)  # negTokenInit [0]
    tag, seq, end3 = _read_tlv(ctx0)
    assert tag == 0x30 and end3 == len(ctx0)
    mech_types: list[bytes] = []
    mech_token = b""
    p = 0
    while p < len(seq):
        tag, val, p = _read_tlv(seq, p)
        if tag == 0xA0:  # mechTypes [0] SEQUENCE OF OID
            t2, oids, e = _read_tlv(val)
            assert t2 == 0x30 and e == len(val)
            q = 0
            while q < len(oids):
                t3, o, q = _read_tlv(oids, q)
                assert t3 == 0x06
                mech_types.append(o)
        elif tag == 0xA2:  # mechToken [2] OCTET STRING
            t2, octets, e = _read_tlv(val)
            assert t2 == 0x04 and e == len(val)
            mech_token = octets
    return mech_types, mech_token


def _patch_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    monkeypatch.setattr(config_mod, "OIDC_CLIENT_ID", "admin-ui")
    monkeypatch.setattr(config_mod, "ADMIN_UI_ORIGIN", _ORIGIN, raising=False)


def _keycloak_ok(seen: list[str]):
    """Keycloak stand-in: records the Authorization header, answers success (302 code + state)."""

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization", ""))
        state = (parse_qs(urlparse(str(request.url)).query).get("state") or [""])[0]
        return httpx.Response(302, headers={"Location": f"{_REDIRECT}?code=c&state={state}"})

    return handler


def _install(monkeypatch: pytest.MonkeyPatch, handler) -> None:
    transport = httpx.MockTransport(handler)

    def _factory(*args, **kwargs):
        kwargs["transport"] = transport
        kwargs["follow_redirects"] = False
        return _REAL_ASYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(kerb_mod.httpx, "AsyncClient", _factory)


def _probe(authorization: str) -> dict:
    return asyncio.run(kerb_mod._run_spnego_probe_against_keycloak(authorization=authorization))


def _sent_token(header: str) -> bytes:
    scheme, _, b64 = header.partition(" ")
    assert scheme.lower() == "negotiate"
    return base64.b64decode(b64, validate=True)


@pytest.mark.parametrize("inner_len", [40, 200, 3000])
def test_bare_kerberos_token_is_sent_to_keycloak_wrapped_in_spnego(monkeypatch, inner_len):
    """F5: a bare Kerberos GSS token reaches Keycloak as SPNEGO with the same Kerberos bytes inside."""
    _patch_config(monkeypatch)
    seen: list[str] = []
    _install(monkeypatch, _keycloak_ok(seen))
    raw = _bare_krb5(inner_len)

    result = _probe("Negotiate " + base64.b64encode(raw).decode())

    assert result == {"ok": True, "detail": "spnego_ok"}
    assert len(seen) == 1
    mech_types, mech_token = _spnego_parts(_sent_token(seen[0]))
    assert mech_types == [_KRB5_OID]
    assert mech_token == raw  # the ticket itself is passed through byte for byte


def test_spnego_token_is_sent_unchanged(monkeypatch):
    """A browser's SPNEGO token is never re-wrapped."""
    _patch_config(monkeypatch)
    seen: list[str] = []
    _install(monkeypatch, _keycloak_ok(seen))
    raw = _bare_krb5()
    spnego = _tlv(
        0x60,
        _tlv(0x06, _SPNEGO_OID)
        + _tlv(0xA0, _tlv(0x30, _tlv(0xA0, _tlv(0x30, _tlv(0x06, _KRB5_OID))) + _tlv(0xA2, _tlv(0x04, raw)))),
    )
    b64 = base64.b64encode(spnego).decode()

    assert _probe("Negotiate " + b64)["ok"] is True
    assert seen == ["Negotiate " + b64]


def test_unrecognised_token_is_sent_unchanged_and_keycloak_decides(monkeypatch):
    """Anything that is not a bare Kerberos or NTLM token goes to Keycloak as given."""
    _patch_config(monkeypatch)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization", ""))
        return httpx.Response(200, text="<html>login form</html>")

    _install(monkeypatch, handler)
    result = _probe("Negotiate Z2FyYmFnZS10b2tlbi1ub3QtYS1yZWFsLXRpY2tldA==")
    assert result == {"ok": False, "detail": "login_form"}
    assert seen == ["Negotiate Z2FyYmFnZS10b2tlbi1ub3QtYS1yZWFsLXRpY2tldA=="]


def test_ntlm_token_is_refused_with_a_clear_reason_and_keycloak_not_called(monkeypatch):
    """NTLM means the PC did not use Kerberos (SPN, intranet zone or DNS name); say so plainly."""
    _patch_config(monkeypatch)
    seen: list[str] = []
    _install(monkeypatch, _keycloak_ok(seen))
    ntlm = b"NTLMSSP\x00\x01\x00\x00\x00" + b"\x07\x82\x08\xa2" + b"\x00" * 16

    result = _probe("Negotiate " + base64.b64encode(ntlm).decode())

    assert result == {"ok": False, "detail": "ntlm_not_kerberos"}
    assert seen == []


def test_wrapped_ticket_that_keycloak_refuses_stays_not_ok(monkeypatch):
    """Wrapping never turns a refused ticket green: Keycloak's answer still decides."""
    _patch_config(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, headers={"WWW-Authenticate": "Negotiate"}, text="refused")

    _install(monkeypatch, handler)
    result = _probe("Negotiate " + base64.b64encode(_bare_krb5()).decode())
    assert result == {"ok": False, "detail": "ticket_refused"}
