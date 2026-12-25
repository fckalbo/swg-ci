"""W9-1 trip naming: when the write or the drain fails after the receiver's TLS alert has already
been read, the trip is named by the alert (the same _classify_ssl), not by the write's reset.

A stub connection, because this order cannot be forced with real sockets: the reader holds the
alert, the drain raises ECONNRESET. The real-socket cases are in test_w9_1_siem_tls.py.
"""

from __future__ import annotations

import asyncio
import errno
import ssl
from types import SimpleNamespace

import pytest

from sidecar.app.integrations import siem_tls


def _certificate_required_alert() -> ssl.SSLError:
    exc = ssl.SSLError(1, "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate required")
    exc.reason = "TLSV13_ALERT_CERTIFICATE_REQUIRED"
    return exc


class _Writer:
    def __init__(self) -> None:
        self.transport = SimpleNamespace(abort=lambda: None)
        self.written: list[bytes] = []

    def get_extra_info(self, _name: str):
        return None

    def write(self, data: bytes) -> None:
        self.written.append(data)

    async def drain(self) -> None:
        raise ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")

    def is_closing(self) -> bool:
        return False


def _send(monkeypatch: pytest.MonkeyPatch, held: BaseException | None) -> str:
    async def _go() -> str:
        reader = asyncio.StreamReader()
        if held is not None:
            reader.set_exception(held)

        async def _open(*_a, **_kw):
            return reader, _Writer()

        monkeypatch.setattr(siem_tls, "_open", _open)
        ok = await siem_tls.send_frames(
            "203.0.113.10", 6514, "siem.w9.test", [b"1 x"], siem_tls.SyslogTls(), reuse=False
        )
        assert ok is False
        return siem_tls.last_error()

    return asyncio.run(_go())


def test_drain_reset_after_the_alert_was_read_names_the_alert(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _send(monkeypatch, _certificate_required_alert()) == "tls_client_cert_required"


def test_drain_reset_with_no_alert_stays_econnreset(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _send(monkeypatch, None) == "write_failed:ECONNRESET"
