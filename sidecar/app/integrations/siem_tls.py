"""W9-1 TLS syslog transport (RFC 5425), transport only (design docs/design/w9-1-siem-tls.md §1-§3).

``siem_forwarder.send_syslog_lines`` stays the one sender: it resolves and checks the address,
then hands the checked IP here. This module connects to that IP, with the configured name as
SNI and for the certificate name check, verifies the chain against the customer CA (or the
image's system store when none is uploaded), writes octet-counted frames and settles the batch.

There is no way to turn verification off: the context always requires a verified chain, the
host name check and TLS 1.2 or later.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import errno as errno_mod
import hashlib
import logging
import os
import select
import socket
import ssl
import unicodedata
from dataclasses import dataclass
from typing import Any, Sequence
from urllib.parse import unquote

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_SEC = float(os.getenv("SIEM_TLS_CONNECT_TIMEOUT_SEC", "10"))
WRITE_TIMEOUT_SEC = float(os.getenv("SIEM_TLS_WRITE_TIMEOUT_SEC", "15"))
SETTLE_SEC = float(os.getenv("SIEM_TLS_SETTLE_SEC", "0.25"))

_last_error: contextvars.ContextVar[str] = contextvars.ContextVar("siem_tls_last_error", default="")

# Words a key may not carry, after decoding and folding (§13.7).
_SKIP_WORDS = ("verify", "insecure", "skip")


def last_error() -> str:
    """The named reason of the last failed send in this context ('' after a success)."""
    return _last_error.get()


def set_last_error(reason: str) -> None:
    _last_error.set(reason or "")


def refused_key_reason(key: Any) -> str | None:
    """Why a body, query or webhook-query key is refused, or None (§13.7): percent-decoded until
    stable (3 rounds at most), any non-ASCII character refused, then NFKC + casefold and the
    skip-verification words."""
    text = str(key)
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    if any(ord(c) > 0x7F for c in text):
        return "non_ascii_key"
    folded = unicodedata.normalize("NFKC", text).casefold()
    if any(word in folded for word in _SKIP_WORDS):
        return "skip_verification_key"
    return None


def pem_fingerprint(pem: str | None) -> str:
    """Colon hex SHA-256 of the first certificate's DER, or '' (the same form the GET shows)."""
    if not pem:
        return ""
    try:
        der = ssl.PEM_cert_to_DER_cert(_first_cert_pem(pem))
    except (ValueError, ssl.SSLError):
        return ""
    digest = hashlib.sha256(der).hexdigest()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2)).upper()


def _first_cert_pem(pem: str) -> str:
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    start = pem.index(begin)
    stop = pem.index(end, start) + len(end)
    return pem[start:stop] + "\n"


@dataclass(frozen=True)
class SyslogTls:
    """What a TLS destination needs. ``client_key_pem`` is the decrypted key (memory only)."""

    ca_pem: str | None = None
    client_cert_pem: str | None = None
    client_key_pem: str | None = None
    hostname: str = "amastan"  # RFC 5424 HOSTNAME (Q12)
    epoch: int = 0

    def identity(self) -> tuple[str, str]:
        return pem_fingerprint(self.ca_pem), pem_fingerprint(self.client_cert_pem)


def _load_client_chain(ctx: ssl.SSLContext, cert_pem: str, key_pem: str) -> None:
    """The client key never touches disk: an anonymous memfd, read by its /proc path, closed."""
    fd = os.memfd_create("amastan-siem-client", os.MFD_CLOEXEC)
    try:
        os.write(fd, (cert_pem.strip() + "\n" + key_pem.strip() + "\n").encode("utf-8"))
        ctx.load_cert_chain(f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)


def build_client_context(ca_pem: str | None, client: tuple[str, str] | None = None) -> ssl.SSLContext:
    """A verifying client context. With ``ca_pem`` it is the only trust anchor; without one, the
    image's default store. Either way: CERT_REQUIRED, host name check, TLS 1.2 or later."""
    if ca_pem:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=ca_pem)
    else:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if client is not None:
        _load_client_chain(ctx, client[0], client[1])
    return ctx


def _classify_ssl(exc: BaseException) -> str:
    """The named reason of a TLS failure (design §1 table)."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        code = int(getattr(exc, "verify_code", 0) or 0)
        if code in (2, 19, 20, 21):
            return "tls_untrusted_ca"
        if code == 10:
            return "tls_expired"
        if code == 9:
            return "tls_not_yet_valid"
        if code == 62:
            return "tls_name_mismatch"
        msg = str(getattr(exc, "verify_message", "") or exc).lower()
        if "hostname" in msg or "ip address mismatch" in msg:
            return "tls_name_mismatch"
        return f"tls_handshake_failed:{getattr(exc, 'reason', None) or 'verify_failed'}"
    if isinstance(exc, ssl.SSLError):
        reason = str(getattr(exc, "reason", "") or "").upper()
        text = str(exc).upper()
        if "CERTIFICATE_REQUIRED" in reason or "CERTIFICATE REQUIRED" in text:
            return "tls_client_cert_required"
        if "HANDSHAKE_FAILURE" in reason:
            return "tls_client_cert_required"
        return f"tls_handshake_failed:{(getattr(exc, 'reason', None) or 'unknown').lower()}"
    return f"tls_handshake_failed:{type(exc).__name__}"


def _errno_name(exc: OSError) -> str:
    return errno_mod.errorcode.get(int(exc.errno or 0), type(exc).__name__) if exc.errno else type(exc).__name__


@dataclass
class _Conn:
    key: tuple[Any, ...]
    loop: asyncio.AbstractEventLoop
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter

    def usable(self, key: tuple[Any, ...]) -> bool:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        return (
            self.key == key
            and self.loop is loop
            and not self.reader.at_eof()
            and not self.writer.is_closing()
        )

    def close(self) -> None:
        with contextlib.suppress(Exception):
            if self.loop.is_closed():
                return
            self.writer.transport.abort()


class _ReceiverClosed(Exception):
    """EOF in the settle probe: the receiver went away, so the batch is not sent."""


_PEER_GONE = select.POLLHUP | select.POLLERR | getattr(select, "POLLRDHUP", 0)


def _answered_and_gone(writer: asyncio.StreamWriter) -> bool:
    """New connection, before the first write: True when the receiver has sent bytes nobody has
    read yet and has already closed or reset the connection. A TLS 1.3 receiver checks the client
    certificate after the client's side of the handshake is done, so its alert and its reset can
    both be here before we write; a write would then report only the reset.

    Non-blocking, no data consumed: a zero-timeout poll, then MSG_PEEK on a duplicate of the raw
    socket. An open connection is left alone (bytes queued there can be session tickets, and no
    read may wait on them). A reset with nothing queued raises from the peek as the same OSError
    the write would have raised, so it keeps its name."""
    tsock = writer.get_extra_info("socket")
    if tsock is None:
        return False
    with tsock.dup() as raw:
        poller = select.poll()
        poller.register(raw.fileno(), _PEER_GONE)
        if not poller.poll(0):
            return False
        try:
            return bool(raw.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT))
        except (BlockingIOError, InterruptedError):
            return False


# The leader's one open connection (forwarding and replay share it; Test never uses it).
_held: _Conn | None = None


def drop_connection() -> None:
    """Close the held connection (a failure, a destination change, shutdown)."""
    global _held
    if _held is not None:
        _held.close()
        _held = None


async def _open(ip: str, port: int, server_hostname: str, tls: SyslogTls) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    client = None
    if tls.client_cert_pem and tls.client_key_pem:
        client = (tls.client_cert_pem, tls.client_key_pem)
    ctx = build_client_context(tls.ca_pem, client)
    return await asyncio.wait_for(
        asyncio.open_connection(
            host=ip,
            port=int(port),
            ssl=ctx,
            server_hostname=server_hostname,
            ssl_handshake_timeout=CONNECT_TIMEOUT_SEC,
        ),
        timeout=CONNECT_TIMEOUT_SEC,
    )


async def send_frames(
    ip: str,
    port: int,
    server_hostname: str,
    frames: Sequence[bytes],
    tls: SyslogTls,
    *,
    reuse: bool = True,
) -> bool:
    """Write ``frames`` on a verified TLS connection to ``ip`` (the checked address), SNI and name
    check on ``server_hostname``. True only when the connection is still up after the write, the
    drain and the settle probe (§3). On False, ``last_error()`` names why and the connection is
    closed. ``reuse=False`` (the Test) opens a fresh connection and closes it."""
    global _held
    set_last_error("")
    key = (tls.epoch, ip, int(port), server_hostname, *tls.identity())
    conn: _Conn | None = None
    if reuse and _held is not None:
        if _held.usable(key):
            conn = _held
        else:
            drop_connection()
    try:
        if conn is None:
            reader, writer = await _open(ip, port, server_hostname, tls)
            conn = _Conn(key=key, loop=asyncio.get_running_loop(), reader=reader, writer=writer)
            if reuse:
                _held = conn
            if _answered_and_gone(writer):
                # Read what the receiver sent through TLS first: its alert raises here and names
                # the trip. The receiver is gone, so this read ends at once (alert, EOF or reset).
                if await asyncio.wait_for(conn.reader.read(1), timeout=SETTLE_SEC) == b"":
                    raise _ReceiverClosed()
        conn.writer.write(b"".join(frames))
        await asyncio.wait_for(conn.writer.drain(), timeout=WRITE_TIMEOUT_SEC)
        try:
            data = await asyncio.wait_for(conn.reader.read(1), timeout=SETTLE_SEC)
        except asyncio.TimeoutError:
            data = None  # still up: the batch is sent
        if data == b"":
            raise _ReceiverClosed()
    except _ReceiverClosed:
        set_last_error("receiver_closed")
    except asyncio.TimeoutError:
        set_last_error("connect_timeout" if conn is None else "write_failed:timeout")
    except (ssl.SSLError, ssl.CertificateError) as exc:
        set_last_error(_classify_ssl(exc))
    except OSError as exc:
        held = conn.reader.exception() if conn is not None else None
        if isinstance(held, ssl.SSLError):
            set_last_error(_classify_ssl(held))  # the receiver's TLS alert, read before the reset
        else:
            set_last_error(f"{'write_failed' if conn is not None else 'connect_failed'}:{_errno_name(exc)}")
    else:
        if not reuse:
            conn.close()
        return True
    logger.warning("SIEM TLS send to %s:%s (%s) failed: %s", ip, port, server_hostname, last_error())
    if conn is not None:
        conn.close()
    if reuse:
        _held = None
    return False
