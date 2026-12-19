"""The one way the sidecar opens an LDAP connection (W5F-DIR).

ldaps:// and StartTLS check the directory's certificate before the caller binds (sends the password):
``ldap3.Tls(validate=CERT_REQUIRED)`` against the system CA bundle (OpenSSL default paths; there is no
directory CA setting yet, so a private-CA directory fails until one exists), the URL host matched by
ldap3 2.9.1 after the handshake (core/tls.py:239-240; it turns OpenSSL's own check off at :190), and
TLS 1.2 or later on the socket. A failure raises ``LdapTlsUnverified``; nothing is retried in plaintext
or without the check. Plain ldap:// without StartTLS opens as before (reported as plaintext by
``_tls_honesty_from_connection``).

ldap3 is passed in: callers import it lazily (``ldap3_missing`` / 501 when it is absent).
"""

from __future__ import annotations

import ssl
from typing import Any

LDAP_TLS_UNVERIFIED = "ldap_tls_unverified"
LDAP_TLS_UNVERIFIED_DETAIL = (
    "The directory's certificate did not verify (ldap_tls_unverified), so the bind password was not sent. "
    "The certificate must be issued by a certificate authority in the appliance's system trust store and name "
    "the server in the connection URL, over TLS 1.2 or later."
)

_TLS_OK = frozenset({"TLSv1.2", "TLSv1.3"})
# ldap3 re-raises TLS errors as classes made at run time from these and the original error
# (core/exceptions.py communication_exception_factory / start_tls_exception_factory).
_LDAP3_TLS_ERRORS = frozenset({"LDAPCertificateError", "LDAPStartTLSError"})


class LdapTlsUnverified(RuntimeError):
    """ldaps:// or StartTLS did not give TLS 1.2+ with a verified certificate; the caller must not bind."""

    def __init__(self) -> None:
        super().__init__(LDAP_TLS_UNVERIFIED)


def ldap_server(ldap3: Any, connection_url: str) -> Any:
    """ldap3 Server for a directory URL, with the certificate check used by ldaps:// and StartTLS."""
    return ldap3.Server(
        (connection_url or "").strip(),
        get_info=ldap3.NONE,
        connect_timeout=8,
        tls=ldap3.Tls(validate=ssl.CERT_REQUIRED),
    )


def open_ldap(conn: Any, *, connection_url: str, use_start_tls: bool) -> None:
    """Open ``conn`` (built on ``ldap_server``) and, for ldaps:// or StartTLS, prove TLS before the caller binds."""
    use_ssl = (connection_url or "").strip().lower().startswith("ldaps://")
    try:
        conn.open()
        if use_start_tls and not use_ssl:
            conn.start_tls(read_server_info=False)
    except Exception as exc:
        if _is_tls_failure(exc):
            raise LdapTlsUnverified() from exc
        raise
    if (use_ssl or use_start_tls) and _tls_version(conn) not in _TLS_OK:
        raise LdapTlsUnverified()


def _tls_version(conn: Any) -> str | None:
    """``ssl.SSLSocket.version()`` of the connection; a plain socket has none."""
    version = getattr(getattr(conn, "socket", None), "version", None)
    return version() if callable(version) else None


def _is_tls_failure(exc: BaseException) -> bool:
    if isinstance(exc, ssl.SSLError) or any(cls.__name__ in _LDAP3_TLS_ERRORS for cls in type(exc).__mro__):
        return True
    # Several server addresses: LDAPSocketOpenError('unable to open socket', [(error, address), ...])
    # (ldap3 strategy/base.py open).
    args = getattr(exc, "args", ())
    if len(args) > 1 and isinstance(args[1], list):
        return any(
            isinstance(item, tuple) and item and isinstance(item[0], BaseException) and _is_tls_failure(item[0])
            for item in args[1]
        )
    return False
