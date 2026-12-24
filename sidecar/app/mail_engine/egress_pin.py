"""W9-5 (CTO Q10, Q13; ruling EGRESS-PIN): one destination check and pinned connect for the mail engine.

Chat (Apprise over urllib3) and relay mail (smtplib) both connect through ``connect``: the name is
looked up once (bounded: ``LOOKUP_TIMEOUT_S``), every address must pass the check, and only those
addresses are dialled. The caller keeps the name for TLS (SNI, certificate check) and for Host.

One address rule, W9-1's (``siem_forwarder``): ``_refused_reason`` (loopback, link-local, cloud
metadata, unspecified, multicast refused; private ranges allowed: an on-premises relay or receiver is
normal) and ``_own_address_kind`` (the box's own ``SWG_MGMT_IP`` / ``SWG_DATA_IP``, and, ruling Q15, the
mail engine's own container networks and the box's container ranges; unreadable routes refuse). W9-5 is
stricter on one point: when either variable is not set, nothing is sent (a check that cannot verify fails).

With W9-1's overlay the mail engine leaves by the management egress bridge, whose host rules drop
container ranges, loopback, link-local and the box's addresses, and drop everything while the egress
is not open (design §1.5).
"""

from __future__ import annotations

import ipaddress
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any

LOOKUP_TIMEOUT_S = 5.0
# getaddrinfo cannot be cancelled: a stuck lookup keeps its worker. Four workers bound that; when all
# are stuck, the next lookup waits in the queue and times out the same way (refused, never sent).
_LOOKUPS = ThreadPoolExecutor(max_workers=4, thread_name_prefix="egress-lookup")
_UNSET: Any = object()


# Ruling W9-5 P3-FOLD: a refusal says a fixed phrase, never the name or the address it resolved to.
PHRASES = {
    "address_refused": "the destination resolves to an address this appliance does not send to",
    "own_addresses_unknown": "this appliance's own addresses or networks cannot be read by the mail engine, "
                             "so the destination cannot be checked",
    "cannot_resolve": "the destination name lookup failed or took longer than 5 s",
}


class AddressRefused(OSError):
    """Nothing was dialled. ``code`` is a key of ``PHRASES``; the message is that fixed phrase."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"refused ({code}): {PHRASES[code]}")


def _ip(text: str) -> Any:
    ip = ipaddress.ip_address(str(text).split("%", 1)[0])
    return ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped is not None else ip


def own_addresses() -> set[Any]:
    """This appliance's management and data addresses, or ``AddressRefused`` when one is not known
    (W9-5: W9-1's rule refuses nothing more for an empty variable; here an empty one sends nothing)."""
    out = set()
    for key in ("SWG_MGMT_IP", "SWG_DATA_IP"):
        raw = (os.environ.get(key) or "").strip()
        try:
            out.add(_ip(raw))
        except ValueError:
            raise AddressRefused("own_addresses_unknown") from None
    return out


def refused_reason(addr: str) -> str | None:
    """W9-1's verdict on one resolved address (never a copy of its rules), or None."""
    from ..workers import siem_forwarder

    return siem_forwarder._refused_reason(addr) or siem_forwarder._own_address_kind(addr)


def lookup(host: str, port: int, family: int = 0) -> list[tuple]:
    """``socket.getaddrinfo`` bounded by ``LOOKUP_TIMEOUT_S``."""
    future = _LOOKUPS.submit(lambda: socket.getaddrinfo(host, port, family, socket.SOCK_STREAM))
    try:
        answers = future.result(timeout=LOOKUP_TIMEOUT_S)
    except FutureTimeout:
        raise AddressRefused("cannot_resolve") from None
    except (socket.gaierror, UnicodeError):
        raise AddressRefused("cannot_resolve") from None
    if not answers:
        raise AddressRefused("cannot_resolve")
    return answers


def checked(host: str, port: int, family: int = 0) -> list[tuple]:
    """The addresses of ``host``, each one checked; one refused address refuses the name (as for SIEM)."""
    host = str(host).strip("[]")
    own_addresses()
    answers = lookup(host, port, family)
    for *_x, sa in answers:
        why = refused_reason(str(sa[0]))
        if why == "own_networks_unreadable":  # this container's routes cannot be read: cannot verify
            raise AddressRefused("own_addresses_unknown")
        if why:
            raise AddressRefused("address_refused")
    return answers


def connect(host: str, port: int, timeout: Any = _UNSET, *, source_address: Any = None,
            socket_options: Any = None, family: int = 0) -> socket.socket:
    """A TCP socket to one of the checked addresses of ``host`` (never another one)."""
    err: OSError | None = None
    for af, socktype, proto, _name, sa in checked(host, port, family):
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            for opt in socket_options or ():
                sock.setsockopt(*opt)
            if timeout is not _UNSET:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as exc:
            err = exc
            if sock is not None:
                sock.close()
    raise err if err is not None else OSError(f"cannot connect to {host}")
