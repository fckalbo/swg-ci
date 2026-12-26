"""Box-key signatures over what the Windows agent installs (F-002).

The agent pins this appliance's box key (the Ed25519 licence identity, ``licensing/identity.py``)
from its install bundle and refuses a desired-state CA or software package the key did not sign.
Each signature covers the canonical JSON of exactly the fields the agent acts on, plus a ``kind``
so a signature over one kind of object cannot stand for another:

- software entry: ``{"args", "kind", "name", "sha256", "url", "version"}`` (``name`` is the entry id)
- trust:          ``{"ca_cert_pem", "kind"}`` and, when CAs are split (W4-CA / Q9), also
                  ``interception_ca_pem`` (OS/browser store). Legacy single-CA boxes omit it
                  so the signed bytes stay identical to the PF11 vector.
- next CA:        ``{"ca_cert_pem", "kind"}`` with its own kind (W2-PF11): the control-plane
                  CA staged for a rotation, to trust *in addition* to the pinned one until
                  the switch; optional ``interception_ca_pem`` on the same object (same kind,
                  same staging channel — never a second channel). A signature over one kind
                  can never stand for an order to trust *instead*.
- control plane:  legacy ``{"control_plane_url", "kind"}``.

F-115 upgrade path: every signed object keeps the LEGACY signature in ``signature`` (v1 kinds,
same bytes as PF11 / W2-Q) and adds a SECOND signature in ``signature_v2`` under NEW kind
strings (``…-v2``) that also cover ``counter`` and ``issued_at`` (and for control-plane,
``host`` / ``port`` — F-130). Old agents ignore ``signature_v2``. New agents verify v2 when
present; once a v2 entry has been accepted for a kind they refuse a v1-only entry.

W7 row 14 (docs/design/w7-software-sign-v2.md): a software row that says its platform (``os``,
``format``, ``arch``: windows/msi or linux/deb) also gets ``signature_v3`` under
``swg-agent-software-v3``, which covers the v2 fields plus that platform. Each agent rebuilds it
with its OWN platform, so a row for one OS never verifies on another. A Linux row carries the v3
form only: an agent that does not know it refuses the row as unsigned. Windows rows keep the v1
and v2 signatures over the same bytes as before.

Canonical JSON is ``json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)``.
The agent writes the same bytes (``pilot-connector/internal/pin/signed.go``); both test suites
pin one shared vector. The private key is used only through ``BoxIdentity.sign``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import logging
import time
from typing import Any, Callable
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

logger = logging.getLogger(__name__)

SOFTWARE_KIND = "swg-agent-software-v1"
TRUST_KIND = "swg-agent-trust-v1"
TRUST_NEXT_KIND = "swg-agent-trust-next-v1"
CONTROL_PLANE_KIND = "swg-agent-control-plane-v1"

SOFTWARE_KIND_V2 = "swg-agent-software-v2"
SOFTWARE_KIND_V3 = "swg-agent-software-v3"
TRUST_KIND_V2 = "swg-agent-trust-v2"
TRUST_NEXT_KIND_V2 = "swg-agent-trust-next-v2"
CONTROL_PLANE_KIND_V2 = "swg-agent-control-plane-v2"

# The bundle file the agent pins the box key from (pilot-connector/internal/pin: BundleBoxKeyFile).
BUNDLE_BOX_KEY_FILE = "box-public-key.pem"

# Process-local last-issued counters when Redis is unavailable (never restart at 1).
_local_counters: dict[str, int] = {}

# Atomic time-based counter: next = max(now_ms, last+1). Shared by every sidecar via Redis.
_COUNTER_LUA = """
local last = tonumber(redis.call('GET', KEYS[1]) or '0')
local now = tonumber(ARGV[1])
local nxt = now
if last + 1 > nxt then
  nxt = last + 1
end
redis.call('SET', KEYS[1], nxt)
return nxt
"""


def canonical_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def software_message(entry: dict[str, Any]) -> bytes:
    """Legacy signed form (v1 kind, no counter) — field ``signature``."""
    args = entry.get("args") or []
    return canonical_bytes(
        {
            "kind": SOFTWARE_KIND,
            "name": str(entry.get("id") or ""),
            "version": str(entry.get("version") or ""),
            "url": str(entry.get("url") or ""),
            "sha256": str(entry.get("sha256") or ""),
            "args": [str(a) for a in args],
        }
    )


def software_message_v2(
    entry: dict[str, Any],
    *,
    counter: int | None = None,
    issued_at: str | None = None,
) -> bytes:
    """Fresh signed form (v2 kind + counter/issued_at) — field ``signature_v2``."""
    args = entry.get("args") or []
    c = counter if counter is not None else entry.get("counter")
    issued = issued_at if issued_at is not None else entry.get("issued_at")
    obj: dict[str, Any] = {
        "kind": SOFTWARE_KIND_V2,
        "name": str(entry.get("id") or ""),
        "version": str(entry.get("version") or ""),
        "url": str(entry.get("url") or ""),
        "sha256": str(entry.get("sha256") or ""),
        "args": [str(a) for a in args],
        "counter": int(c or 0),
        "issued_at": str(issued or "").strip(),
    }
    return canonical_bytes(obj)


def software_message_v3(
    entry: dict[str, Any],
    *,
    counter: int | None = None,
    issued_at: str | None = None,
) -> bytes:
    """OS-bound signed form (v2 fields + os/format/arch) — field ``signature_v3`` (W7 row 14)."""
    args = entry.get("args") or []
    c = counter if counter is not None else entry.get("counter")
    issued = issued_at if issued_at is not None else entry.get("issued_at")
    return canonical_bytes(
        {
            "kind": SOFTWARE_KIND_V3,
            "name": str(entry.get("id") or ""),
            "version": str(entry.get("version") or ""),
            "url": str(entry.get("url") or ""),
            "sha256": str(entry.get("sha256") or ""),
            "args": [str(a) for a in args],
            "counter": int(c or 0),
            "issued_at": str(issued or "").strip(),
            "os": str(entry.get("os") or ""),
            "format": str(entry.get("format") or ""),
            "arch": str(entry.get("arch") or ""),
        }
    )


def trust_message(ca_cert_pem: str, interception_ca_pem: str = "") -> bytes:
    """Legacy trust message (v1 kind) — field ``signature``."""
    obj: dict[str, Any] = {"kind": TRUST_KIND, "ca_cert_pem": ca_cert_pem}
    inter = (interception_ca_pem or "").strip()
    if inter:
        obj["interception_ca_pem"] = inter
    return canonical_bytes(obj)


def trust_message_v2(
    ca_cert_pem: str,
    interception_ca_pem: str = "",
    *,
    counter: int | None = None,
    issued_at: str | None = None,
) -> bytes:
    obj: dict[str, Any] = {
        "kind": TRUST_KIND_V2,
        "ca_cert_pem": ca_cert_pem,
        "counter": int(counter or 0),
        "issued_at": str(issued_at or "").strip(),
    }
    inter = (interception_ca_pem or "").strip()
    if inter:
        obj["interception_ca_pem"] = inter
    return canonical_bytes(obj)


def trust_next_message(ca_cert_pem: str, interception_ca_pem: str = "") -> bytes:
    """Legacy next-CA message (v1 kind) — field ``signature``."""
    obj: dict[str, Any] = {"kind": TRUST_NEXT_KIND, "ca_cert_pem": ca_cert_pem}
    inter = (interception_ca_pem or "").strip()
    if inter:
        obj["interception_ca_pem"] = inter
    return canonical_bytes(obj)


def trust_next_message_v2(
    ca_cert_pem: str,
    interception_ca_pem: str = "",
    *,
    counter: int | None = None,
    issued_at: str | None = None,
) -> bytes:
    obj: dict[str, Any] = {
        "kind": TRUST_NEXT_KIND_V2,
        "ca_cert_pem": ca_cert_pem,
        "counter": int(counter or 0),
        "issued_at": str(issued_at or "").strip(),
    }
    inter = (interception_ca_pem or "").strip()
    if inter:
        obj["interception_ca_pem"] = inter
    return canonical_bytes(obj)


def control_plane_host_port(control_plane_url: str) -> tuple[str, str]:
    """Lowercase host and decimal port from a control-plane URL (F-130)."""
    parsed = urlparse(str(control_plane_url or "").strip())
    host = (parsed.hostname or "").strip().lower()
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return host, str(port)


def control_plane_message(control_plane_url: str) -> bytes:
    """Legacy control-plane message (v1 kind) — field ``control_plane_url_signature``."""
    return canonical_bytes(
        {"kind": CONTROL_PLANE_KIND, "control_plane_url": str(control_plane_url or "")}
    )


def control_plane_message_v2(
    control_plane_url: str,
    *,
    counter: int | None = None,
    issued_at: str | None = None,
) -> bytes:
    url = str(control_plane_url or "")
    host, port = control_plane_host_port(url)
    return canonical_bytes(
        {
            "kind": CONTROL_PLANE_KIND_V2,
            "control_plane_url": url,
            "host": host,
            "port": port,
            "counter": int(counter or 0),
            "issued_at": str(issued_at or "").strip(),
        }
    )


def _b64(sig: bytes) -> str:
    return base64.b64encode(sig).decode("ascii")


def _issued_at_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _now_ms() -> int:
    return int(time.time() * 1000)


def reset_local_sign_counters_for_test() -> None:
    """Clear process-local counters (tests only)."""
    _local_counters.clear()


async def next_sign_counter(kind: str, *, now_ms: int | None = None) -> int:
    """Allocate a time-based monotonic counter for a signing kind (F-115).

    ``counter = max(now_ms, last_issued + 1)``. ``last_issued`` is kept in Redis with an atomic
    Lua compare-and-set shared by every sidecar. When Redis is unavailable, the same formula
    uses the process-local last value (never restarts at 1 after a flush or process restart —
    wall-clock milliseconds keep moving forward).
    """
    now = int(now_ms) if now_ms is not None else _now_ms()
    if now <= 0:
        now = _now_ms()
    key = f"swg:pilot:sign_counter:{kind}"
    try:
        from .. import database

        r = getattr(database, "redis_client", None)
        if r is not None:
            n = await r.eval(_COUNTER_LUA, 1, key, str(now))
            n = int(n)
            _local_counters[kind] = n
            return n
    except Exception:
        logger.debug("sign counter redis unavailable for %s", kind, exc_info=True)
    last = int(_local_counters.get(kind) or 0)
    n = max(now, last + 1)
    _local_counters[kind] = n
    return n


def sign_software(
    software: dict[str, Any],
    sign: Callable[[bytes], bytes],
    *,
    counter: int | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """Copy of desired-state ``software`` with legacy ``signature`` and optional ``signature_v2``;
    a row that says its platform also gets ``signature_v3``, and a Linux row gets only that."""
    out = copy.deepcopy(software)
    issued = issued_at or _issued_at_now()
    for key in ("browsers", "available"):
        rows = out.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            platform = str(row.get("os") or "")
            linux = platform == "linux"
            for stale in ("signature", "signature_v2", "signature_v3"):
                row.pop(stale, None)
            if not linux:
                row["signature"] = _b64(sign(software_message(row)))
            if counter is not None and int(counter) > 0:
                row["counter"] = int(counter)
                row["issued_at"] = issued
                if not linux:
                    row["signature_v2"] = _b64(
                        sign(software_message_v2(row, counter=row["counter"], issued_at=row["issued_at"]))
                    )
                if platform:
                    row["signature_v3"] = _b64(
                        sign(software_message_v3(row, counter=row["counter"], issued_at=row["issued_at"]))
                    )
    return out


def sign_trust(
    trust: dict[str, Any],
    sign: Callable[[bytes], bytes],
    *,
    counter: int | None = None,
    issued_at: str | None = None,
    next_counter: int | None = None,
) -> dict[str, Any]:
    """Copy of desired-state ``trust`` with legacy ``signature`` and optional ``signature_v2``."""
    out = dict(trust)
    pem = str(out.get("ca_cert_pem") or "")
    inter = str(out.get("interception_ca_pem") or "")
    issued = issued_at or _issued_at_now()
    if pem:
        out["signature"] = _b64(sign(trust_message(pem, inter)))
        if counter is not None and int(counter) > 0:
            out["counter"] = int(counter)
            out["issued_at"] = issued
            out["signature_v2"] = _b64(
                sign(trust_message_v2(pem, inter, counter=out["counter"], issued_at=out["issued_at"]))
            )
    nxt = out.get("next_ca")
    if isinstance(nxt, dict) and str(nxt.get("ca_cert_pem") or ""):
        nxt = dict(nxt)
        nxt_inter = str(nxt.get("interception_ca_pem") or "")
        nxt["signature"] = _b64(sign(trust_next_message(str(nxt["ca_cert_pem"]), nxt_inter)))
        nc = next_counter if next_counter is not None else counter
        if nc is not None and int(nc) > 0:
            nxt["counter"] = int(nc)
            nxt["issued_at"] = issued
            nxt["signature_v2"] = _b64(
                sign(
                    trust_next_message_v2(
                        str(nxt["ca_cert_pem"]),
                        nxt_inter,
                        counter=nxt["counter"],
                        issued_at=nxt["issued_at"],
                    )
                )
            )
        out["next_ca"] = nxt
    return out


async def sign_desired_state(body: dict[str, Any]) -> None:
    """Sign ``body["trust"]`` and ``body["software"]`` in place with the box key.

    Without the box identity (Mongo down) the entries stay unsigned: the agent then refuses the
    CA and every package and reports it, instead of installing something unverified.

    Dual form (F-115): legacy ``signature`` (v1 kinds, PF11-compatible) plus ``signature_v2``
    (v2 kinds with counter / issued_at; control-plane also binds host:port — F-130).
    """
    try:
        from ..licensing.identity import get_box_identity

        box = await get_box_identity()
    except Exception as exc:
        logger.warning("desired-state not signed (box identity unavailable): %s", type(exc).__name__)
        return
    issued = _issued_at_now()
    if isinstance(body.get("trust"), dict):
        trust_c = await next_sign_counter(TRUST_KIND_V2)
        next_c = (
            await next_sign_counter(TRUST_NEXT_KIND_V2)
            if isinstance(body["trust"].get("next_ca"), dict)
            else None
        )
        body["trust"] = sign_trust(
            body["trust"], box.sign, counter=trust_c, issued_at=issued, next_counter=next_c
        )
    if isinstance(body.get("software"), dict):
        soft_c = await next_sign_counter(SOFTWARE_KIND_V2)
        body["software"] = sign_software(body["software"], box.sign, counter=soft_c, issued_at=issued)
    url = str(body.get("control_plane_url") or "").strip()
    if url:
        cp_c = await next_sign_counter(CONTROL_PLANE_KIND_V2)
        body["control_plane_counter"] = cp_c
        body["control_plane_issued_at"] = issued
        body["control_plane_url_signature"] = _b64(box.sign(control_plane_message(url)))
        body["control_plane_url_signature_v2"] = _b64(
            box.sign(control_plane_message_v2(url, counter=cp_c, issued_at=issued))
        )


def public_key_sha256(public_pem: str) -> str:
    """Lowercase hex SHA-256 of the key's DER SubjectPublicKeyInfo (what the agent pins)."""
    der = load_pem_public_key(public_pem.encode("utf-8")).public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def ca_sha256(ca_pem: bytes) -> str:
    """Lowercase hex SHA-256 of the (first) certificate's DER."""
    return hashlib.sha256(x509.load_pem_x509_certificate(ca_pem).public_bytes(Encoding.DER)).hexdigest()


async def appliance_pin() -> dict[str, str]:
    """``{"ca_sha256", "box_key_sha256"}`` for the enrol answer: the same CA and box key the
    Windows bundle carries (``ca.crt`` from ``agent_package.appliance_ca_bytes``, and
    ``BUNDLE_BOX_KEY_FILE``). Empty when either is unavailable: a current agent then aborts its
    enrolment (fail closed); older agents ignore the field.
    """
    try:
        from ..licensing.identity import get_box_identity
        from .agent_package import appliance_ca_bytes

        ca = ca_sha256(appliance_ca_bytes())
        box = await get_box_identity()
        key = public_key_sha256(box.public_pem)
    except Exception as exc:
        logger.warning("enrol answer carries no appliance pin: %s", exc)
        return {}
    return {"ca_sha256": ca, "box_key_sha256": key}


async def box_public_key_pem() -> bytes:
    """The box public key (PEM SubjectPublicKeyInfo) for the Windows bundle (``BUNDLE_BOX_KEY_FILE``).

    Raises ``RuntimeError`` when the box identity is unavailable: the bundle download must then be
    refused, because a PC installed without the key cannot enrol.
    """
    from ..licensing.identity import get_box_identity

    try:
        box = await get_box_identity()
    except Exception as exc:
        raise RuntimeError(
            "Cannot build the Windows agent bundle: the appliance key is unavailable "
            f"({type(exc).__name__}). Retry when the database is up."
        ) from exc
    return box.public_pem.encode("utf-8")
