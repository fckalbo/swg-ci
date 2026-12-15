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
- control plane:  ``{"control_plane_url", "kind"}``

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
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

logger = logging.getLogger(__name__)

SOFTWARE_KIND = "swg-agent-software-v1"
TRUST_KIND = "swg-agent-trust-v1"
TRUST_NEXT_KIND = "swg-agent-trust-next-v1"
CONTROL_PLANE_KIND = "swg-agent-control-plane-v1"
# The bundle file the agent pins the box key from (pilot-connector/internal/pin: BundleBoxKeyFile).
BUNDLE_BOX_KEY_FILE = "box-public-key.pem"


def canonical_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def software_message(entry: dict[str, Any]) -> bytes:
    """Signed form of one software entry: (name, version, url, sha256, args)."""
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


def trust_message(ca_cert_pem: str, interception_ca_pem: str = "") -> bytes:
    obj: dict[str, Any] = {"kind": TRUST_KIND, "ca_cert_pem": ca_cert_pem}
    inter = (interception_ca_pem or "").strip()
    if inter:
        obj["interception_ca_pem"] = inter
    return canonical_bytes(obj)


def trust_next_message(ca_cert_pem: str, interception_ca_pem: str = "") -> bytes:
    obj: dict[str, Any] = {"kind": TRUST_NEXT_KIND, "ca_cert_pem": ca_cert_pem}
    inter = (interception_ca_pem or "").strip()
    if inter:
        obj["interception_ca_pem"] = inter
    return canonical_bytes(obj)


def control_plane_message(control_plane_url: str) -> bytes:
    return canonical_bytes({"kind": CONTROL_PLANE_KIND, "control_plane_url": str(control_plane_url or "")})


def _b64(sig: bytes) -> str:
    return base64.b64encode(sig).decode("ascii")


def sign_software(software: dict[str, Any], sign: Callable[[bytes], bytes]) -> dict[str, Any]:
    """Copy of desired-state ``software`` with a ``signature`` on every entry (assigned and available)."""
    out = copy.deepcopy(software)
    for key in ("browsers", "available"):
        rows = out.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if isinstance(row, dict):
                row["signature"] = _b64(sign(software_message(row)))
    return out


def sign_trust(trust: dict[str, Any], sign: Callable[[bytes], bytes]) -> dict[str, Any]:
    """Copy of desired-state ``trust`` with a ``signature`` over its CA PEM(s) (none without a PEM)."""
    out = dict(trust)
    pem = str(out.get("ca_cert_pem") or "")
    inter = str(out.get("interception_ca_pem") or "")
    if pem:
        out["signature"] = _b64(sign(trust_message(pem, inter)))
    nxt = out.get("next_ca")
    if isinstance(nxt, dict) and str(nxt.get("ca_cert_pem") or ""):
        nxt = dict(nxt)
        nxt_inter = str(nxt.get("interception_ca_pem") or "")
        nxt["signature"] = _b64(sign(trust_next_message(str(nxt["ca_cert_pem"]), nxt_inter)))
        out["next_ca"] = nxt
    return out


async def sign_desired_state(body: dict[str, Any]) -> None:
    """Sign ``body["trust"]`` and ``body["software"]`` in place with the box key.

    Without the box identity (Mongo down) the entries stay unsigned: the agent then refuses the
    CA and every package and reports it, instead of installing something unverified.
    """
    try:
        from ..licensing.identity import get_box_identity

        box = await get_box_identity()
    except Exception as exc:
        logger.warning("desired-state not signed (box identity unavailable): %s", type(exc).__name__)
        return
    if isinstance(body.get("trust"), dict):
        body["trust"] = sign_trust(body["trust"], box.sign)
    if isinstance(body.get("software"), dict):
        body["software"] = sign_software(body["software"], box.sign)
    url = str(body.get("control_plane_url") or "").strip()
    if url:
        body["control_plane_url_signature"] = _b64(box.sign(control_plane_message(url)))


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
