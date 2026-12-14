"""Per-appliance licence identity (founder pack doc 15, L2/L3/L4).

Each appliance has one ``deployment_id`` and one Ed25519 *box key*, created on first use.

- The activation request the customer sends to Amastan carries the deployment_id + box public key.
- The vendor mints a licence bound to that deployment_id; a bound licence only activates here.
- Usage reports are signed with the box key, so the vendor can trust where a report came from.

F-116 / W3-P: the private key lives in a 0600 file at ``BOX_PRIVATE_KEY_PATH`` (compose sets
``/var/lib/swg-box-key/box-private.pem`` on the dedicated ``box_key_data`` volume; ``config.py``
may still default to the old backup_data path). On load, a one-time move copies the legacy
backup_data file to the new path. On the first start after upgrade the Mongo copy is written
to the file and then removed from Mongo; the public key (and fingerprint) stay so enrolled
agents' pins remain valid.

W3-S2-r2: first-create stages the private key and promotes only after winning the Mongo insert;
every load derives the public key from the file private and fails closed if it differs from
Mongo ``public_pem``.

W3-S2-r3: on any create ``insert_one`` exception, re-read Mongo — promote staging if
``public_pem`` matches this attempt, discard if another public won, keep staging and retry
if no document. Migrate never ``$unset``s Mongo ``private_pem`` until the on-disk file's
derived public matches Mongo ``public_pem`` (stale file keeps the Mongo recovery copy).

W3-S2-r4: when the canonical file is missing and Mongo has ``public_pem`` but no
``private_pem``, scan sibling ``box-private.pem.creating.*`` staging files, promote the
first whose derived public matches, then delete only non-matching stale staging. If
promote fails after a successful insert, keep staging, raise inbox critical, and let
the next load recover.
"""

from __future__ import annotations

import logging
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from .. import config, database
from ..ai_pack import box_key_store

logger = logging.getLogger(__name__)

_COLLECTION = "license_box_identity"
_DOC_ID = "singleton"
_BOX_KEY_MISMATCH_INBOX = "licence.box_key_mismatch"

# Tokens with these deployment_ids are not bound to one box (lab mints, legacy tokens).
UNBOUND_DEPLOYMENT_IDS = frozenset({"", "default", "dep-local", "dep-local-dev"})


@dataclass(frozen=True)
class BoxIdentity:
    deployment_id: str
    private_pem: str
    public_pem: str
    created_at: int

    def sign(self, data: bytes) -> bytes:
        key = load_pem_private_key(self.private_pem.encode("utf-8"), password=None)
        return key.sign(data)


_cached: BoxIdentity | None = None


_HOST_ID_RE = re.compile(r"^dep-[0-9a-f]{16}$")


def host_appliance_id() -> str:
    """The appliance id Setup created on the host (SWG_APPLIANCE_ID), or "" if absent or malformed."""
    value = (config.SWG_APPLIANCE_ID or "").strip()
    return value if _HOST_ID_RE.match(value) else ""


def _public_pem_from_private(private_pem: str) -> str:
    key = load_pem_private_key(private_pem.encode("utf-8"), password=None)
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def _new_identity_material() -> tuple[dict, str]:
    """Generate a Mongo identity doc (public only) and the matching private PEM.

    Does not write any file — caller stages, inserts, then promotes or discards.
    """
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    doc = {
        "_id": _DOC_ID,
        "deployment_id": host_appliance_id() or f"dep-{secrets.token_hex(8)}",
        "public_pem": public_pem,
        "created_at": int(time.time()),
    }
    return doc, private_pem


def _new_identity_doc() -> dict:
    """Public Mongo document for a new identity (no private key, no file write)."""
    doc, _private_pem = _new_identity_material()
    return doc


def _collection():
    if database.mongo_collection is None:
        raise RuntimeError("Mongo unavailable: appliance identity not loaded")
    return database.mongo_collection.database[_COLLECTION]


async def _migrate_private_key_to_file(coll, doc: dict) -> dict:
    """Move ``private_pem`` from Mongo to the box key file; return the refreshed document.

    Never ``$unset`` Mongo ``private_pem`` when an existing file's derived public disagrees
    with Mongo ``public_pem`` — keep the Mongo copy for recovery and refuse to sign.
    """
    private_pem = doc.get("private_pem")
    if not private_pem:
        return doc
    path = box_key_store.private_key_path()
    mongo_public = str(doc.get("public_pem") or "").strip()
    if not box_key_store.private_key_file_exists(path=path):
        box_key_store.write_private_key_file(str(private_pem), path=path)
        logger.info("appliance box key migrated to file path=%s", path)
    else:
        # File already present (partial prior run): only drop Mongo after the file matches.
        file_pem = box_key_store.read_private_key_file(path=path)
        try:
            derived = _public_pem_from_private(file_pem)
        except Exception as exc:  # noqa: BLE001 — unreadable/corrupt PEM
            logger.error(
                "appliance box key file unreadable during migrate; keeping Mongo private_pem: %s",
                type(exc).__name__,
            )
            await _inbox_box_key_critical(
                "Appliance box private key file is unreadable during migrate; "
                "Mongo private key kept for recovery; signing is refused until repaired."
            )
            raise RuntimeError(
                "appliance box private key file unreadable during migrate; "
                "Mongo private kept for recovery; refusing to sign"
            ) from exc
        if derived.strip() != mongo_public:
            logger.error(
                "appliance box key mismatch during migrate: existing file disagrees with "
                "Mongo public_pem; keeping Mongo private_pem for recovery"
            )
            await _inbox_box_key_critical(
                "Appliance box private key file does not match the stored public key during "
                "migrate; Mongo private key kept for recovery; signing is refused until repaired."
            )
            raise RuntimeError(
                "appliance box key mismatch during migrate: stale file disagrees with "
                "Mongo public_pem; Mongo private kept for recovery; refusing to sign"
            )
        logger.info("appliance box key file already present and matches; removing Mongo private_pem")
    await coll.update_one({"_id": _DOC_ID}, {"$unset": {"private_pem": ""}})
    refreshed = await coll.find_one({"_id": _DOC_ID})
    return refreshed or {k: v for k, v in doc.items() if k != "private_pem"}


async def _inbox_box_key_critical(summary: str) -> None:
    """Raise a critical inbox row; never include key material in summary or logs."""
    try:
        from ..notifications import inbox as notifications_inbox

        await notifications_inbox.upsert_firing(
            _BOX_KEY_MISMATCH_INBOX,
            source="sidecar",
            name=_BOX_KEY_MISMATCH_INBOX,
            severity="critical",
            summary=summary,
        )
    except Exception as exc:  # noqa: BLE001 — identity refusal must not depend on inbox
        logger.warning("box key mismatch inbox notify failed: %s", type(exc).__name__)


async def _refuse_mismatched_box_key(*, private_pem: str, public_pem: str) -> None:
    """Fail closed when the file private key does not derive to Mongo ``public_pem``."""
    try:
        derived = _public_pem_from_private(private_pem)
    except Exception as exc:  # noqa: BLE001 — unreadable/corrupt PEM
        logger.error("appliance box private key unreadable: %s", type(exc).__name__)
        await _inbox_box_key_critical(
            "Appliance box private key file is unreadable; signing is refused until repaired."
        )
        raise RuntimeError("appliance box private key unreadable; refusing to sign") from exc
    if derived.strip() != (public_pem or "").strip():
        logger.error(
            "appliance box key mismatch: file private does not match Mongo public_pem; refusing to sign"
        )
        await _inbox_box_key_critical(
            "Appliance box private key file does not match the stored public key; "
            "signing is refused until the shared key file is restored."
        )
        raise RuntimeError(
            "appliance box key mismatch: file private disagrees with Mongo public_pem; refusing to sign"
        )


async def _promote_staging_or_keep(*, staging, context: str) -> None:
    """Promote staging to the canonical path; on OSError keep staging and refuse.

    Binding rule: never delete the only matching private copy when promote fails.
    """
    try:
        box_key_store.promote_staged_private_key(staging)
    except OSError as exc:
        logger.error(
            "appliance box key promote failed after %s; staging kept path=%s err=%s",
            context,
            staging,
            type(exc).__name__,
        )
        await _inbox_box_key_critical(
            "Appliance box private key promote failed after identity insert; "
            f"staging kept at {staging} ({type(exc).__name__}); signing refused until load recovers."
        )
        raise RuntimeError(
            "appliance box private key promote failed; staging kept for recovery; refusing to sign"
        ) from exc


async def _recover_private_from_staging(*, public_pem: str) -> str | None:
    """Promote the first staging file whose derived public matches ``public_pem``.

    Deletes non-matching stale staging files only after a match was promoted.
    Returns the recovered private PEM, or None if no staging matched.
    """
    expected = (public_pem or "").strip()
    if not expected:
        return None
    staged = box_key_store.list_staged_private_key_files()
    if not staged:
        return None
    match: Path | None = None
    non_matching: list[Path] = []
    for idx, candidate in enumerate(staged):
        try:
            pem = candidate.read_text(encoding="utf-8")
            derived = _public_pem_from_private(pem)
        except Exception as exc:  # noqa: BLE001 — unreadable/corrupt staging PEM
            logger.warning(
                "appliance box key staging unreadable path=%s err=%s",
                candidate,
                type(exc).__name__,
            )
            non_matching.append(candidate)
            continue
        if derived.strip() == expected:
            match = candidate
            # Remaining siblings (checked or not) are cleaned only after promote.
            non_matching.extend(staged[idx + 1 :])
            break
        non_matching.append(candidate)
    if match is None:
        logger.error(
            "appliance box key staging present but none match Mongo public_pem; count=%s",
            len(staged),
        )
        await _inbox_box_key_critical(
            "Appliance box private key canonical file is missing and no staging file matches "
            f"the stored public key (path={box_key_store.private_key_path()}, "
            f"staging_count={len(staged)}); signing is refused until repaired."
        )
        return None
    try:
        box_key_store.promote_staged_private_key(match)
    except OSError as exc:
        logger.error(
            "appliance box key staging promote failed path=%s err=%s",
            match,
            type(exc).__name__,
        )
        await _inbox_box_key_critical(
            "Appliance box private key staging promote failed during load recovery; "
            f"staging kept at {match} ({type(exc).__name__}); signing refused."
        )
        raise RuntimeError(
            "appliance box private key staging promote failed during recovery; refusing to sign"
        ) from exc
    logger.info("appliance box key recovered from staging path=%s", match)
    # Binding rule: only delete non-matching stale staging AFTER a match was promoted.
    for stale in non_matching:
        if stale == match:
            continue
        box_key_store.discard_staged_private_key(stale)
    return box_key_store.read_private_key_file()


_CREATE_INSERT_RETRIES = 3


async def _create_box_identity_doc(coll) -> dict:
    """Race-safe first create: stage private, insert public-only doc, promote or recover.

    On any ``insert_one`` exception, re-read Mongo:
    - matching ``public_pem`` → promote staged file (insert may have applied then raised);
    - another public won → discard staging;
    - no document → keep staging and retry (never delete the only private copy).

    If promote fails after a successful insert, keep staging, raise inbox critical, and
    let the load path recover on the next start.
    """
    material_doc, private_pem = _new_identity_material()
    staging = box_key_store.stage_private_key_file(private_pem)
    attempt_public = str(material_doc["public_pem"]).strip()
    last_exc: BaseException | None = None
    for attempt in range(_CREATE_INSERT_RETRIES):
        try:
            await coll.insert_one(material_doc)
        except Exception as exc:  # DuplicateKeyError / ConnectionError / timeout after write
            last_exc = exc
            existing = await coll.find_one({"_id": _DOC_ID})
            if existing is None:
                logger.info(
                    "appliance identity insert failed with no document (attempt %s/%s): %s",
                    attempt + 1,
                    _CREATE_INSERT_RETRIES,
                    type(exc).__name__,
                )
                continue  # keep staging; retry the same material
            existing_public = str(existing.get("public_pem") or "").strip()
            if existing_public == attempt_public:
                await _promote_staging_or_keep(staging=staging, context="insert-apply-then-raise")
                logger.info(
                    "appliance identity insert exception after apply; promoted staging deployment_id=%s",
                    existing.get("deployment_id"),
                )
                return existing
            box_key_store.discard_staged_private_key(staging)
            logger.info(
                "appliance identity insert lost race to another public: %s",
                type(exc).__name__,
            )
            return existing
        else:
            await _promote_staging_or_keep(staging=staging, context="insert-ok")
            logger.info(
                "appliance identity ready deployment_id=%s", material_doc["deployment_id"]
            )
            refreshed = await coll.find_one({"_id": _DOC_ID})
            return refreshed or material_doc
    # Exhausted retries with no Mongo document: keep the staged file (only private copy).
    logger.error(
        "appliance identity could not be created after %s insert attempts; staging kept path=%s last=%s",
        _CREATE_INSERT_RETRIES,
        staging,
        type(last_exc).__name__ if last_exc else "none",
    )
    raise RuntimeError("appliance identity could not be created")


async def get_box_identity() -> BoxIdentity:
    """Load (or create once, race-safe across sidecars) this appliance's identity."""
    global _cached
    if _cached is not None:
        return _cached
    # W3-P: one-time move off backup_data onto the dedicated key volume (compose sets path).
    box_key_store.maybe_move_legacy_private_key()
    coll = _collection()
    doc = await coll.find_one({"_id": _DOC_ID})
    if doc is None:
        doc = await _create_box_identity_doc(coll)

    if doc.get("private_pem"):
        doc = await _migrate_private_key_to_file(coll, doc)

    private_pem = None
    if box_key_store.private_key_file_exists():
        private_pem = box_key_store.read_private_key_file()
    elif doc.get("private_pem"):
        # Migration failed to unset; still usable once.
        private_pem = str(doc["private_pem"])
    elif doc.get("public_pem"):
        # Canonical missing, Mongo public-only: recover from matching staging siblings.
        private_pem = await _recover_private_from_staging(public_pem=str(doc.get("public_pem") or ""))
    if not private_pem:
        raise RuntimeError("appliance box private key unavailable (file and Mongo both empty)")

    await _refuse_mismatched_box_key(private_pem=private_pem, public_pem=str(doc.get("public_pem") or ""))

    host_id = host_appliance_id()
    if host_id and doc["deployment_id"] != host_id:
        # Never rewrite an existing identity: licences are bound to it. Support
        # bundles name the host id, so say where the two differ.
        logger.warning(
            "licence deployment_id %s differs from host appliance id %s (identity kept)",
            doc["deployment_id"],
            host_id,
        )
    _cached = BoxIdentity(
        deployment_id=doc["deployment_id"],
        private_pem=private_pem,
        public_pem=doc["public_pem"],
        created_at=int(doc.get("created_at") or 0),
    )
    return _cached


async def binding_problem(deployment_id: str, *, pack_type: str = "") -> str | None:
    """Why a licence for ``deployment_id`` may not run on this appliance (None = OK)."""
    from .entitlements import is_community_standard_pack

    if is_community_standard_pack(pack_type):
        return None

    dep = (deployment_id or "").strip()
    if dep in UNBOUND_DEPLOYMENT_IDS:
        if config.SWG_SEALED_IMAGE:
            return "Licence is not bound to an appliance (sealed images need a bound licence)"
        return None
    try:
        box = await get_box_identity()
    except Exception as exc:
        logger.warning("licence binding check skipped: %s", exc)
        return "Appliance identity unavailable" if config.SWG_SEALED_IMAGE else None
    if dep != box.deployment_id:
        return f"Licence is for appliance {dep}; this appliance is {box.deployment_id}"
    return None
