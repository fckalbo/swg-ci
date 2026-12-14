"""Appliance-wide console security settings (two-step sign-in toggle).

New install vs upgrade
----------------------
``ADMIN_TWO_STEP_SIGNIN`` (config) is the **only** product switch that chooses the
default for a missing ``console_security`` document:

* New installs: Setup writes ``ADMIN_TWO_STEP_SIGNIN=1`` into the stack ``.env`` it creates
  (``appliance-cli`` ``stackenv.NewInstallDefaultKeys``). The first call to
  ``ensure_console_security_doc`` seeds Mongo with ``two_step_signin_enabled=true``.
* Upgrades: existing appliances keep their ``.env`` (default ``0``) and, once this
  document exists, never re-seed. An upgrade therefore never flips the setting on.

After the document exists, only a superadmin in an interactive session that has
passed the second step (when on) can turn it off; that write is audited.
"""

from __future__ import annotations

import logging

from . import config, database

logger = logging.getLogger(__name__)

_DOC_ID = "console"


async def _collection():
    return database.authenticated_collection("console_security")


async def ensure_console_security_doc() -> dict:
    """Return the settings document, creating the default from config when missing.

    Seeding happens once. Subsequent boots read Mongo; changing the env var later
    does not flip an upgraded appliance.
    """
    coll = await _collection()
    if coll is None:
        return {"two_step_signin_enabled": bool(config.ADMIN_TWO_STEP_SIGNIN)}
    doc = await coll.find_one({"_id": _DOC_ID})
    if doc:
        return doc
    seeded = {
        "_id": _DOC_ID,
        "two_step_signin_enabled": bool(config.ADMIN_TWO_STEP_SIGNIN),
    }
    try:
        await coll.insert_one(seeded)
    except Exception:
        doc = await coll.find_one({"_id": _DOC_ID})
        if doc:
            return doc
        logger.warning("console_security seed failed", exc_info=True)
    return seeded


async def two_step_signin_enabled() -> bool:
    doc = await ensure_console_security_doc()
    return bool(doc.get("two_step_signin_enabled"))


async def set_two_step_signin_enabled(enabled: bool) -> bool:
    coll = await _collection()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    await coll.update_one(
        {"_id": _DOC_ID},
        {"$set": {"two_step_signin_enabled": bool(enabled)}},
        upsert=True,
    )
    return bool(enabled)
