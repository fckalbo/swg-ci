"""Endpoint switches: one neutral settings document per tenant (W7 AS-1, agreed with W10).

Shape: ``{"tenant_id": ..., "v": 1, "<key>": {...}, ...}``. Each top-level key has one owner: the
endpoint activity sensor owns ``activity`` (``endpoint_activity.policy``); W10 A29 adds
``dlp_endpoint`` later. This module stores and reads the document and knows no key's meaning.

- Adding a key keeps ``v: 1``; readers ignore keys they do not know.
- Only a changed meaning of an existing key bumps ``v``. An unknown ``v``, a missing document, a missing
  store or a read error reads as **off** (``None``): every owner must fail towards off.
- A write never touches another owner's key, and refuses a document with an unknown ``v`` (a newer
  reader owns its meaning).
- Every write moves the document revision ``rev`` (W7 AS-2): a reader that caches something derived
  from the document keys it on ``rev``, and write listeners (``add_write_listener``) drop such caches
  in this process at once.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable

from . import database

logger = logging.getLogger(__name__)

SWITCHES_COLLECTION = "endpoint_switches"
DOC_VERSION = 1
_READ_TIMEOUT_S = 2.0
_WRITE_TIMEOUT_S = 3.0


_RESERVED = ("v", "tenant_id", "_id", "rev")
_write_listeners: list[Callable[[str], None]] = []


class SwitchStoreError(RuntimeError):
    """The switch document cannot be written (store down, timeout, or an unknown ``v``)."""


def add_write_listener(listener: Callable[[str], None]) -> None:
    """``listener(tenant_id)`` runs after every write attempt in this process (cache invalidation)."""
    if listener not in _write_listeners:
        _write_listeners.append(listener)


def _written(tenant_id: str) -> None:
    for listener in list(_write_listeners):
        try:
            listener(tenant_id)
        except Exception as exc:  # noqa: BLE001 - a listener never fails a write
            logger.warning("endpoint switches write listener failed: %s", type(exc).__name__)


def revision(doc: dict[str, Any] | None) -> int:
    """The document revision (0 before the first counted write)."""
    rev = (doc or {}).get("rev")
    return rev if isinstance(rev, int) and not isinstance(rev, bool) and rev >= 0 else 0


def _tenant(tenant_id: str) -> str:
    return (tenant_id or "global").strip() or "global"


def _coll():
    return database.authenticated_collection(SWITCHES_COLLECTION)


async def read_document(tenant_id: str, *, strict: bool = False) -> dict[str, Any] | None:
    """The tenant's ``v: 1`` document, or ``None`` (off) when missing, of another ``v``, or unreadable.

    ``strict``: a store that is missing or cannot be read raises ``SwitchStoreError`` instead (a caller
    that must tell "nothing asked" from "cannot know", such as a pending deletion)."""
    coll = _coll()
    if coll is None:
        if strict:
            raise SwitchStoreError("switch store unavailable")
        return None
    try:
        doc = await asyncio.wait_for(coll.find_one({"tenant_id": _tenant(tenant_id)}), timeout=_READ_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - a read error is off, said in the log
        logger.warning("endpoint switches unreadable, reading off: %s", type(exc).__name__)
        if strict:
            raise SwitchStoreError(f"switch store read failed: {type(exc).__name__}") from exc
        return None
    if not isinstance(doc, dict):
        return None
    if doc.get("v") != DOC_VERSION or isinstance(doc.get("v"), bool):
        logger.warning("endpoint switches document has an unknown v (%s), reading off", type(doc.get("v")).__name__)
        return None
    return doc


async def read_key(tenant_id: str, key: str) -> dict[str, Any] | None:
    """One owner's block, or ``None`` (off). A block that is not an object is off too."""
    doc = await read_document(tenant_id)
    if doc is None:
        return None
    block = doc.get(key)
    return block if isinstance(block, dict) else None


async def set_key_paths(tenant_id: str, key: str, paths: dict[str, Any]) -> None:
    """``$set`` ``<key>.<path>`` for each path (``"box.on"``), creating the ``v: 1`` document if needed.

    Raises ``SwitchStoreError`` when it cannot write, or when the stored document has an unknown ``v``.
    """
    if not key or "." in key or key.startswith("$") or key in _RESERVED:
        raise ValueError(f"bad switch key {key!r}")
    if not paths:
        return
    for path in paths:
        if not path or path.startswith("$") or any(not part for part in path.split(".")):
            raise ValueError(f"bad switch path {path!r}")
    coll = _coll()
    if coll is None:
        raise SwitchStoreError("switch store unavailable")
    tid = _tenant(tenant_id)
    try:
        existing = await asyncio.wait_for(coll.find_one({"tenant_id": tid}), timeout=_READ_TIMEOUT_S)
        if isinstance(existing, dict) and (existing.get("v") != DOC_VERSION or isinstance(existing.get("v"), bool)):
            raise SwitchStoreError("switch document has an unknown v; not written")
        await asyncio.wait_for(
            coll.update_one(
                {"tenant_id": tid},
                {
                    "$set": {f"{key}.{path}": value for path, value in paths.items()},
                    "$setOnInsert": {"v": DOC_VERSION},
                    "$inc": {"rev": 1},
                },
                upsert=True,
            ),
            timeout=_WRITE_TIMEOUT_S,
        )
    except SwitchStoreError:
        raise
    except Exception as exc:  # noqa: BLE001 - re-raised as one type the routes turn into 503
        raise SwitchStoreError(f"switch store write failed: {type(exc).__name__}") from exc
    finally:
        _written(tid)


async def clear_key_path_if(tenant_id: str, key: str, path: str, expected: Any) -> bool:
    """``$unset`` ``<key>.<path>`` only while it still holds ``expected`` (a later request is kept).

    True when this call cleared it. Raises ``SwitchStoreError`` when it cannot write."""
    if not key or "." in key or key.startswith("$") or key in _RESERVED:
        raise ValueError(f"bad switch key {key!r}")
    if not path or path.startswith("$") or any(not part for part in path.split(".")):
        raise ValueError(f"bad switch path {path!r}")
    coll = _coll()
    if coll is None:
        raise SwitchStoreError("switch store unavailable")
    tid = _tenant(tenant_id)
    full = f"{key}.{path}"
    try:
        res = await asyncio.wait_for(
            coll.update_one(
                {"tenant_id": tid, "v": DOC_VERSION, full: expected},
                {"$unset": {full: ""}, "$inc": {"rev": 1}},
            ),
            timeout=_WRITE_TIMEOUT_S,
        )
    except Exception as exc:  # noqa: BLE001 - one type for the callers
        raise SwitchStoreError(f"switch store write failed: {type(exc).__name__}") from exc
    finally:
        _written(tid)
    return bool(getattr(res, "modified_count", 0))
