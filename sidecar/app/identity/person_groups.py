"""W11 slice 4 round 2b: a person's directory groups at save time, for the D1 check (``more_than_group.py``).

A seam, not a directory reader. This branch has no person → groups source: the base only maps a group to its
members (``access/resolve.py``), and the member index that answers "which groups is this person in" is s3's
(``identity/member_index.py`` ``lookup_person``, ``feat/w8-s3-directory``). Copying s3's logic here is refused
(CTO ruling 2b-1), so on this branch the reader is unwired and every answer is unreadable: the D1 item is then
raised marked ``groups_unreadable`` and the write is kept (a check that cannot verify must not pass).

At the merge-turn rebase the default reader becomes an adapter over s3's public API. It maps by objectGUID on
both sides: the person first, then s3's ``member_user_guids`` / ``in_chain_user_guids``, then the groups. Never by
name or SID. ``allow_groups`` are the groups an allow may rest on (s3: untruncated, not stale, not disabled);
``groups`` are every group of the person, for the item's labels. s3's ``no_index`` and ``not_in_directory`` map
to unreadable; ``disabled`` and stale map to readable with no ``allow_groups``.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

#: The seam's own bound: past it the groups are unreadable (the D1 item is raised, never skipped).
READ_TIMEOUT_SECONDS = 2.0


@dataclass(frozen=True)
class PersonGroups:
    """One person's groups as the directory gave them. ``reason`` says why they are unreadable (stored on the
    exception document only, never shown). ``groups`` are ``(objectGUID, name)`` pairs; ``allow_groups`` the
    objectGUIDs an allow may rest on. ``person_name`` is the display name, None while unknown."""

    readable: bool
    reason: str
    person_name: str | None = None
    groups: tuple[tuple[str, str], ...] = ()
    allow_groups: frozenset[str] = field(default_factory=frozenset)


Reader = Callable[[str, str], Awaitable[PersonGroups]]


async def _unwired(_tenant: str, _person_guid: str) -> PersonGroups:
    return PersonGroups(readable=False, reason="not_wired")


_reader: Reader = _unwired


def set_reader(reader: Reader | None) -> None:
    """Install the directory adapter (the wiring), or put the unwired default back (None)."""
    global _reader
    _reader = reader or _unwired


def _canonical(value: object) -> str:
    from .rules import canonical_guid  # lazy: rules imports the D1 module, which imports this one

    return canonical_guid(value)


async def read(tenant: str, person_guid: str) -> PersonGroups:
    """The person's groups, bounded to :data:`READ_TIMEOUT_SECONDS`. Never raises: an error, the bound, or an
    answer whose group ids are not objectGUIDs is ``readable=False``."""
    try:
        out = await asyncio.wait_for(_reader(tenant, person_guid), READ_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        return PersonGroups(readable=False, reason="timeout")
    except Exception as exc:  # noqa: BLE001 - any directory error: unreadable, never "no groups"
        logger.warning("identity_rules D1: person groups unreadable (%s)", type(exc).__name__)
        return PersonGroups(readable=False, reason=f"error:{type(exc).__name__}")
    if not isinstance(out, PersonGroups):
        return PersonGroups(readable=False, reason="error:BadAnswer")
    if not out.readable:
        return PersonGroups(readable=False, reason=out.reason or "unreadable", person_name=out.person_name)
    try:
        groups = tuple((_canonical(ref), str(name or "")) for ref, name in out.groups)
        allow = frozenset(_canonical(ref) for ref in out.allow_groups)
    except Exception:  # noqa: BLE001 - an id that is not an objectGUID cannot be compared with rule subjects
        return PersonGroups(readable=False, reason="error:BadGroupId", person_name=out.person_name)
    return PersonGroups(readable=True, reason="ok", person_name=out.person_name, groups=groups, allow_groups=allow)
