"""W11 slice 4 round 2b: a person's directory groups at save time, for the D1 check (``more_than_group.py``).

A seam, not a directory reader. The app start installs :func:`member_index_reader` (W11 M6, lead: option 1), an
adapter over s3's public API (``identity/member_index.py``: ``lookup_person``, ``lookup_group``); s3's logic is not
copied here (CTO ruling 2b-1). Until then, and in a process that never ran the app start, the reader is unwired and
every answer is unreadable: the D1 item is then raised marked ``groups_unreadable`` and the write is kept (a check
that cannot verify must not pass).

The adapter maps by objectGUID on both sides: the person by objectGUID, then each of their groups (s3 ids: a SID for
an AD group) to the group's ``object_guid``. Never by name or SID. ``allow_groups`` are the groups an allow may rest
on (s3: untruncated, not stale, not disabled); ``groups`` are every group of the person with an objectGUID, for the
item's labels. s3's ``no_index`` and ``not_in_directory`` map to unreadable; ``disabled`` and stale map to readable
with no ``allow_groups``. A group the directory gave without an objectGUID backs no allow and is named in
``unmapped_groups``; while there is one, a group block cannot be checked for the person (RULINGS (CTO) W11 M6: a
block that cannot be checked must not pass; :attr:`PersonGroups.blocks_readable`).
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
    objectGUIDs an allow may rest on. ``person_name`` is the display name, None while unknown. ``unmapped_groups``
    names the person's groups that have no objectGUID (in neither ``groups`` nor ``allow_groups``)."""

    readable: bool
    reason: str
    person_name: str | None = None
    groups: tuple[tuple[str, str], ...] = ()
    allow_groups: frozenset[str] = field(default_factory=frozenset)
    unmapped_groups: tuple[str, ...] = ()

    @property
    def blocks_readable(self) -> bool:
        """Whether a group block can be checked for this person: the groups were read and each has an objectGUID.
        A decision path must read False as "cannot check" and fail closed (RULINGS (CTO) W11 M6)."""
        return self.readable and not self.unmapped_groups


Reader = Callable[[str, str], Awaitable[PersonGroups]]


async def _unwired(_tenant: str, _person_guid: str) -> PersonGroups:
    return PersonGroups(readable=False, reason="not_wired")


_reader: Reader = _unwired


def set_reader(reader: Reader | None) -> None:
    """Install the directory adapter (the wiring), or put the unwired default back (None)."""
    global _reader
    _reader = reader or _unwired


async def member_index_reader(tenant: str, person_guid: str) -> PersonGroups:
    """The directory adapter (W11 M6), over s3's member index (this worker's memory; no network call).

    ``lookup_person`` by objectGUID, then ``lookup_group`` for each of the person's groups: its ``object_guid`` is
    the group's id here, and an allow rests on it only when s3 lists it in ``allow_groups`` and the group grants
    allows. A group with no objectGUID (or not found) goes to ``unmapped_groups`` by name. It yields between groups,
    so the bound of :func:`read` holds for a person in many groups; an index swapped meanwhile is unreadable.
    """
    from . import member_index

    found = member_index.lookup_person(tenant, person_guid)
    if not found.in_directory:  # no_index, not_in_directory
        return PersonGroups(readable=False, reason=found.reason)
    may_allow = set(found.allow_groups)  # empty for disabled and stale (s3)
    groups: list[tuple[str, str]] = []
    allow: set[str] = set()
    unmapped: list[str] = []
    for gid in found.groups:
        await asyncio.sleep(0)
        g = member_index.lookup_group(tenant, gid)
        if g.generation != found.generation:
            return PersonGroups(readable=False, reason="index_changed")
        guid = (g.object_guid or "").strip()
        if not g.found or not guid:
            unmapped.append(g.name or gid)
            continue
        groups.append((guid, g.name))
        if gid in may_allow and g.allows_grant:
            allow.add(guid)
    return PersonGroups(
        readable=True,
        reason=found.reason,
        groups=tuple(groups),
        allow_groups=frozenset(allow),
        unmapped_groups=tuple(unmapped),
    )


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
    return PersonGroups(
        readable=True,
        reason="ok",
        person_name=out.person_name,
        groups=groups,
        allow_groups=allow,
        unmapped_groups=tuple(str(name) for name in out.unmapped_groups),
    )
