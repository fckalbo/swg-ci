"""W11 slice 5: the scoped-host set the edge bundle carries (hosts with a person or group rule).

The Wasm filter stays identity-blind (F-160). For a scoped host it never answers itself: no L1 allow, no L2
verdict cache, no static shortcut. It asks the sidecar, which knows the person, and never caches that answer.
This module is the one place the snapshot builder gets the set from and the one place it is serialised
(``my-wasm-filter/src/scoped_hosts.rs`` reads it; contract fixture ``tests/contracts/edge_bundle_scoped.json``).

Provider interface (narrow on purpose). Slice 4 (``identity_rules``) implements it; its wiring commit replaces
the body of :func:`scoped_set_provider` and nothing else::

    async def scoped_set_provider(tenant_id: str) -> ScopedSet

:class:`ScopedSet` fields:

- ``exact_hosts``: hosts with a person or group rule on that exact host (or a live scoped timed access). The
  serialiser adds the ``www.`` sibling (``classifier_utils.www_alias_hosts``, the sidecar's own policy lookup),
  so the edge set is never narrower than what the sidecar matches.
- ``suffixes``: rules marked "subdomains included": the name itself and every subdomain on a label boundary
  (``evilexample.com`` is not under ``example.com``). At most :data:`MAX_SCOPED_SUFFIXES`.
- ``fallback``: host -> ``"allow"`` | ``"block"``: the everyone-layer verdict the edge applies when the sidecar
  cannot answer for that exact host (E-29). A scoped host without one gets the filter's degraded path.
- ``rev``: version of the set, ``>= 1`` whenever anything is scoped. The edge drops its L2 cache when it
  changes (the L2 key carries it), and reports it as ``swg_wasm_scoped_rev`` (``applied.py``).

Hosts may be Unicode (IDNA-encoded here) or punycode, any case, with or without a trailing dot. Category rules
expand into hosts in the provider (the L1-allow hosts of a scoped category), so the builder has no category logic.

Failure: the provider raises :class:`ScopedSetUnreadable` when it cannot read its store. A host the edge format
cannot carry, more than :data:`MAX_SCOPED_SUFFIXES` suffixes, a bad fallback or revision raise
:class:`ScopedSetInvalid` (never dropped silently). Either way the build is skipped and the previous snapshot
stays live, as for unreadable overrides: an unreadable set never becomes "no scoped hosts".

The default provider returns :data:`EMPTY_SCOPED_SET`, which serialises to no field at all: the bundle, its
content hash and every edge plan are exactly what they were before this slice.
"""

from __future__ import annotations

import base64
import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from ..classifier_utils import normalize_hostname_idna, www_alias_hosts
from .suffix_compiler import EXACT_FORMAT_VERSION, EXACT_HEADER_SIZE, EXACT_MAGIC

#: Same cap as the filter (``scoped_hosts::MAX_SCOPED_SUFFIXES``); more is refused, never truncated.
MAX_SCOPED_SUFFIXES = 10_000
FALLBACK_VERDICTS = frozenset({"allow", "block"})
_MAX_NAME_LEN = 253
_MAX_LABEL_LEN = 63
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


class ScopedSetUnreadable(Exception):
    """The scoped set could not be read: the snapshot build is skipped (previous snapshot stays live)."""


class ScopedSetInvalid(ScopedSetUnreadable):
    """The provider returned something the edge format cannot carry (refused whole, never partly published)."""


@dataclass(frozen=True)
class ScopedSet:
    """What the provider returns. See the module docstring for the meaning of each field."""

    exact_hosts: frozenset[str] = frozenset()
    suffixes: frozenset[str] = frozenset()
    fallback: Mapping[str, str] = field(default_factory=dict)
    rev: int = 0


EMPTY_SCOPED_SET = ScopedSet()


async def scoped_set_provider(tenant_id: str) -> ScopedSet:
    """The one provider the builder reads. Default: no scoped host (slice 4 wires ``identity_rules`` here)."""
    del tenant_id
    return EMPTY_SCOPED_SET


def normalize_scoped_host(host: str) -> str:
    """Lowercase ASCII (punycode) DNS name without trailing dot, or raise :class:`ScopedSetInvalid`.

    Labels of 1 to 63 of ``a-z 0-9 -``, 253 bytes at most; a single label (``intranet``) is a valid name. The
    filter applies the same rule (``scoped_hosts::valid_scoped_name``).
    """
    raw = str(host or "")
    name = normalize_hostname_idna(raw).strip().rstrip(".").lower()
    if not name or len(name) > _MAX_NAME_LEN or not name.isascii():
        raise ScopedSetInvalid(f"scoped host not representable at the edge: {raw[:80]!r}")
    for label in name.split("."):
        if not label or len(label) > _MAX_LABEL_LEN or not set(label) <= _LABEL_CHARS:
            raise ScopedSetInvalid(f"scoped host not representable at the edge: {raw[:80]!r}")
    return name


def compile_scoped_exact(hosts: Iterable[str]) -> bytes:
    """``swg-exact-v1`` bytes for already normalised hosts, sorted (the filter binary-searches and checks order)."""
    ordered = sorted(set(hosts))
    payload = bytearray()
    index_blob = bytearray()
    for host in ordered:
        raw = host.encode("ascii")
        index_blob.extend(struct.pack("<IBBBB", len(payload), len(raw), 0, 0, 0))
        payload.extend(raw)
    header = struct.pack("<8sHII14s", EXACT_MAGIC, EXACT_FORMAT_VERSION, len(ordered), 0, b"\x00" * 14)
    assert len(header) == EXACT_HEADER_SIZE
    return bytes(header) + bytes(index_blob) + bytes(payload)


def scoped_bundle_fields(scoped: ScopedSet) -> dict[str, Any]:
    """The ``PluginPolicyBundle`` fields for ``scoped``; ``{}`` for the empty set (the bundle stays as it was).

    Deterministic (sorted), so the content hash moves only when the set or its revision does.
    """
    rev = scoped.rev
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 0:
        raise ScopedSetInvalid(f"scoped rev must be an integer >= 0, got {rev!r}")
    exact: set[str] = set()
    for host in scoped.exact_hosts:
        exact.update(a for a in www_alias_hosts(normalize_scoped_host(host)) if len(a) <= _MAX_NAME_LEN)
    suffixes = sorted({normalize_scoped_host(s) for s in scoped.suffixes})
    if len(suffixes) > MAX_SCOPED_SUFFIXES:
        raise ScopedSetInvalid(f"{len(suffixes)} scoped suffixes, the edge takes at most {MAX_SCOPED_SUFFIXES}")
    fallback: dict[str, str] = {}
    for host, verdict in dict(scoped.fallback).items():
        if verdict not in FALLBACK_VERDICTS:
            raise ScopedSetInvalid(f"scoped fallback must be allow or block, got {verdict!r}")
        name = normalize_scoped_host(host)
        if fallback.get(name, verdict) != verdict:
            raise ScopedSetInvalid(f"two different scoped fallbacks for {name!r}")
        fallback[name] = verdict
    if not exact and not suffixes and not fallback and rev == 0:
        return {}
    if rev == 0:
        # Revision 0 is "no scoped set" at the edge (today's L2 key): refuse rather than share that cache.
        raise ScopedSetInvalid("a non-empty scoped set needs a revision >= 1")
    out: dict[str, Any] = {"scoped_rev": rev}
    if exact:
        out["scoped_exact_b64"] = base64.standard_b64encode(compile_scoped_exact(exact)).decode("ascii")
    if suffixes:
        out["scoped_suffix"] = suffixes
    if fallback:
        out["scoped_fallback"] = dict(sorted(fallback.items()))
    return out


async def load_scoped_bundle_fields(tenant_id: str) -> dict[str, Any]:
    """Provider plus serialiser for one build. Raises :class:`ScopedSetUnreadable` (or ``ScopedSetInvalid``)."""
    return scoped_bundle_fields(await scoped_set_provider(tenant_id))
