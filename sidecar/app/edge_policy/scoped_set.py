"""W11 slice 5: the scoped-host set the edge bundle carries (hosts with a person or group rule).

The Wasm filter stays identity-blind (F-160). For a scoped host it never answers itself: no L1 allow, no L2
verdict cache, no static shortcut. It asks the sidecar, which knows the person, and never caches that answer.
This module is the one place the snapshot builder gets the set from and the one place it is serialised
(``my-wasm-filter/src/scoped_hosts.rs`` reads it; contract fixture ``tests/contracts/edge_bundle_scoped.json``).

Provider interface (narrow on purpose). Slice 4 (``identity_rules``) implements it; its wiring commit replaces
the body of :func:`scoped_set_provider` and leaves the builder as it is::

    async def scoped_set_provider(tenant_id: str) -> ScopedSet

The wiring (W11 M6, RULING (CTO) W11 M5/M6 PLAN, "The wiring (M6)" and Decision 4): see
:func:`scoped_set_provider`, :func:`_category_l1_allow_hosts` and :func:`_everyone_fallback`.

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

With no person or group rule that can be enforced (none, or only drafts and inert rows) the provider returns
:data:`EMPTY_SCOPED_SET`, which serialises to no field at all: the bundle, its content hash and every edge plan
are exactly what they were before this slice.
"""

from __future__ import annotations

import base64
import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import redis.exceptions

from .. import database
from ..auth import get_tenant_key
from ..classifier_utils import normalize_hostname_idna, www_alias_hosts
from ..redis_call import REDIS_OUTAGE_ERRORS, RedisUnavailableError, redis_call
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

#: Rows the edge never scopes (they are never enforced): "The wiring (M6)".
NOT_SCOPED_STATUSES = frozenset({"draft", "inert"})
#: Reads of the rules between two equal reads of the rule counter, at most (a write may land in between).
_READ_ATTEMPTS = 3


async def scoped_set_provider(tenant_id: str) -> ScopedSet:
    """The one provider the builder reads: the hosts of the tenant's person and group rules (W11 M6).

    Slice 4's ``identity_rules`` (``identity/rules.py``), read between two equal reads of its rule counter, which is
    ``rev`` (:func:`_read_rules`):

    - a rule is scoped whenever its host can be read, active or not, whatever its verdict: when in doubt, the
      appliance check. Drafts and inert rows are not scoped. "Subdomains included" goes in ``suffixes``;
    - a category rule adds the category's L1-allow hosts (:func:`_category_l1_allow_hosts`, build plan Q4);
    - any other row (no target the edge can carry) is refused with :class:`ScopedSetInvalid`, never dropped;
    - ``fallback`` is the everyone layer's static verdict (:func:`_everyone_fallback`, Decision 4); a person or
      group rule never gives one.

    No rule that can be enforced: :data:`EMPTY_SCOPED_SET` (the bundle as before). A store that cannot be read, the
    rules or the everyone layer: :class:`ScopedSetUnreadable`. Anything else (a bug) propagates.
    """
    tid = (tenant_id or "global").strip() or "global"
    rules, rev = await _read_rules(tid)
    if not rules:
        return EMPTY_SCOPED_SET
    exact: set[str] = set()
    suffixes: set[str] = set()
    categories: set[str] = set()
    for rule in rules:
        if rule.host is not None:
            (suffixes if rule.subdomains else exact).add(rule.host)
        elif rule.target_kind == "category" and rule.target_value:
            categories.add(rule.target_value)
        else:
            raise ScopedSetInvalid(f"identity rule {rule.rule_id} has no target the edge can scope")
    if rev < 1:
        raise ScopedSetInvalid("identity rules are stored but their rule counter is 0")
    if len(suffixes) > MAX_SCOPED_SUFFIXES:
        raise ScopedSetInvalid(f"{len(suffixes)} scoped suffixes, the edge takes at most {MAX_SCOPED_SUFFIXES}")
    try:
        for category_id in sorted(categories):
            exact |= await _category_l1_allow_hosts(tid, category_id)
        fallback = await _everyone_fallback(tid, exact, suffixes)
    except _store_errors() as exc:
        raise ScopedSetUnreadable(f"everyone layer unreadable for the scoped set: {type(exc).__name__}") from exc
    return ScopedSet(exact_hosts=frozenset(exact), suffixes=frozenset(suffixes), fallback=fallback, rev=rev)


def _store_errors() -> tuple[type[BaseException], ...]:
    from ..rule_expiry import RuleExpiryUnreadable

    return (redis.exceptions.RedisError, *REDIS_OUTAGE_ERRORS, RuleExpiryUnreadable)


def _redis() -> Any:
    client = database.redis_client
    if client is None:
        raise RedisUnavailableError("Redis client not initialized")
    return client


async def _read_rules(tid: str) -> tuple[list[Any], int]:
    """The rules to scope (not draft, not inert) and the rule counter they were read at.

    The counter is read before and after the rules; when a write lands in between, both are read again, at most
    :data:`_READ_ATTEMPTS` times, then the set is unreadable (the build is skipped; the next one reads again).
    """
    from ..identity import rules as identity_rules

    for _ in range(_READ_ATTEMPTS):
        try:
            before = await identity_rules.read_rules_rev(tid)
            rows = await identity_rules.read_rules(tid)
            after = await identity_rules.read_rules_rev(tid)
        except identity_rules.IdentityRulesUnreadable as exc:
            raise ScopedSetUnreadable(f"identity rules unreadable: {exc}") from exc
        if before == after:
            return [r for r in rows if r.status not in NOT_SCOPED_STATUSES], after
    raise ScopedSetUnreadable(f"identity rules kept changing over {_READ_ATTEMPTS} reads")


def _edge_allow_suffixes(tenant_bases: set[str]) -> frozenset[str]:
    """The suffixes the edge allows itself: dedicated and tenant (never shared), as the builder compiles them."""
    from .suffix_compiler import (
        CDN_CLASS_DEDICATED,
        CDN_CLASS_TENANT,
        VERDICT_ALLOW,
        is_valid_suffix_rule,
        merge_suffix_rules,
        normalize_suffix,
    )
    from .suffix_rules import static_suffix_rules

    valid = [r for r in static_suffix_rules(tenant_bases) if is_valid_suffix_rule(normalize_suffix(r.suffix))]
    return frozenset(
        r.suffix
        for r in merge_suffix_rules(valid)
        if r.verdict == VERDICT_ALLOW and r.cdn_class in (CDN_CLASS_DEDICATED, CDN_CLASS_TENANT)
    )


def _under(host: str, suffixes: frozenset[str]) -> bool:
    name = host.strip().rstrip(".").lower()
    while name:
        if name in suffixes:
            return True
        name = name.partition(".")[2]
    return False


async def _category_l1_allow_hosts(tid: str, category_id: str) -> set[str]:
    """The hosts of one category the edge may allow itself (build plan Q4): on the allow list, or under a suffix the
    edge allows, whatever their end time (wider is the appliance check). A category host the edge never allows
    itself already goes to the sidecar, so it is left out; one it may allow but the scoped set cannot carry is
    refused (:class:`ScopedSetInvalid`)."""
    from ..categories import service as category_service
    from .suffix_rules import load_tenant_wildcard_bases

    members = await category_service.category_domains(tid, category_id)
    if not members:
        return set()
    client = _redis()
    allow_key = get_tenant_key("swg:whitelist", tenant_id=tid)
    allow_suffixes = _edge_allow_suffixes(await load_tenant_wildcard_bases(tid, strict=True))
    out: set[str] = set()
    for member in sorted(members):
        if not (_under(member, allow_suffixes) or await redis_call(client.sismember, allow_key, member)):
            continue
        try:
            out.add(normalize_scoped_host(member))
        except ScopedSetInvalid:
            raise ScopedSetInvalid(
                f"category {category_id!r}: {member[:80]!r} may be allowed at the edge but cannot be scoped"
            ) from None
    return out


async def _override_verdicts(tid: str) -> dict[str, object]:
    """``swg:overrides`` as host -> verdict, hosts normalised as the builder does; two verdicts for one host: None."""
    from .snapshot_builder import _normalize_domain

    raw = await redis_call(_redis().hgetall, get_tenant_key("swg:overrides", tenant_id=tid))
    out: dict[str, object] = {}
    for key, verdict in (raw.items() if isinstance(raw, dict) else ()):
        host = _normalize_domain(key.decode("utf-8", errors="replace") if isinstance(key, (bytes, bytearray)) else str(key))
        if isinstance(verdict, (bytes, bytearray)):
            verdict = verdict.decode("utf-8", errors="replace")
        if host:
            out[host] = verdict if out.get(host, verdict) == verdict else None
    return out


async def _everyone_fallback(tid: str, exact: set[str], suffixes: set[str]) -> dict[str, str]:
    """Decision 4 (fail closed): the everyone layer's static verdict for each scoped name that has one.

    Names: every exact host with its ``www.`` sibling (the serialiser scopes both) and each suffix's own name (the
    filter looks a fallback up on the exact host only). End times are read as the builder reads them (s07a round
    3b: ``_load_rule_expiry_map``, ``_entry_expired``, ``rule_expiry`` aliases). Per name:

    - a live override wins over the lists, as at the edge: ``block`` gives ``block``; ``allow`` gives ``allow`` only
      with no end time; any other verdict, or two that disagree, gives none. An ended override, or an allow
      override whose end does not parse, is left out as the builder leaves it out, and the lists decide;
    - otherwise a live block-list entry gives ``block``, and an allow-list entry ``allow`` only with no end time
      (a future end, or one that does not parse, gives none);
    - a name on the threat feed (the security floor's list, ``phish.service._ioc_domain_hit``) gives ``block``.

    Lookalike, category and AI are decided per request, so they give none.
    """
    from ..phish.service import _ioc_domain_hit
    from ..rule_expiry import _alias_candidates, _field
    from . import snapshot_builder

    client = _redis()
    now = snapshot_builder.utc_now()
    expiry = await snapshot_builder._load_rule_expiry_map(tid)
    overrides = await _override_verdicts(tid)
    allow_key = get_tenant_key("swg:whitelist", tenant_id=tid)
    block_key = get_tenant_key("swg:blocklist", tenant_id=tid)

    def has_end(kind: str, name: str) -> bool:
        return any(expiry.get(_field(kind, c)) is not None for c in _alias_candidates(kind, name))  # type: ignore[arg-type]

    names = {a for h in exact for a in www_alias_hosts(h) if len(a) <= _MAX_NAME_LEN} | set(suffixes)
    out: dict[str, str] = {}
    for name in sorted(names):
        verdict: str | None = None
        override = overrides.get(name, _NO_OVERRIDE)
        if override is not _NO_OVERRIDE and not snapshot_builder._entry_expired(
            expiry, "override", name, now=now, verdict=override
        ):
            if override == "block":
                verdict = "block"
            elif override == "allow" and not has_end("override", name):
                verdict = "allow"
        elif await redis_call(client.sismember, block_key, name) and not snapshot_builder._entry_expired(
            expiry, "block", name, now=now
        ):
            verdict = "block"
        elif await redis_call(client.sismember, allow_key, name) and not has_end("allow", name):
            verdict = "allow"
        if verdict != "block" and await _ioc_domain_hit(name, strict=True):
            verdict = "block"
        if verdict is not None:
            out[name] = verdict
    return out


_NO_OVERRIDE = object()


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
