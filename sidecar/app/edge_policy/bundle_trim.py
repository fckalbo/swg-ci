"""W11 s05b (CTO ruling W11 S5 round 2, F4): an edge bundle over the Wasm fetch limit leaves allow entries out.

The filter reads at most ``wasm_bundle.MAX_BUNDLE_FETCH_BODY`` of a bundle answer (F5). When the bundle the builder
would publish is longer (``wasm_bundle.served_bundle_bytes``), allow-side entries are left out until it fits:

1. exact allows without an end time (``allow_exact_b64`` names with no ``allow_expires`` entry);
2. then timed allows: an ``allow_expires`` entry with every allow host the filter times by it.

Round 3 (CTO ruling W11 S05B round 2, Q2): this order costs the sidecar least. A timed allow kept at the edge is
answered there until its end time (an L2 entry for it is capped at that end time too, ``verdict_cache.rs:92-114``),
so it costs no sidecar call; left out, its answer is ``cacheable: false``, so it costs one call per request. A
left-out exact allow is L2-cached, so it costs about one call per ``WASM_VERDICT_CACHE_TTL_MS`` (10 min).

Within each class the order is descending ``sha256(host)``, so one input always gives the same bundle and an added
allow moves the cut only where it is. A host left out also leaves the allow bloom, which is rebuilt from the allows
that are kept. Block exact, block bloom, the suffix table and its end times (``suffix_allow_expires``, W11 s07a;
they are measured), overrides and the whole scoped set are never touched: when the bundle is still over the limit
with every allow-side entry left out, nothing is trimmed and the builder refuses the build as F5 does.

A host left out is on no edge list, so the filter asks the sidecar, which still reads the full lists. When the
sidecar cannot answer, the host follows the gateway's fail mode (closed by default). Round 2: the sidecar's answer
for an allow with an end time is ``cacheable: false`` (``policy.repository.allow_rests_on_timed_rule``), so a timed
allow left out here is asked about on every request and ends on time.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import string
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable

from . import wasm_bundle
from .suffix_compiler import (
    EXACT_INDEX_ENTRY_SIZE,
    L1WasmPayload,
    compile_bloom_bitmask,
    compile_exact_domains,
    normalize_exact_domain,
)

logger = logging.getLogger(__name__)

TIMED = "timed"
EXACT = "exact"

# The filter lowercases ASCII only (``to_ascii_lowercase``).
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# ``compile_exact_domains`` leaves out a longer name.
_EXACT_NAME_MAX = 255


@dataclass(frozen=True)
class TrimUnit:
    """One entry that may be left out. ``host`` orders it; ``names`` leave the exact list and the bloom with it;
    ``keys`` are the ``allow_expires`` entries it removes (timed only)."""

    kind: str
    host: str
    names: tuple[str, ...]
    keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class AllowTrim:
    """The allow side the builder publishes. ``fits`` False: still over the limit with every allow left out (the
    lists are then returned whole and the build is refused)."""

    fits: bool
    exact_allow: list[str]
    allow_bloom_domains: list[str]
    allow_expires: dict[str, int]
    untrimmed_bytes: int
    bundle_bytes: int
    timed: int = 0
    exact: int = 0
    floor_bytes: int | None = None

    @property
    def allows(self) -> int:
        return self.timed + self.exact

    def record(self) -> dict[str, int]:
        """``bundle_trim`` in the snapshot manifest (per version, and in ``current.json`` once published)."""
        out = {"allows": self.allows, "timed": self.timed, "exact": self.exact}
        if self.allows:
            out["untrimmed_bytes"] = self.untrimmed_bytes
        return out


def _filter_key(host: str) -> str:
    """A host or ``allow_expires`` key as the filter compares them (``parse_allow_expires_map``)."""
    return host.strip().translate(_ASCII_LOWER).rstrip(".")


def _expiry_key(host: str, keys: dict[str, list[str]]) -> str | None:
    """The ``allow_expires`` entry the filter times ``host`` by (``allow_expires_entry``, policy_snapshot.rs): its
    own, else its ``www.`` sibling's."""
    key = _filter_key(host)
    if not key:
        return None
    if key in keys:
        return key
    alias = key[4:] if key.startswith("www.") else f"www.{key}"
    return alias if alias in keys else None


def _order(host: str) -> bytes:
    return hashlib.sha256(host.encode("utf-8")).digest()


def trim_order(
    *, exact_allow: Iterable[str], allow_bloom_domains: Iterable[str], allow_expires: dict[str, Any]
) -> list[TrimUnit]:
    """Every entry that may be left out, in the order it is: exact allows not timed, then timed allows, each class
    in descending ``sha256(host)``. A timed unit carries every allow host the filter times by its entry: leaving
    out the entry alone would make those allows permanent at the edge."""
    exact = list(dict.fromkeys(exact_allow))
    keys: dict[str, list[str]] = {}
    for raw in allow_expires:
        keys.setdefault(_filter_key(str(raw)), []).append(str(raw))
    keys.pop("", None)
    timed_names: dict[str, list[str]] = {k: [] for k in keys}
    untimed_exact: list[str] = []
    seen_exact = set(exact)
    for name in dict.fromkeys([*exact, *allow_bloom_domains]):
        key = _expiry_key(name, keys)
        if key is not None:
            timed_names[key].append(name)
        elif name in seen_exact:
            untimed_exact.append(name)
    timed = [TrimUnit(TIMED, k, tuple(sorted(timed_names[k])), tuple(keys[k])) for k in keys]
    timed.sort(key=lambda u: _order(u.host), reverse=True)
    exact_units = [TrimUnit(EXACT, n, (n,)) for n in untimed_exact]
    exact_units.sort(key=lambda u: _order(u.host), reverse=True)
    return exact_units + timed


def _exact_entry(name: str) -> str | None:
    """The entry ``compile_exact_domains`` writes for ``name``, or None when it writes none."""
    entry = normalize_exact_domain(name)
    if not entry or len(entry.encode("ascii")) > _EXACT_NAME_MAX:
        return None
    return entry


def _b64_len(raw: int) -> int:
    return 4 * ((raw + 2) // 3)


def _expires_entry_bytes(key: str, value: Any) -> int:
    return len(json.dumps(str(key))) + 1 + len(json.dumps(int(value)))


def _expires_field_bytes(count: int, entries: int) -> int:
    """``"allow_expires":{...}`` and its separator in the compact bundle JSON; the field is absent when empty."""
    if count == 0:
        return 0
    return len(json.dumps("allow_expires")) + 1 + 2 + entries + (count - 1) + 1


def _kept(units: list[TrimUnit], k: int, exact_allow, allow_bloom_domains, allow_expires):
    names = {n for u in units[:k] for n in u.names}
    keys = {key for u in units[:k] for key in u.keys}
    return (
        [n for n in exact_allow if n not in names],
        [n for n in allow_bloom_domains if n not in names],
        {h: v for h, v in allow_expires.items() if h not in keys},
    )


def _served(bundle_kwargs: dict[str, Any], exact_allow: list[str] | None = None, allow_expires=None) -> int:
    """``served_bundle_bytes`` of the bundle ``write_wasm_plugin_config`` writes, with these allow sides. The allow
    bloom in ``bundle_kwargs`` stands in for the rebuilt one: a bloom's length depends on its bits only."""
    kwargs = dict(bundle_kwargs)
    if exact_allow is not None:
        kwargs["allow_exact_bytes"] = compile_exact_domains(exact_allow)[0]
        kwargs["allow_expires"] = allow_expires
    return wasm_bundle.served_bundle_bytes(wasm_bundle.build_policy_bundle_inner(**kwargs))


def estimated_sizes(
    bundle_kwargs: dict[str, Any],
    untrimmed: int,
    units: list[TrimUnit],
    exact_allow: list[str],
    allow_expires: dict[str, int],
) -> list[int]:
    """Served bytes with the first k units left out, for k = 0 .. len(units), from what each unit takes out of the two
    allow fields: its ``allow_expires`` entries in the compact JSON and its ``swg-exact-v1`` entries in base64. The
    allow bloom keeps its length (its bits are fixed). A test holds this to the real serialiser."""
    raw0 = len(bundle_kwargs.get("allow_exact_bytes") or b"")
    raw = raw0
    exact_set = set(exact_allow)
    refs = Counter(e for n in exact_set if (e := _exact_entry(n)) is not None)
    count = len(allow_expires)
    entries = sum(_expires_entry_bytes(k, v) for k, v in allow_expires.items())
    field0 = _expires_field_bytes(count, entries)
    sizes = [untrimmed]
    for unit in units:
        for key in unit.keys:
            if key in allow_expires:
                count -= 1
                entries -= _expires_entry_bytes(key, allow_expires[key])
        for name in unit.names:
            entry = _exact_entry(name) if name in exact_set else None
            if entry is not None:
                refs[entry] -= 1
                if refs[entry] == 0:
                    raw -= EXACT_INDEX_ENTRY_SIZE + len(entry)
        exact_saved = _b64_len(raw0) - _b64_len(raw) if raw0 else 0
        sizes.append(untrimmed - (field0 - _expires_field_bytes(count, entries)) - exact_saved)
    return sizes


def measured_size(
    bundle_kwargs: dict[str, Any],
    units: list[TrimUnit],
    k: int,
    *,
    exact_allow: list[str],
    allow_bloom_domains: list[str],
    allow_expires: dict[str, int],
) -> int:
    """The real ``served_bundle_bytes`` with the first k units left out."""
    kept_exact, _bloom, kept_expires = _kept(units, k, exact_allow, allow_bloom_domains, allow_expires)
    return _served(bundle_kwargs, kept_exact, kept_expires)


def trim_allows_to_fit(
    bundle_kwargs: dict[str, Any],
    *,
    limit: int,
    exact_allow: list[str],
    allow_bloom_domains: list[str],
    allow_expires: dict[str, int] | None,
) -> AllowTrim:
    """The allow side that fits ``limit``: the whole lists when the bundle fits, else the shortest prefix of
    ``trim_order`` left out that fits. ``bundle_kwargs`` are ``build_policy_bundle_inner``'s for the whole lists.

    The cut comes from ``estimated_sizes`` and is then measured for real (``served_bundle_bytes``); a measurement
    that fails raises, so the build publishes nothing. Still over with every entry left out: ``fits`` False, with
    the measured ``floor_bytes``.
    """
    expires = dict(allow_expires or {})
    untrimmed = _served(bundle_kwargs)
    whole = AllowTrim(True, list(exact_allow), list(allow_bloom_domains), expires, untrimmed, untrimmed)
    if untrimmed <= limit:
        return whole
    units = trim_order(exact_allow=exact_allow, allow_bloom_domains=allow_bloom_domains, allow_expires=expires)
    sizes = estimated_sizes(bundle_kwargs, untrimmed, units, exact_allow, expires)
    k = next((i for i, n in enumerate(sizes) if n <= limit), len(units))

    def measured(cut: int) -> int:
        return measured_size(
            bundle_kwargs, units, cut, exact_allow=exact_allow, allow_bloom_domains=allow_bloom_domains,
            allow_expires=expires,
        )

    size = measured(k)
    if size > limit and k < len(units):
        # The estimate and the serialiser disagree: find the cut by measuring (an over-limit cut is never kept).
        logger.warning(
            "Edge bundle trim: estimated cut %s of %s measures %s bytes, over %s; measuring the cut", k, len(units),
            size, limit,
        )
        lo, hi = k, len(units)
        size = measured(hi)
        if size <= limit:
            while hi - lo > 1:
                mid = (lo + hi) // 2
                mid_size = measured(mid)
                if mid_size <= limit:
                    hi, size = mid, mid_size
                else:
                    lo = mid
        k = hi
    if size > limit:
        return dataclasses.replace(whole, fits=False, floor_bytes=size)
    kept_exact, kept_bloom, kept_expires = _kept(units, k, exact_allow, allow_bloom_domains, expires)
    timed = sum(1 for u in units[:k] if u.kind == TIMED)
    return AllowTrim(True, kept_exact, kept_bloom, kept_expires, untrimmed, size, timed=timed, exact=k - timed)


def payload_with_allows(
    payload: L1WasmPayload, *, exact_allow: list[str], allow_bloom_domains: list[str]
) -> L1WasmPayload:
    """``payload`` with its allow exact set and allow bloom compiled from these allows (everything else as is)."""
    exact_bytes, exact_meta = compile_exact_domains(exact_allow)
    bloom = compile_bloom_bitmask(allow_bloom_domains, size_bits=payload.bloom_bits, num_hashes=payload.bloom_hashes)
    return dataclasses.replace(
        payload, allow_exact_bytes=exact_bytes, allow_exact_meta=exact_meta, allow_bloom_bytes=bloom
    )
