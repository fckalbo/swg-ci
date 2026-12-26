"""W11 M6 (RULING (CTO) W11 MERGE TURN (e)): the edge scoped-set provider over slice 4's ``identity_rules``.

Brief ``team/briefs/w11-s04w-scoped-provider.md``. The rules are the plan's "The wiring (M6)" and Decision 4
(``reports/w11-m5-m6-plan.md``), as RULING (CTO) W11 M5/M6 PLAN approved them, and Q4 of the W11 build plan:

- scoping: a person or group rule is scoped whenever its host can be read, active or not, whatever its verdict;
  drafts and inert rows are not; a category rule expands to the L1-allow hosts of the category; "subdomains
  included" goes in ``suffixes``, at most ``MAX_SCOPED_SUFFIXES``;
- ``fallback`` (Decision 4, fail closed): ``block`` from an override-block, the block list or the threat feed;
  ``allow`` only from a permanent allow-list entry or a permanent allow override; no entry for an end time, an end
  that does not parse (read through ``rule_expiry`` as s07a round 3b does), or anything else;
- ``rev`` is slice 4's rule counter, the same on both sides of the rule read;
- an unreadable store is ``ScopedSetUnreadable``; a target the edge cannot carry is ``ScopedSetInvalid``; no row is
  dropped silently;
- no rules: the bundle is byte-identical to the unwired build (s07a's golden values, from the builder before s05);
- T-W-03 end to end: the real builder and the real provider, then the filter's failure rule as its contract test
  runs it (``my-wasm-filter/src/scoped_tests.rs`` ``run_case``), checked first against every case of
  ``tests/contracts/edge_bundle_scoped.json`` (which ``t_c_01`` runs through the real filter code);
- Q4 (a): an unreadable scoped part sends every host to the sidecar, never a cached allow (pinned on both sides);
  Q4 (b): an unknown identity never gets a group category allow from any cache of this tree.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
import redis.exceptions
from pymongo.errors import PyMongoError

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import jwt_tokens
from sidecar.app import rule_expiry
from sidecar.app.auth import get_tenant_key
from sidecar.app.categories import service as category_service
from sidecar.app.classify_service_token import peek_classify_token_claims
from sidecar.app.classifier_utils import normalize_hostname_idna
from sidecar.app.edge_policy import scoped_set as ss
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.identity import rules as rules_mod
from sidecar.app.licensing.keys import category_block_key
from sidecar.tests.identity_rules_fakes import FakeMongo
from sidecar.tests.test_pf21_override_edge_snapshot import OverrideAwareRedis
from sidecar.tests.test_w11_s05_scoped_set import _decode_exact
from sidecar.tests.test_w11_s07a_suffix_expiry import GOLDEN, GOLDEN_INPUTS, _build, env  # noqa: F401 (env: fixture)

REPO = Path(__file__).resolve().parents[2]
CONTRACT = REPO / "tests" / "contracts" / "edge_bundle_scoped.json"
RUST_SCOPED_TESTS = REPO / "my-wasm-filter" / "src" / "scoped_tests.rs"
HOST_CORPUS = REPO / "sidecar" / "tests" / "fixtures" / "identity_rule_hosts.json"

PERSON = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
GROUP = "6b29fc40-ca47-1067-b31d-00dd010662da"
T0 = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
DAY_MS = 86_400_000
FUTURE = (T0 + timedelta(days=1)).isoformat()
PAST = (T0 - timedelta(days=1)).isoformat()
EXPIRY_KEY = get_tenant_key("swg:rule_expiry", tenant_id="global")
OVERRIDES_KEY = get_tenant_key("swg:overrides", tenant_id="global")


def ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def cat_key(cid: str) -> str:
    return category_block_key(cid, tenant_id="global", lic_id="open-core")


class ListsRedis(OverrideAwareRedis):
    """The pf21 double plus the point reads the provider makes (list membership, the threat-feed keys)."""

    async def sismember(self, key: str, member: str) -> bool:
        return member in self._set_for(key)


_ids = itertools.count(1)


def row(value, *, kind="host", scope="person", subject=PERSON, verdict="allow", status="active", subdomains=False,
        expires_at=None) -> dict:
    """One stored ``identity_rules`` document as slice 4 writes it."""
    n = next(_ids)
    return {
        "_id": f"ir_{n:016x}",
        "tenant_id": "global",
        "scope": scope,
        "subject": subject,
        "target": {"kind": kind, "value": value, "subdomains": subdomains},
        "verdict": verdict,
        "status": status,
        "source": "manual",
        "expires_at": expires_at,
        "rev": n,
    }


def seed(mongo: FakeMongo, *docs: dict, rev: int) -> None:
    for doc in docs:
        mongo.rules.docs[doc["_id"]] = doc
    mongo.revs.docs["global"] = {"_id": "global", "rev": rev}


async def provide() -> ss.ScopedSet:
    return await ss.scoped_set_provider("global")


@pytest.fixture(autouse=True)
def _fresh_redis_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Redis breaker is per process: the outage cases here never open it for the next test."""
    from sidecar.app import redis_call as redis_call_mod

    monkeypatch.setattr(redis_call_mod, "circuit_breaker", type(redis_call_mod.circuit_breaker)())


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> FakeMongo:
    mongo = FakeMongo()
    monkeypatch.setattr(database_mod, "identity_rules_collection", mongo.rules, raising=False)
    monkeypatch.setattr(database_mod, "identity_rules_rev_collection", mongo.revs, raising=False)
    return mongo


@pytest.fixture
def lists(monkeypatch: pytest.MonkeyPatch) -> ListsRedis:
    redis_double = ListsRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis_double)
    monkeypatch.setattr(config_mod, "CDN_DEDICATED_SUFFIXES", {"dedicatedcdn.com"})
    monkeypatch.setattr(config_mod, "PRE_APPROVED_TLDS", set())
    monkeypatch.setattr(config_mod, "CDN_SHARED_SUFFIXES", {"sharedcdn.com"})
    monkeypatch.setattr(sb, "utc_now", lambda: T0)
    monkeypatch.setattr(rule_expiry, "utc_now", lambda: T0)
    monkeypatch.setattr(rule_expiry, "_local_expiry", {})
    monkeypatch.setattr(category_service, "get_active_lic_id", AsyncMock(return_value=None))
    return redis_double


# ---------------------------------------------------------------------------------------------------------
# Scoping


@pytest.mark.asyncio
@pytest.mark.parametrize("scope,subject", [("person", PERSON), ("group", GROUP)])
@pytest.mark.parametrize("verdict", ["allow", "block", "rbi", "monitor"])
async def test_a_person_or_group_host_rule_is_scoped_whatever_its_verdict(store, lists, scope, subject, verdict):
    seed(store, row("site.test", scope=scope, subject=subject, verdict=verdict), rev=3)
    out = await provide()
    assert out.exact_hosts == frozenset({"site.test"})
    assert out.suffixes == frozenset()
    assert out.rev == 3


@pytest.mark.asyncio
async def test_a_rule_is_scoped_active_or_not(store, lists):
    seed(
        store,
        row("ended.test", expires_at=ms(T0) - DAY_MS),
        row("later.test", expires_at=ms(T0) + DAY_MS),
        row("always.test"),
        rev=4,
    )
    assert (await provide()).exact_hosts == frozenset({"ended.test", "later.test", "always.test"})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "patch,flag",
    [
        ({"subject": "not-a-guid"}, "bad_subject"),
        ({"scope": "team"}, "bad_scope"),
        ({"verdict": "maybe"}, "bad_verdict"),
        ({"status": "paused"}, "bad_status"),
        ({"expires_at": "tomorrow"}, "bad_expiry"),
    ],
)
async def test_when_in_doubt_a_malformed_row_with_a_readable_host_is_scoped(store, lists, patch, flag):
    doc = row("odd.test")
    doc.update(patch)
    seed(store, doc, rev=2)
    assert flag in (await rules_mod.read_rules("global"))[0].malformed
    assert (await provide()).exact_hosts == frozenset({"odd.test"})


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["draft", "inert"])
async def test_draft_and_inert_rows_are_not_scoped(store, lists, status):
    lists.sets[cat_key("gambling")] = {"bet.test"}
    lists.sets["allow"].add("bet.test")
    seed(
        store,
        row("held.test", status=status),
        row("wide.test", status=status, subdomains=True),
        row("gambling", kind="category", status=status),
        row("live.test"),
        rev=9,
    )
    out = await provide()
    assert out.exact_hosts == frozenset({"live.test"})
    assert out.suffixes == frozenset()


@pytest.mark.asyncio
async def test_only_drafts_and_inert_rows_scope_nothing_and_add_no_field(store, lists):
    draft = row("migrated.test", status="draft")
    draft["target"] = None  # the team_rules migration writes drafts with no target
    seed(store, draft, row("held.test", status="draft"), row("gone.test", status="inert"), rev=5)
    assert await provide() == ss.EMPTY_SCOPED_SET
    assert await ss.load_scoped_bundle_fields("global") == {}


@pytest.mark.asyncio
async def test_subdomains_included_goes_in_suffixes(store, lists):
    seed(store, row("corp.test", subdomains=True), row("one.test"), rev=2)
    out = await provide()
    assert out.suffixes == frozenset({"corp.test"})
    assert out.exact_hosts == frozenset({"one.test"})


@pytest.mark.asyncio
async def test_a_kind_that_cannot_be_read_keeps_its_host_as_the_wider_suffix(store, lists):
    seed(store, row("mystery.test", kind="url", subdomains="yes"), rev=2)
    out = await provide()
    assert out.suffixes == frozenset({"mystery.test"})
    assert out.exact_hosts == frozenset()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target",
    [
        None,
        "example.com",
        {"kind": "host", "value": "*.bad.test", "subdomains": False},
        {"kind": "category", "value": "", "subdomains": False},
        {"kind": "url", "value": "not a host"},
    ],
)
async def test_a_row_with_no_target_the_edge_can_carry_is_refused_never_dropped(store, lists, target):
    doc = row("x.test")
    doc["target"] = target
    seed(store, doc, row("fine.test"), rev=2)
    with pytest.raises(ss.ScopedSetInvalid, match=doc["_id"]):
        await provide()


# ---------------------------------------------------------------------------------------------------------
# Category rules: the L1-allow hosts of the category (build plan Q4)


@pytest.mark.asyncio
async def test_a_category_rule_expands_to_the_l1_allow_hosts_of_the_category(store, lists):
    lists.sets[cat_key("gambling")] = {
        "listed.test",  # on the allow list: the edge allows it from L1
        "timed.test",  # on the allow list with an end time: still L1 until then
        "unlisted.test",  # not on the allow list: the edge never allows it itself
        "a.tenantwild.com",  # under a tenant wildcard base
        "tenantwild.com",  # the base itself
        "evil-tenantwild.com",  # not on a label boundary
        "x.dedicatedcdn.com",  # under a dedicated suffix
        "x.sharedcdn.com",  # under a shared suffix: never an L1 allow
    }
    lists.sets["allow"] |= {"listed.test", "timed.test", "other-allowed.test"}
    lists.sets["wildcards"] |= {"*.tenantwild.com"}
    lists.hashes[EXPIRY_KEY] = {"allow:timed.test": FUTURE}
    seed(store, row("gambling", kind="category", scope="group", subject=GROUP, verdict="block"), rev=6)
    out = await provide()
    assert out.exact_hosts == frozenset(
        {"listed.test", "timed.test", "a.tenantwild.com", "tenantwild.com", "x.dedicatedcdn.com"}
    )
    assert out.suffixes == frozenset()
    assert out.rev == 6
    # The category hosts get the everyone verdict like any scoped host: a permanent allow, a timed one nothing.
    assert out.fallback.get("listed.test") == "allow"
    assert "timed.test" not in out.fallback
    assert "a.tenantwild.com" not in out.fallback


@pytest.mark.asyncio
async def test_a_category_with_no_l1_allow_host_scopes_nothing_but_carries_the_rev(store, lists):
    lists.sets[cat_key("social_media")] = {"only-blocked.test"}
    seed(store, row("social_media", kind="category", scope="group", subject=GROUP), rev=8)
    out = await provide()
    assert out.exact_hosts == frozenset() and out.suffixes == frozenset()
    assert out.rev == 8
    # The revision moves the edge's L2 key, so no verdict cached before the rule answers after it.
    assert await ss.load_scoped_bundle_fields("global") == {"scoped_rev": 8}


@pytest.mark.asyncio
async def test_an_l1_allow_category_host_the_edge_cannot_carry_is_refused(store, lists):
    lists.sets[cat_key("gambling")] = {"under_score.test", "not_allowed_either.test"}
    lists.sets["allow"].add("under_score.test")
    seed(store, row("gambling", kind="category"), rev=2)
    with pytest.raises(ss.ScopedSetInvalid, match="gambling"):
        await provide()


@pytest.mark.asyncio
async def test_a_category_host_the_edge_never_allows_itself_is_left_alone(store, lists):
    lists.sets[cat_key("gambling")] = {"not_allowed.test", "listed.test"}
    lists.sets["allow"].add("listed.test")
    seed(store, row("gambling", kind="category"), rev=2)
    assert (await provide()).exact_hosts == frozenset({"listed.test"})


@pytest.mark.asyncio
async def test_an_unreadable_category_list_is_unreadable(store, lists, monkeypatch):
    seed(store, row("gambling", kind="category"), rev=2)

    async def down(*_a, **_k):
        raise redis.exceptions.ConnectionError("redis down (test)")

    monkeypatch.setattr(lists, "smembers", down)
    with pytest.raises(ss.ScopedSetUnreadable) as exc:
        await provide()
    assert type(exc.value) is ss.ScopedSetUnreadable


@pytest.mark.asyncio
@pytest.mark.parametrize("what", ["scan_fails", "no_redis_for_the_bases"])
async def test_an_unreadable_tenant_wildcard_list_is_unreadable_never_no_wildcard(store, lists, monkeypatch, what):
    """A category host the edge allows only through a tenant wildcard never drops out of the set on a read error:
    the builder reads the bases on its own, so its edge may still allow that host for everyone."""
    from sidecar.app.edge_policy import suffix_rules

    lists.sets[cat_key("gambling")] = {"a.tenantwild.com"}
    lists.sets["wildcards"] |= {"*.tenantwild.com"}
    seed(store, row("gambling", kind="category", scope="group", subject=GROUP, verdict="block"), rev=2)

    async def down(*_a, **_k):
        raise redis.exceptions.ConnectionError("redis down (test)")

    if what == "scan_fails":
        monkeypatch.setattr(suffix_rules, "scan_set_members", down)
    else:
        # The client goes away between the category read and the wildcard read.
        real = category_service.category_domains

        async def then_gone(*a, **k):
            out = await real(*a, **k)
            monkeypatch.setattr(database_mod, "redis_client", None)
            return out

        monkeypatch.setattr(category_service, "category_domains", then_gone)
    with pytest.raises(ss.ScopedSetUnreadable) as exc:
        await provide()
    assert type(exc.value) is ss.ScopedSetUnreadable


# ---------------------------------------------------------------------------------------------------------
# The suffix cap


@pytest.mark.asyncio
async def test_the_suffix_cap_is_reached_not_exceeded(store, lists):
    seed(store, *[row(f"s{i}.test", subdomains=True) for i in range(ss.MAX_SCOPED_SUFFIXES)], rev=1)
    fields = await ss.load_scoped_bundle_fields("global")
    assert len(fields["scoped_suffix"]) == ss.MAX_SCOPED_SUFFIXES
    seed(store, row("one-more.test", subdomains=True), rev=2)
    with pytest.raises(ss.ScopedSetInvalid, match="suffix"):
        await provide()


# ---------------------------------------------------------------------------------------------------------
# rev: slice 4's rule counter


@pytest.mark.asyncio
async def test_rev_is_the_rule_counter(store, lists):
    seed(store, row("a.test"), rev=41)
    assert (await provide()).rev == 41
    assert (await ss.load_scoped_bundle_fields("global"))["scoped_rev"] == 41


@pytest.mark.asyncio
async def test_rules_without_a_counter_are_refused(store, lists):
    seed(store, row("a.test"), rev=0)
    store.revs.docs.clear()
    with pytest.raises(ss.ScopedSetInvalid, match="counter"):
        await provide()


@pytest.mark.asyncio
async def test_a_write_during_the_read_is_read_again(store, lists):
    seed(store, row("a.test"), rev=5)
    late = row("late.test")
    landed: list[int] = []

    def write() -> None:  # one rule write lands while the rules are read
        if not landed:
            landed.append(1)
            store.rules.docs[late["_id"]] = late
            store.revs.docs["global"]["rev"] = 6

    store.hooks[("identity_rules", "find")] = write
    out = await provide()
    assert out.rev == 6
    assert out.exact_hosts == frozenset({"a.test", "late.test"})


@pytest.mark.asyncio
async def test_a_store_that_keeps_moving_is_unreadable(store, lists):
    seed(store, row("a.test"), rev=5)

    def write() -> None:
        store.revs.docs["global"]["rev"] += 1

    store.hooks[("identity_rules", "find")] = write
    with pytest.raises(ss.ScopedSetUnreadable) as exc:
        await provide()
    assert type(exc.value) is ss.ScopedSetUnreadable


# ---------------------------------------------------------------------------------------------------------
# Unreadable is never "no scoped hosts"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "how", ["no_rules_store", "no_rev_store", "rules_error", "rev_error", "rules_timeout", "rev_not_a_number"]
)
async def test_an_unreadable_rule_store_is_scoped_set_unreadable(store, lists, monkeypatch, how):
    seed(store, row("a.test"), rev=3)
    if how == "no_rules_store":
        monkeypatch.setattr(database_mod, "identity_rules_collection", None)
    elif how == "no_rev_store":
        monkeypatch.setattr(database_mod, "identity_rules_rev_collection", None)
    elif how == "rules_error":
        store.fail[("identity_rules", "find")] = PyMongoError("store down (test)")
    elif how == "rev_error":
        store.fail[("identity_rules_rev", "find_one")] = PyMongoError("store down (test)")
    elif how == "rules_timeout":
        monkeypatch.setattr(rules_mod, "READ_TIMEOUT_SECONDS", 0.01)
        store.delays[("identity_rules", "find")] = 0.2
    else:
        store.revs.docs["global"]["rev"] = "7"
    with pytest.raises(ss.ScopedSetUnreadable) as exc:
        await provide()
    assert type(exc.value) is ss.ScopedSetUnreadable


@pytest.mark.asyncio
async def test_an_unreachable_store_with_no_rules_is_never_read_as_no_rules(store, lists, monkeypatch):
    monkeypatch.setattr(database_mod, "identity_rules_collection", None)
    with pytest.raises(ss.ScopedSetUnreadable):
        await provide()


@pytest.mark.asyncio
@pytest.mark.parametrize("what", ["sismember", "hgetall", "get", "no_redis"])
async def test_an_unreadable_everyone_layer_is_scoped_set_unreadable(store, lists, monkeypatch, what):
    seed(store, row("a.test"), rev=3)

    async def down(*_a, **_k):
        raise redis.exceptions.ConnectionError("redis down (test)")

    if what == "no_redis":
        monkeypatch.setattr(database_mod, "redis_client", None)
    else:
        monkeypatch.setattr(lists, what, down)
    with pytest.raises(ss.ScopedSetUnreadable) as exc:
        await provide()
    assert type(exc.value) is ss.ScopedSetUnreadable


@pytest.mark.asyncio
async def test_a_bug_in_a_reader_is_not_turned_into_unreadable(store, lists, monkeypatch):
    seed(store, row("a.test"), rev=3)
    monkeypatch.setattr(rules_mod, "read_rules", AsyncMock(side_effect=RuntimeError("reader bug (test)")))
    with pytest.raises(RuntimeError, match="reader bug"):
        await provide()


# ---------------------------------------------------------------------------------------------------------
# fallback (Decision 4)

# why, on the allow list, on the block list, overrides, swg:rule_expiry, on the threat feed, the fallback
FALLBACK_CASES = [
    ("permanent allow-list entry", True, False, {}, {}, False, "allow"),
    ("timed allow-list entry: none", True, False, {}, {"allow:h.test": FUTURE}, False, None),
    ("timed through its www alias: none", True, False, {}, {"allow:www.h.test": FUTURE}, False, None),
    ("an allow end that does not parse is not permanent", True, False, {}, {"allow:h.test": "soon"}, False, None),
    ("a no-end word is no end time (s07a 3b)", True, False, {}, {"allow:h.test": "never"}, False, "allow"),
    ("an allow past its end", True, False, {}, {"allow:h.test": PAST}, False, None),
    ("block list", False, True, {}, {}, False, "block"),
    ("timed block-list entry", False, True, {}, {"block:h.test": FUTURE}, False, "block"),
    ("a block end that does not parse keeps the block", False, True, {}, {"block:h.test": "soon"}, False, "block"),
    ("a block past its end", False, True, {}, {"block:h.test": PAST}, False, None),
    ("on both lists: block", True, True, {}, {}, False, "block"),
    ("override block", False, False, {"h.test": "block"}, {}, False, "block"),
    ("override block over a permanent allow", True, False, {"h.test": "block"}, {}, False, "block"),
    ("override block, end does not parse", False, False, {"h.test": "block"}, {"override:h.test": "soon"}, False,
     "block"),
    ("permanent allow override", False, False, {"h.test": "allow"}, {}, False, "allow"),
    ("permanent allow override over the block list", False, True, {"h.test": "allow"}, {}, False, "allow"),
    ("timed allow override: none", False, False, {"h.test": "allow"}, {"override:h.test": FUTURE}, False, None),
    ("timed allow override over a permanent allow-list entry: none", True, False, {"h.test": "allow"},
     {"override:h.test": FUTURE}, False, None),
    ("allow override, end does not parse: left out, the lists decide", True, False, {"h.test": "allow"},
     {"override:h.test": "soon"}, False, "allow"),
    ("allow override, end does not parse, no list: none", False, False, {"h.test": "allow"},
     {"override:h.test": "soon"}, False, None),
    ("override rbi: none", True, False, {"h.test": "rbi"}, {}, False, None),
    ("two overrides that disagree: none", True, False, {"h.test": "allow", "H.TEST": "block"}, {}, False, None),
    ("an ended override: the lists decide", True, False, {"h.test": "block"}, {"override:h.test": PAST}, False,
     "allow"),
    ("threat feed over a permanent allow", True, False, {}, {}, True, "block"),
    ("threat feed over a permanent allow override", False, False, {"h.test": "allow"}, {}, True, "block"),
    ("threat feed alone", False, False, {}, {}, True, "block"),
    ("nothing: no entry", False, False, {}, {}, False, None),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "why,allow,block,overrides,expiry,threat,want", FALLBACK_CASES, ids=[c[0] for c in FALLBACK_CASES]
)
async def test_the_everyone_fallback_of_a_scoped_host(store, lists, why, allow, block, overrides, expiry, threat,
                                                      want):
    if allow:
        lists.sets["allow"].add("h.test")
    if block:
        lists.sets["block"].add("h.test")
    lists.hashes[OVERRIDES_KEY] = dict(overrides)
    lists.hashes[EXPIRY_KEY] = dict(expiry)
    if threat:
        lists.kv["ioc:domain:h.test"] = "1"
    seed(store, row("h.test", verdict="block"), rev=2)
    assert (await provide()).fallback.get("h.test") == want, why


@pytest.mark.asyncio
async def test_a_person_or_group_rule_never_gives_a_fallback_itself(store, lists):
    seed(
        store,
        row("ruled.test", verdict="allow"),
        row("ruled.test", scope="group", subject=GROUP, verdict="allow"),
        row("blocked-for-them.test", verdict="block"),
        rev=3,
    )
    assert (await provide()).fallback == {}


@pytest.mark.asyncio
async def test_the_www_sibling_has_its_own_fallback(store, lists):
    lists.sets["allow"].add("www.both.test")
    lists.sets["block"].add("both.test")
    seed(store, row("both.test"), rev=2)
    assert (await provide()).fallback == {"both.test": "block", "www.both.test": "allow"}


@pytest.mark.asyncio
async def test_a_suffix_rule_has_a_fallback_for_its_own_name_only(store, lists):
    lists.sets["allow"] |= {"corp.test", "a.corp.test"}
    seed(store, row("corp.test", subdomains=True), rev=2)
    assert (await provide()).fallback == {"corp.test": "allow"}


# ---------------------------------------------------------------------------------------------------------
# No rules: the bundle is byte-identical to the unwired build


async def _unwired(tenant_id: str) -> ss.ScopedSet:
    del tenant_id
    return ss.EMPTY_SCOPED_SET


def _published(policy_dir: Path) -> tuple[str, str]:
    outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    return hashlib.sha256(outer["policy_bundle"].encode("utf-8")).hexdigest(), current["content_hash"]


def _freeze_token_clock(monkeypatch: pytest.MonkeyPatch) -> list[datetime]:
    """The one clock the classify service token reads, at ``T0`` for this test (FINDING W11-S04W-JWT-FLAKE).

    Each build mints the token (``wasm_bundle.write_wasm_plugin_config`` -> ``resolve_classify_service_token`` ->
    ``jwt_tokens.issue_access_token``, ``datetime.now`` for ``iat``/``exp`` in whole seconds), so two builds that
    straddle a second boundary published two tokens. Only that clock is pinned; the build's own clocks are the
    ``env`` fixture's. The token is signed with the committed RSA example key (``jwt_key_paths``, as CI copies it
    in): RS256 signs one payload to one token, ES256 does not, and with no key the token is empty on both sides.
    Returns the instant, so a test can move it.
    """
    instant = [T0]

    class _TokenClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return instant[0] if tz is None else instant[0].astimezone(tz)

    monkeypatch.setattr(jwt_tokens, "datetime", _TokenClock)
    return instant


async def _unwired_then_wired(monkeypatch, redis_double, root: Path, store: FakeMongo, name: str, rules_state: str,
                              *, token_step: timedelta = timedelta(0)) -> tuple[Path, Path]:
    """The unwired build, then the wired one with no rules in ``rules_state``, the token clock ``token_step`` later."""
    clock = _freeze_token_clock(monkeypatch)
    bases, expiry = GOLDEN_INPUTS[name]
    redis_double.sets["wildcards"] = set(bases)
    with monkeypatch.context() as m:
        m.setattr(ss, "scoped_set_provider", _unwired)
        unwired, d0 = await _build(monkeypatch, redis_double, root, f"{name}-unwired", expiry=expiry)
    if rules_state == "every_rule_deleted":
        store.revs.docs["global"] = {"_id": "global", "rev": 17}
    elif rules_state == "drafts_and_inert_only":
        seed(store, row("held.test", status="draft"), row("gambling", kind="category", status="inert"), rev=4)
    clock[0] += token_step
    wired, d1 = await _build(monkeypatch, redis_double, root, f"{name}-wired", expiry=expiry)
    assert not unwired.get("skipped") and not wired.get("skipped"), (unwired, wired)
    return d0, d1


def _filter_configs(d0: Path, d1: Path) -> list[dict]:
    """The whole filter config of each build, but for the two per-folder values: the folder itself and
    ``path_hash_key``, a random key per policy folder (wasm_bundle.py F-159). The two builds use two folders.
    ``classify_jwt`` stays in."""
    outer = [json.loads((d / "wasm_plugin_config.json").read_text(encoding="utf-8")) for d in (d0, d1)]
    for cfg, folder in zip(outer, (d0, d1)):
        assert cfg.pop("path_hash_key")
        assert cfg.pop("policy_dir") == str(folder)
    return outer


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(GOLDEN_INPUTS))
@pytest.mark.parametrize("rules_state", ["no_row_no_counter", "every_rule_deleted", "drafts_and_inert_only"])
async def test_no_rules_publish_the_unwired_bundle_byte_for_byte(env, store, monkeypatch, jwt_key_paths, name,
                                                                 rules_state):
    redis_double, root = env
    d0, d1 = await _unwired_then_wired(monkeypatch, redis_double, root, store, name, rules_state)
    assert _published(d1) == _published(d0) == GOLDEN[name]
    # The whole filter config too, the classify token with it (both builds mint it at one instant).
    outer = _filter_configs(d0, d1)
    assert outer[0]["classify_jwt"], "no classify token: the comparison would not check one"
    assert outer[0] == outer[1]


@pytest.mark.asyncio
async def test_the_byte_for_byte_comparison_still_sees_the_classify_token(env, store, monkeypatch, jwt_key_paths):
    """Sensitivity guard for the test above: the same two builds with the token clock one second apart differ in
    ``classify_jwt`` and in nothing else ``_filter_configs`` keeps. A comparison that drops the token, or a freeze
    that no longer reaches the clock the token reads, fails here."""
    redis_double, root = env
    d0, d1 = await _unwired_then_wired(monkeypatch, redis_double, root, store, "no_bases", "no_row_no_counter",
                                       token_step=timedelta(seconds=1))
    assert _published(d1) == _published(d0) == GOLDEN["no_bases"]
    outer = _filter_configs(d0, d1)
    differ = {k for k in outer[0].keys() | outer[1].keys() if outer[0].get(k) != outer[1].get(k)}
    assert differ == {"classify_jwt"}, sorted(differ)
    claims = [peek_classify_token_claims(cfg["classify_jwt"]) for cfg in outer]
    assert claims[0]["iat"] == int(T0.timestamp())
    assert [claims[1][k] - claims[0][k] for k in ("iat", "exp")] == [1, 1]
    assert {k: v for k, v in claims[0].items() if k not in ("iat", "exp")} == {
        k: v for k, v in claims[1].items() if k not in ("iat", "exp")
    }


# ---------------------------------------------------------------------------------------------------------
# T-W-03 (E-29): a sidecar failure on a scoped host applies scoped_fallback, end to end at the bundle level


def _edge_host(authority: str) -> str:
    """``policy_snapshot::normalize_host`` for the hosts below: after the last ``@``, no port, lowercase, IDNA, no
    trailing dot (``scoped_hosts`` trims it)."""
    host = authority.rsplit("@", 1)[-1]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return normalize_hostname_idna(host.strip().lower()).rstrip(".")


def edge_failure(bundle: dict, authority: str, *, fail_open: bool = False) -> str:
    """What the filter answers when the sidecar cannot, for a readable bundle (``scoped_hosts.rs``
    ``sidecar_failure_verdict`` over ``scoped_failure_fallback``, as ``scoped_tests.rs`` ``run_case`` feeds it):
    an L1 block first, then a scoped host's own fallback, then the fail mode. ``not_scoped`` is today's path."""
    host = _edge_host(authority)
    exact = set(_decode_exact(bundle["scoped_exact_b64"])) if bundle.get("scoped_exact_b64") else set()
    suffixes = bundle.get("scoped_suffix") or []
    scoped = host in exact or any(host == s or host.endswith("." + s) for s in suffixes)
    override = set(_decode_exact(bundle["override_exact_b64"])) if bundle.get("override_exact_b64") else set()
    block = set(_decode_exact(bundle["block_exact_b64"])) if bundle.get("block_exact_b64") else set()
    if host in block and host not in override:
        return "l1_block"
    if not scoped:
        return "not_scoped"
    verdict = (bundle.get("scoped_fallback") or {}).get(host)
    if verdict is not None:
        return f"fallback_{verdict}"
    return "fail_open" if fail_open else "fail_closed"


def test_the_failure_rule_here_is_the_one_the_filter_contract_runs() -> None:
    """Every case of the contract fixture, which ``t_c_01`` runs through the real filter code: the fixture's
    ``fallback`` column is ``allow``, ``block`` or ``degraded`` (an L1 block or today's fail mode)."""
    fx = json.loads(CONTRACT.read_text(encoding="utf-8"))
    for case in fx["cases"]:
        got = edge_failure(fx["bundle"], case["host"])
        want = {"allow": "fallback_allow", "block": "fallback_block"}.get(case["fallback"])
        if want is None:
            assert got in ("l1_block", "fail_closed", "not_scoped"), (case["host"], case["why"], got)
        else:
            assert got == want, (case["host"], case["why"], got)
        assert (got != "not_scoped") == case["scoped"] or got == "l1_block", (case["host"], case["why"])


@pytest.fixture
def edge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, store: FakeMongo, lists: ListsRedis):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 50)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 1 << 12)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 3)
    monkeypatch.setattr(sb, "feature_entitled", lambda *_a, **_k: False)
    monkeypatch.setattr(sb, "arm_edge_expiry_rebuild", lambda tenant_id="global": None)
    return lists, tmp_path


def _inner(policy_dir: Path) -> dict:
    outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    return json.loads(outer["policy_bundle"])


@pytest.mark.asyncio
async def test_t_w_03_a_sidecar_failure_on_a_scoped_host_applies_its_everyone_fallback(edge, store):
    lists_double, policy_dir = edge
    lists_double.sets["allow"] |= {"fb-allow.test", "timed-allow.test", "corp.test", "plain-allowed.test",
                                   "threat-allowed.test"}
    lists_double.sets["block"] |= {"fb-block.test"}
    lists_double.hashes[EXPIRY_KEY] = {"allow:timed-allow.test": FUTURE}
    lists_double.hashes[OVERRIDES_KEY] = {"ov-block.test": "block"}
    lists_double.kv["ioc:domain:threat-allowed.test"] = "1"
    seed(
        store,
        row("fb-allow.test", verdict="block"),
        row("fb-block.test", scope="group", subject=GROUP, verdict="allow"),
        row("timed-allow.test", verdict="block"),
        row("ov-block.test", scope="group", subject=GROUP, verdict="allow"),
        row("threat-allowed.test", scope="group", subject=GROUP, verdict="block"),
        row("nothing-listed.test", verdict="allow"),
        row("corp.test", verdict="block", subdomains=True),
        rev=12,
    )
    out = await sb.build_edge_policy_snapshot("global")
    assert not out.get("skipped"), out
    bundle = _inner(policy_dir)
    assert bundle["scoped_rev"] == 12
    want = {
        "fb-allow.test": "fallback_allow",  # a permanent allow-list entry
        "www.fb-allow.test": "fail_closed",  # scoped (the www sibling), no everyone verdict of its own
        "fb-block.test": "l1_block",  # the block list: blocked whatever a fallback says
        "timed-allow.test": "fail_closed",  # a timed allow gives no fallback (Decision 4)
        "ov-block.test": "fallback_block",  # an override block
        "threat-allowed.test": "fallback_block",  # the threat feed over a permanent allow
        "nothing-listed.test": "fail_closed",  # no everyone verdict: the degraded path
        "corp.test": "fallback_allow",  # a suffix rule's own name
        "x.corp.test": "fail_closed",  # under the suffix: no fallback of its own
        "plain-allowed.test": "not_scoped",  # no rule: today's path
    }
    got = {host: edge_failure(bundle, host) for host in want}
    assert got == want
    assert edge_failure(bundle, "nothing-listed.test", fail_open=True) == "fail_open"
    assert edge_failure(bundle, "fb-allow.test", fail_open=True) == "fallback_allow"


# ---------------------------------------------------------------------------------------------------------
# Q4 (a): the edge cannot read scoped_rev or the scoped set -> those requests go to the sidecar


def test_q4a_the_filter_contract_still_sends_every_host_to_the_sidecar_when_the_scoped_part_is_unreadable() -> None:
    """Pinned on the filter side: ``scoped_tests.rs`` ``t_c_01`` runs every malformed entry over every case and wants
    ``classify`` (the sidecar) and no fallback, including the cases whose L2 holds an allow; a rejected bundle that
    carried a scoped part is unreadable too (``ScopedUnreadable::BundleRejected``)."""
    fx = json.loads(CONTRACT.read_text(encoding="utf-8"))
    reasons = {m["reason"] for m in fx["malformed"]}
    assert reasons >= {"scoped_rev", "scoped_exact_b64", "scoped_suffix", "scoped_fallback"}
    assert any("scoped_rev" in m["patch"] and m["patch"]["scoped_rev"] is None for m in fx["malformed"])
    assert any(c["l2"] == "allow" and c["unscoped_plan"] == "l2_allow" for c in fx["cases"])
    rust = RUST_SCOPED_TESTS.read_text(encoding="utf-8")
    assert '_ => "classify",' in rust
    assert '(want, "degraded")' in rust
    assert "Some(ScopedUnreadable::BundleRejected)" in rust


@pytest.mark.asyncio
async def test_q4a_an_unreadable_rule_store_keeps_the_previous_bundle_and_its_scoped_part(edge, store):
    lists_double, policy_dir = edge
    lists_double.sets["allow"].add("fb-allow.test")
    seed(store, row("fb-allow.test", verdict="block"), rev=3)
    good = await sb.build_edge_policy_snapshot("global")
    assert not good.get("skipped"), good
    before = (policy_dir / "wasm_plugin_config.json").read_bytes()
    assert _inner(policy_dir)["scoped_rev"] == 3
    store.fail[("identity_rules", "find")] = PyMongoError("store down (test)")
    seed(store, rev=4)
    skipped = await sb.build_edge_policy_snapshot("global")
    assert skipped.get("skipped") is True and skipped.get("reason") == "scoped_set_unreadable", skipped
    assert (policy_dir / "wasm_plugin_config.json").read_bytes() == before


# ---------------------------------------------------------------------------------------------------------
# Q4 (b): an unknown identity never gets a group category allow from any cache


@pytest.mark.asyncio
async def test_q4b_an_unknown_identity_never_gets_a_group_category_allow_from_any_cache(edge, store):
    """The edge is identity-blind, so at the edge every request is an unknown identity. Its caches are the L1 lists,
    the L2 verdict cache (its key carries ``scoped_rev``; a scoped host never reads or writes it) and the scoped
    fallback. A group allow on a category reaches none of them."""
    lists_double, policy_dir = edge
    lists_double.sets[cat_key("social_media")] = {"social-timed.test", "social-plain.test"}
    lists_double.sets["allow"].add("social-timed.test")
    lists_double.hashes[EXPIRY_KEY] = {"allow:social-timed.test": FUTURE}
    first = await sb.build_edge_policy_snapshot("global")
    assert not first.get("skipped"), first
    rev_before = _inner(policy_dir).get("scoped_rev", 0)

    seed(store, row("social_media", kind="category", scope="group", subject=GROUP, verdict="allow"), rev=21)
    second = await sb.build_edge_policy_snapshot("global")
    assert not second.get("skipped"), second
    bundle = _inner(policy_dir)
    # L2: the revision moved, so every verdict cached before the rule is dropped.
    assert bundle["scoped_rev"] == 21 != rev_before
    # L1: the category host the edge allowed itself is scoped now (no L1 allow, no L2 read or write)...
    assert "social-timed.test" in _decode_exact(bundle["scoped_exact_b64"])
    # ...and its fallback is the everyone layer's (a timed allow: none), never the group's allow.
    assert edge_failure(bundle, "social-timed.test") == "fail_closed"
    # No fallback rests on the group's allow: the everyone layer has none for these hosts, so there is none.
    assert not (bundle.get("scoped_fallback") or {})


# ---------------------------------------------------------------------------------------------------------
# The shared host corpus (identity/rules.py: "the wiring branch runs it against both functions")


def test_the_shared_host_corpus_reads_the_same_on_both_sides() -> None:
    corpus = json.loads(HOST_CORPUS.read_text(encoding="utf-8"))
    assert corpus["valid"] and corpus["invalid"]
    for case in corpus["valid"]:
        assert rules_mod.normalize_rule_host(case["in"]) == case["out"] == ss.normalize_scoped_host(case["in"]), case
    for case in corpus["invalid"]:
        with pytest.raises(rules_mod.InvalidRuleHost):
            rules_mod.normalize_rule_host(case["in"])
        with pytest.raises(ss.ScopedSetInvalid):
            ss.normalize_scoped_host(case["in"])
