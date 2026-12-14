"""Allow / block list merging: your own entries are kept, Tranco replaces only its own portion,
block-list feeds never delete what you blocked."""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app import database, whitelist_manager as wm
from sidecar.app.auth import get_tenant_key

WL = get_tenant_key("swg:whitelist", tenant_id="global")
MANUAL = get_tenant_key("swg:whitelist:manual", tenant_id="global")
TRANCO = get_tenant_key("swg:whitelist:tranco", tenant_id="global")
BL = get_tenant_key("swg:blocklist", tenant_id="global")


class SetRedis:
    """Faithful-enough Redis set semantics for these flows."""

    def __init__(self):
        self.s: dict[str, set[str]] = {}

    async def sadd(self, k, *m):
        before = len(self.s.setdefault(k, set()))
        self.s[k].update(m)
        return len(self.s[k]) - before

    async def srem(self, k, *m):
        cur = self.s.get(k, set())
        n = len(cur & set(m))
        cur.difference_update(m)
        return n

    async def scard(self, k):
        return len(self.s.get(k, set()))

    async def exists(self, k):
        return 1 if self.s.get(k) else 0

    async def delete(self, *ks):
        for k in ks:
            self.s.pop(k, None)

    async def sdiffstore(self, dst, first, *others):
        res = set(self.s.get(first, set()))
        for o in others:
            res -= self.s.get(o, set())
        self.s[dst] = res
        return len(res)

    async def sunionstore(self, dst, *keys):
        res = set()
        for k in keys:
            res |= self.s.get(k, set())
        self.s[dst] = res
        return len(res)

    async def rename(self, a, b):
        self.s[b] = self.s.pop(a, set())

    async def sscan(self, k, cursor=0, count=10):
        return 0, sorted(self.s.get(k, set()))

    def pipeline(self, transaction=False):
        outer, ops = self, []

        class P:
            def sismember(self, k, m):
                ops.append((k, m))

            async def execute(self):
                return [m in outer.s.get(k, set()) for k, m in ops]

        return P()


@pytest.fixture()
def r(monkeypatch):
    fake = SetRedis()
    monkeypatch.setattr(database, "redis_client", fake)
    return fake


def run(coro):
    return asyncio.run(coro)


def test_first_tranco_refresh_removes_nothing_and_records(r):
    r.s[WL] = {"old-unknown.com"}  # history unknown before the first recorded refresh
    st = run(wm.sync_tranco_into_whitelist("global", ["a.com", "b.com"]))
    assert st == {"added": 2, "removed": 0, "tranco": 2}
    assert r.s[WL] == {"old-unknown.com", "a.com", "b.com"} and r.s[TRANCO] == {"a.com", "b.com"}


def test_next_refresh_drops_only_stale_tranco_entries_not_yours(r):
    r.s[WL] = {"a.com", "b.com", "mine.com"}
    r.s[TRANCO] = {"a.com", "b.com", "mine.com"}  # mine.com was in Tranco AND added by you
    r.s[MANUAL] = {"mine.com"}
    st = run(wm.sync_tranco_into_whitelist("global", ["a.com", "c.com"]))
    assert r.s[WL] == {"a.com", "c.com", "mine.com"}  # b.com dropped out of Tranco → removed
    assert st["removed"] == 1 and st["added"] == 1


def test_empty_download_changes_nothing(r):
    r.s[WL] = {"a.com"}
    r.s[TRANCO] = {"a.com"}
    assert run(wm.sync_tranco_into_whitelist("global", []))["tranco"] == 0
    assert r.s[WL] == {"a.com"}


def test_feed_merge_keeps_your_block_entries_even_if_tranco_allows_them(r):
    r.s[WL] = {"facebook.com", "doubleclick.net", "mybank.com"}  # Tranco-sized allow list
    r.s[MANUAL] = {"mybank.com"}  # you allowed this one yourself
    r.s[BL] = {"facebook.com"}  # you blocked facebook yourself
    run(wm.merge_domains_into_blocklist_redis("global", ["doubleclick.net", "mybank.com", "evil.test"]))
    assert "facebook.com" in r.s[BL]  # your entry is never deleted any more
    assert "doubleclick.net" in r.s[BL]  # popular ad domain from the feed IS blocked
    assert "mybank.com" not in r.s[BL]  # your own allow wins at import
    assert "evil.test" in r.s[BL]


def test_upload_counts_as_your_entries_and_replace_clears_provenance(r):
    run(wm.merge_domain_lines_into_redis("global", ["x.com", "y.com"], replace=False))
    assert r.s[MANUAL] == {"x.com", "y.com"}
    r.s[TRANCO] = {"z.com"}
    run(wm.merge_domain_lines_into_redis("global", ["only.com"], replace=True))
    assert r.s[WL] == {"only.com"} and r.s[MANUAL] == {"only.com"} and TRANCO not in r.s


def test_note_manual_add_remove(r):
    run(wm.note_manual_whitelist("global", add=["a.com"]))
    run(wm.note_manual_whitelist("global", remove=["a.com"]))
    assert r.s.get(MANUAL, set()) == set()
