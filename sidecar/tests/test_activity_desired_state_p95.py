"""W7 AS-2: desired-state p95 at 500 PCs, before and after the cache (CTO ruling §9 (d)).

A scoped benchmark with fakes: 500 enrolled PCs, a directory of 2,000 users and 60 groups, the sensor
on for one group of 600 people, and every Mongo round trip costing ``LATENCY_S`` (a loopback Mongo).
"Before" is AS-1's behaviour: the directory is read for every PC (the cache is emptied before each
call). "After" is the cache as built. Both runs must give the same blocks, and after must be faster.

The two p95 values are printed (run with ``-s``) and, when ``W7_AS02_P95_OUT`` is set, written there.
That timing test is ``perf`` (ratios of wall-clock times, load-sensitive): CI runs it in its own
non-blocking step. The round-trip test here counts the fake store's round trips instead, which no load
can move: warm, the activity block reads the directory 0 times; cold, the known count.
Synthetic data only.
"""

from __future__ import annotations

import asyncio
import json
import os
import statistics
import time

import pytest

from sidecar.app.directory_sync import store as dstore
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.endpoint_activity import cache
from sidecar.app.pilot import desired_state as ds
from sidecar.tests import activity_test_fakes as F

PCS = 500
USERS = 2000
GROUPS = 60
ENABLED = 600
LATENCY_S = 0.0003


def _sid(i: int) -> str:
    return f"S-1-5-21-1000000001-1000000002-1000000003-{5000 + i}"


def _directory() -> tuple[dict, list[dict]]:
    users = [
        InventoryRecord(object_guid=f"u-{i}", kind="user", name=f"user.{i}", ou_dn="OU=Staff", last_seen="t", sid=_sid(i))
        for i in range(USERS)
    ]
    snap = InventorySnapshot(users=users, synced_at="2027-01-12T07:00:00Z", selected_ou_dns=["OU=Staff"]).to_dict()
    snap["tenant_id"] = F.TENANT
    groups = []
    for g in range(GROUPS):
        members = [f"u-{i}" for i in range(ENABLED)] if g == 0 else [f"u-{i}" for i in range(g * 30, g * 30 + 30)]
        rec = DirectoryGroupRecord(object_guid=f"grp-{g}", sid=f"S-1-5-21-1000000001-1000000002-1000000003-{9000 + g}",
                                   dn=f"CN=G{g},OU=Staff", cn=f"G{g}", member_user_guids=members,
                                   member_count=len(members))
        d = rec.to_dict()
        d["tenant_id"] = F.TENANT
        d["deleted_in_ad_at"] = None
        groups.append(d)
    return snap, groups


def _p95(samples: list[float]) -> float:
    return statistics.quantiles(samples, n=100, method="inclusive")[94]


def _box(monkeypatch, tmp_path, *, latency: float):
    env = F.make_env(monkeypatch, tmp_path, latency=latency)
    snap, groups = _directory()
    env.colls[dstore.SNAPSHOT_COLLECTION].docs = [snap]
    env.colls[dstore.GROUPS_COLLECTION].docs = groups
    on_group = groups[0]["sid"]
    env.colls["endpoint_switches"].docs = [F.switch_doc(groups={on_group: {"on": True, "name": "G0"}})]
    env.colls["pilot_endpoints"].docs = [
        F.device_doc(f"pc-{i}", hostname=f"PC-{i}", users=[(_sid(i), f"EXAMPLE\\user.{i}", 2)]) for i in range(PCS)
    ]
    return env


@pytest.fixture
def box(monkeypatch, tmp_path):
    env = _box(monkeypatch, tmp_path, latency=LATENCY_S)
    yield env
    cache.clear()


@pytest.fixture
def counted_box(monkeypatch, tmp_path):
    """The same box with no latency: only the round trips are counted."""
    env = _box(monkeypatch, tmp_path, latency=0.0)
    cache.clear()
    yield env
    cache.clear()


# Store round trips of one desired state, per collection. The switch document, the PC and the directory
# generation are read fresh on every call (the cache key: never stale-on); only the directory itself
# (the group list and the full snapshot with every user) is cached.
_FRESH = {
    "endpoint_switches": ["find_one"],
    "pilot_endpoints": ["find_one"],
    dstore.SNAPSHOT_COLLECTION: ["find_one_projected"],
}
COLD_ROUND_TRIPS = {**_FRESH, dstore.SNAPSHOT_COLLECTION: ["find_one_projected", "find_one"],
                    dstore.GROUPS_COLLECTION: ["find"]}
WARM_ROUND_TRIPS = _FRESH
DIRECTORY_READS_COLD = 2  # the group list once, the full snapshot once


def _round_trips(env) -> dict[str, list[str]]:
    out = {name: list(coll.calls) for name, coll in env.colls.items() if coll.calls}
    for coll in env.colls.values():
        coll.calls.clear()
    return out


def _directory_reads(trips: dict[str, list[str]]) -> int:
    return trips.get(dstore.GROUPS_COLLECTION, []).count("find") + trips.get(dstore.SNAPSHOT_COLLECTION, []).count(
        "find_one"
    )


def test_desired_state_store_round_trips_cold_warm_and_after_another_sidecars_write(counted_box) -> None:
    """Deterministic (no clock): warm, the activity block makes 0 directory reads; cold, the known count;
    a write by another sidecar (``rev`` moved in the store, no write listener here) misses the cache and
    the directory is read again, once."""
    env = counted_box
    pcs = 50

    async def _calls() -> list[dict[str, list[str]]]:
        _round_trips(env)
        trips = []
        for i in range(pcs):
            body = await ds.build_desired_state(F.TENANT, f"pc-{i}")
            assert body["activity"]["on"] is True and len(body["activity"]["users"]) == 1
            trips.append(_round_trips(env))
        env.colls["endpoint_switches"].docs[0]["rev"] += 1  # the other sidecar's write
        for i in range(2):
            body = await ds.build_desired_state(F.TENANT, f"pc-{i}")
            assert body["activity"]["on"] is True
            trips.append(_round_trips(env))
        return trips

    trips = asyncio.run(_calls())
    cold, warm, after_write, warm_again = trips[0], trips[1:pcs], trips[pcs], trips[pcs + 1]
    assert cold == COLD_ROUND_TRIPS and _directory_reads(cold) == DIRECTORY_READS_COLD
    assert all(t == WARM_ROUND_TRIPS for t in warm), [t for t in warm if t != WARM_ROUND_TRIPS][:1]
    assert sum(_directory_reads(t) for t in warm) == 0
    assert after_write == COLD_ROUND_TRIPS  # missed: read again
    assert warm_again == WARM_ROUND_TRIPS


async def _timed(call) -> tuple[float, object]:
    t0 = time.perf_counter()
    out = await call()
    return time.perf_counter() - t0, out


async def _run(env) -> dict[str, list]:
    """Per PC, interleaved so a load change on the test box hits both sides alike: "before" (cache
    emptied first, as without the cache), then "after" (the same PC again, cache in place), for the
    whole desired state and for the ``activity`` block alone (the part AS-2 changes)."""
    from sidecar.app.endpoint_activity import policy

    lic = env.lic["value"]
    docs = {d["device_id"]: d for d in env.colls["pilot_endpoints"].docs}
    out: dict[str, list] = {k: [] for k in ("before", "after", "cold_blocks", "warm_blocks", "block_before",
                                             "block_after")}
    for i in range(PCS):
        cache.clear()
        t, body = await _timed(lambda: ds.build_desired_state(F.TENANT, f"pc-{i}"))
        out["before"].append(t)
        out["cold_blocks"].append(body["activity"])
        t, body = await _timed(lambda: ds.build_desired_state(F.TENANT, f"pc-{i}"))
        out["after"].append(t)
        out["warm_blocks"].append(body["activity"])
        cache.clear()
        t, _ = await _timed(lambda: policy.desired_block(F.TENANT, docs[f"pc-{i}"], lic))
        out["block_before"].append(t)
        t, _ = await _timed(lambda: policy.desired_block(F.TENANT, docs[f"pc-{i}"], lic))
        out["block_after"].append(t)
    return out


@pytest.mark.perf
def test_desired_state_p95_at_500_pcs_before_and_after_the_cache(box, capsys) -> None:
    run = asyncio.run(_run(box))
    before, after, cold_blocks, warm_blocks = run["before"], run["after"], run["cold_blocks"], run["warm_blocks"]
    block_before, block_after = run["block_before"], run["block_after"]
    assert cold_blocks == warm_blocks
    on = [b for b in warm_blocks if b["on"]]
    assert len(on) == PCS and all(len(b["users"]) == 1 for b in on[:ENABLED])
    p95_before, p95_after = _p95(before), _p95(after)
    result = {
        "pcs": PCS,
        "directory_users": USERS,
        "groups": GROUPS,
        "enabled_people": ENABLED,
        "mongo_round_trip_s": LATENCY_S,
        "p95_before_ms": round(p95_before * 1000, 2),
        "p95_after_ms": round(p95_after * 1000, 2),
        "median_before_ms": round(statistics.median(before) * 1000, 2),
        "median_after_ms": round(statistics.median(after) * 1000, 2),
        "block_p95_before_ms": round(_p95(block_before) * 1000, 2),
        "block_p95_after_ms": round(_p95(block_after) * 1000, 2),
    }
    with capsys.disabled():
        print("\nW7-AS02-P95 " + json.dumps(result, sort_keys=True))
    out = os.environ.get("W7_AS02_P95_OUT")
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, sort_keys=True)
    assert p95_after < p95_before / 2, result
    assert _p95(block_after) < _p95(block_before) / 5, result
