"""W11 slice 3, round 4: the member index v2 at the directory envelope (CTO RULING W11 S3 F6 DIRECTORY ENVELOPE).

A synthetic directory at the envelope: 10,000 people, 2,000 groups, 50 groups per person (500,000
memberships), nested groups with a cycle, 1 % disabled, 2 truncated groups and a NetBIOS map (seeded random
GUIDs, logins and memberships, so it compresses like a real one). Budgets:

* the encoded index (one Redis value) ≤ 8 MB, and the directory snapshot (Mongo document and Redis copy) ≤ 8 MB;
* the build (``build_index_doc`` plus ``encode_index``) and a worker's load (``MemberIndex.from_value``: decode
  plus the in-memory structures) within 2× of what was measured on this host (wall time; ``tracemalloc`` peak);
* round 5 (CTO (B)): the Redis copy of the group mirror (rows without member lists) ≤ 8 MB, with the
  in-chain read on for every group; Mongo keeps every member list.

The timed part (build, load, load peak) runs in a child interpreter with no tracer (RULING (CTO)
W11-ENVELOPE-BUDGET-COVERAGE): under the CI options the coverage tracer runs inside the build (0.91 s against
0.33 s), and production has none. The child starts with ``-I`` and without the variables that start coverage,
refuses to time while traced, and prints one JSON line; the parent asserts the budgets. The counts and byte
limits stay in the test process, under coverage.

Not gated: the full suite runs it.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import sys
import time
import tracemalloc
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from sidecar.app import database as database_mod
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.directory_sync.service import snapshot_bytes
from sidecar.app.identity import member_index as mi
from sidecar.tests.fake_directory_groups import FakeGroupsCollection

PEOPLE, GROUPS, PER_PERSON = 10_000, 2_000, 50
READ_AT = "2026-12-24T11:00:00Z"
OU = "OU=Staff,OU=HQ,DC=corp,DC=example"
GROUP_OU = "OU=Groups,OU=HQ,DC=corp,DC=example"
TRUNCATED = (1500, 1995)  # outside the nesting rings

# Measured on this host (the team laptop, Python 3.12, one capped job), 25 Dec 2026, with this directory:
# best of three wall times, and the tracemalloc peak of one load. The bounds are 2× these.
MEASURED_BUILD_SECONDS = 0.357
MEASURED_LOAD_SECONDS = 0.152
MEASURED_LOAD_PEAK_BYTES = 15_568_053

# Test-only: seconds slept inside the child's timed build, to prove a slow build fails the budget. Only
# child_main below reads it; product code never does, and the real budget test fails if it is set.
TEST_DELAY_ENV = "W8_S3_ENVELOPE_TEST_DELAY_SECONDS"
REPO_ROOT = Path(__file__).resolve().parents[2]
TRACED_EXIT = 3
CHILD_TIMEOUT_SECONDS = 300
# -I ignores PYTHONPATH, so the child puts the repo root (argv[1]) on sys.path itself.
CHILD_BOOT = ("import sys; sys.path.insert(0, sys.argv[1]); "
              "from sidecar.tests import test_w8_s3_envelope as t; sys.exit(t.child_main())")


RINGS, RING_SIZE, RING_PEOPLE = 10, 4, 250


def synthetic_directory(*, people: int = PEOPLE, groups: int = GROUPS, per_person: int = PER_PERSON, seed: int = 4,
                        ) -> tuple[InventorySnapshot, list[DirectoryGroupRecord]]:
    """A seeded random directory with ``people × per_person`` memberships, no more after nesting.

    The first RINGS × RING_SIZE groups nest in rings (each ring a cycle); a ring's groups hold the same
    RING_PEOPLE people, so the walk adds no membership. Every person then joins random other groups up to
    ``per_person``. GUIDs and logins are random (as in AD), so the body compresses as a real one would.
    """
    rng = random.Random(seed)
    guids = [str(uuid.UUID(int=rng.getrandbits(128), version=4)) for _ in range(people)]
    users = [
        InventoryRecord(object_guid=guids[i], kind="user", name=f"u{rng.getrandbits(40):010x}", ou_dn=OU,
                        last_seen=READ_AT, samaccountname=f"u{rng.getrandbits(40):010x}", disabled=i % 100 == 0)
        for i in range(people)
    ]
    dns = [f"CN=User {u.samaccountname},{OU}" for u in users]
    members: list[set[int]] = [set() for _ in range(groups)]
    count = [0] * people
    ringed = min(RINGS * RING_SIZE, groups)
    for r in range(ringed // RING_SIZE):
        for i in rng.sample(range(people), min(RING_PEOPLE, people)):
            if count[i] + RING_SIZE <= per_person:
                count[i] += RING_SIZE
                for k in range(RING_SIZE):
                    members[r * RING_SIZE + k].add(i)
    others = range(ringed, groups)
    for i in range(people):
        for g in rng.sample(others, per_person - count[i]):
            members[g].add(i)
    nests: list[list[int]] = [[] for _ in range(groups)]
    for r in range(ringed // RING_SIZE):
        ring = [r * RING_SIZE + k for k in range(RING_SIZE)]
        for a, b in zip(ring, ring[1:] + ring[:1]):
            nests[a].append(b)
    records = []
    for g in range(groups):
        held = sorted(members[g])
        records.append(DirectoryGroupRecord(
            object_guid=str(uuid.UUID(int=rng.getrandbits(128), version=4)),
            sid=f"S-1-5-21-{rng.getrandbits(31)}-{rng.getrandbits(31)}-{rng.getrandbits(31)}-{10000 + g}",
            dn=_group_dn(g), cn=f"Group {g:04d}", samaccountname=f"group{g:04d}",
            member_dns=[dns[i] for i in held] + [_group_dn(c) for c in nests[g]],
            member_user_guids=[guids[i] for i in held],
            member_count=len(held) + len(nests[g]) + (100 if g in TRUNCATED else 0), truncated=g in TRUNCATED,
            synced_at=READ_AT,
        ))
    snap = InventorySnapshot(users=users, synced_at=READ_AT, selected_ou_dns=[OU], netbios_to_dns={"CORP": "corp.example"})
    return snap, records


def _group_dn(g: int) -> str:
    return f"CN=Group {g:04d},{GROUP_OU}"


def build(snap: InventorySnapshot, groups: list[DirectoryGroupRecord], *, delay: float = 0.0,
          ) -> tuple[dict, str, float]:
    start = time.perf_counter()
    doc = mi.build_index_doc("global", snap, groups, generation=1, built_at=READ_AT)
    value = mi.encode_index(doc)
    if delay:
        time.sleep(delay)  # test-only (TEST_DELAY_ENV, read by child_main): a slowed build
    return doc, value, time.perf_counter() - start


def load(value: str) -> tuple[mi.MemberIndex, float]:
    start = time.perf_counter()
    index = mi.MemberIndex.from_value(value)
    return index, time.perf_counter() - start


def load_peak(value: str) -> int:
    tracemalloc.start()
    try:
        index = mi.MemberIndex.from_value(value)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    del index
    return peak


def tracer_in_use() -> list[str]:
    """What would slow the timing: a trace function, coverage imported, or a ``sys.monitoring`` tool on COVERAGE_ID
    (coverage's sysmon core, which ``sys.gettrace`` does not show; Python 3.12+)."""
    found = []
    if sys.gettrace() is not None:
        found.append("sys.gettrace() is set")
    if "coverage" in sys.modules:
        found.append("coverage is imported")
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is not None and (tool := monitoring.get_tool(monitoring.COVERAGE_ID)) is not None:
        found.append(f"sys.monitoring tool {tool!r} on COVERAGE_ID")
    return found


def _refuse_if_traced() -> None:
    if found := tracer_in_use():
        print(f"envelope timing refused: the child is traced ({'; '.join(found)})", file=sys.stderr)
        raise SystemExit(TRACED_EXIT)


def child_main() -> int:
    """The timed part, run only in the child interpreter (CHILD_BOOT): best of three builds and loads, and the
    load's tracemalloc peak, of the same seeded directory as the parent. Refuses while traced."""
    _refuse_if_traced()
    delay = float(os.environ.get(TEST_DELAY_ENV, "0"))
    snap, groups = synthetic_directory()
    _refuse_if_traced()
    _doc, value, build_seconds = build(snap, groups, delay=delay)
    build_seconds = min(build_seconds, *(build(snap, groups, delay=delay)[2] for _ in range(2)))   # best of three
    _index, load_seconds = load(value)
    load_seconds = min(load_seconds, *(load(value)[1] for _ in range(2)))                           # best of three
    peak = load_peak(value)
    _refuse_if_traced()
    print(json.dumps({"build_seconds": build_seconds, "load_seconds": load_seconds, "peak_bytes": peak,
                      "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                      "test_delay_seconds": delay, "tracer": tracer_in_use()}))
    return 0


def untraced_env(base: Mapping[str, str]) -> dict[str, str]:
    """The child's environment: ``base`` without the variables that start coverage in a new interpreter
    (pytest-cov's ``COV_CORE_*``; ``COVERAGE_PROCESS_START``, ``COVERAGE_PROCESS_CONFIG`` and every other
    ``COVERAGE_*``, which coverage's .pth file reads at startup)."""
    return {k: v for k, v in base.items() if not k.startswith(("COV_CORE_", "COVERAGE_"))}


def child_command(prelude: str = "") -> list[str]:
    return [sys.executable, "-I", "-c", prelude + CHILD_BOOT, str(REPO_ROOT)]


def run_child(command: Sequence[str], env: Mapping[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(command), env=dict(env), cwd=REPO_ROOT, capture_output=True, text=True,
                          timeout=CHILD_TIMEOUT_SECONDS, check=False)


def child_timings(proc: subprocess.CompletedProcess[str]) -> dict:
    """The child's JSON line. A non-zero exit (a traced child, a crash) is a failure, never a pass or a skip."""
    assert proc.returncode == 0, f"timing child exited {proc.returncode}: {proc.stderr.strip()[-2000:]}"
    lines = proc.stdout.strip().splitlines()
    assert lines, f"timing child printed nothing: {proc.stderr.strip()[-2000:]}"
    return json.loads(lines[-1])


def assert_budgets(t: Mapping) -> None:
    assert t["build_seconds"] <= 2 * MEASURED_BUILD_SECONDS, f"build {t['build_seconds']:.3f} s over budget"
    assert t["load_seconds"] <= 2 * MEASURED_LOAD_SECONDS, f"load {t['load_seconds']:.3f} s over budget"
    assert t["peak_bytes"] <= 2 * MEASURED_LOAD_PEAK_BYTES, f"load peak {t['peak_bytes']} B over budget"


def margin_line(t: Mapping) -> str:
    return (f"W8 S3 envelope, untraced child: build {t['build_seconds']:.3f} s of {2 * MEASURED_BUILD_SECONDS:.3f} s;"
            f" load {t['load_seconds']:.3f} s of {2 * MEASURED_LOAD_SECONDS:.3f} s;"
            f" load peak {t['peak_bytes']:,} B of {2 * MEASURED_LOAD_PEAK_BYTES:,} B")


def test_r4_envelope_budgets_at_10k_people_2k_groups_50_per_person(capsys: pytest.CaptureFixture[str]) -> None:
    assert TEST_DELAY_ENV not in os.environ, "the real budget is never slowed on purpose"
    snap, groups = synthetic_directory()
    doc, value, _ = build(snap, groups)
    counts = mi.envelope_counts(people=len(doc["people"]), groups=len(doc["groups"]),
                                memberships=mi.memberships_of(doc), index_bytes=len(value.encode("utf-8")),
                                snapshot_bytes=snapshot_bytes("global", snap))
    assert (counts["people"], counts["groups"], counts["memberships"]) == (10_000, 2_000, 500_000)
    assert counts["exceeded"] == []                                   # at the envelope, inside it
    assert len(value.encode("utf-8")) <= mi.ENVELOPE_BYTES            # one Redis value
    assert snapshot_bytes("global", snap) <= mi.ENVELOPE_BYTES        # the Mongo document and its Redis copy
    timings = child_timings(run_child(child_command(), untraced_env(os.environ)))
    with capsys.disabled():
        print("\n" + margin_line(timings))
    assert timings["tracer"] == [] and timings["test_delay_seconds"] == 0
    assert timings["value_sha256"] == hashlib.sha256(value.encode("utf-8")).hexdigest()   # the same directory
    assert_budgets(timings)
    index = mi.MemberIndex.from_value(value)
    # The index answers at the envelope: 50 groups each; no allow for the disabled 1 % or a truncated group.
    people = [u.object_guid for u in snap.users]
    assert all(len(index.groups_of(g)) == 50 for g in people[:200])
    assert index.allow_groups_of(people[0]) == () and len(index.groups_of(people[0])) == 50        # disabled
    trunc = {g.sid for g in groups if g.truncated}
    some = next(g for g in people[1:] if set(index.groups_of(g)) & trunc)
    assert len(index.allow_groups_of(some)) == 50 - len(set(index.groups_of(some)) & trunc)
    assert all(index.members_of(t) and not index.allow_members_of(t) for t in trunc)
    assert sum(len(a) for a in index.person_groups) == 500_000


def test_r4_envelope_one_more_person_or_group_is_above_it() -> None:
    assert mi.envelope_counts(people=10_001, groups=2_000, memberships=500_000)["exceeded"] == ["people"]
    assert mi.envelope_counts(people=10_000, groups=2_001, memberships=500_000)["exceeded"] == ["groups"]
    assert mi.envelope_counts(people=10_000, groups=2_000, memberships=500_001)["exceeded"] == ["memberships"]


class _Copies:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}

    async def set(self, key, value, ex=None, nx=False):  # noqa: ANN001
        self.kv[key] = value
        return True


@pytest.mark.asyncio
async def test_r5_the_group_mirror_redis_copy_fits_the_envelope_with_the_in_chain_read_on(monkeypatch) -> None:
    _snap, groups = synthetic_directory()
    for g in groups:  # DIRECTORY_IN_CHAIN_ALL_GROUPS on: every group's people from its in-chain read
        g.in_chain_user_guids = list(g.member_user_guids)
    mongo, copies = FakeGroupsCollection(), _Copies()
    monkeypatch.setattr(database_mod, "redis_client", copies)
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: mongo if name == dir_store.GROUPS_COLLECTION else None)
    dir_store.reset_memory_store()
    try:
        assert await dir_store.replace_groups("global", groups, synced_at=READ_AT) == GROUPS
        value = copies.kv["swg:directory_sync:groups:global"].encode("utf-8")
        assert len(value) <= mi.ENVELOPE_BYTES, len(value)
        rows = json.loads(value)
        assert len(rows) == GROUPS and not any(set(dir_store.MEMBER_FIELDS) & set(r) for r in rows)
        assert sum(len(d["member_user_guids"]) for d in mongo.docs) == PEOPLE * PER_PERSON   # Mongo has them all
        assert sum(len(d["in_chain_user_guids"]) for d in mongo.docs) == PEOPLE * PER_PERSON
    finally:
        dir_store.reset_memory_store()


# RULING (CTO) W11-ENVELOPE-BUDGET-COVERAGE: the timing child never times under a tracer, and the parent fails then.
TRACED_PRELUDES = [
    pytest.param("import sys\nsys.settrace(lambda frame, event, arg: None)\n", "sys.gettrace() is set",
                 id="settrace"),
    pytest.param("import sys\nsys.monitoring.use_tool_id(sys.monitoring.COVERAGE_ID, 'a test tool')\n",
                 "sys.monitoring tool 'a test tool' on COVERAGE_ID", id="monitoring-tool"),
    pytest.param("import coverage\n", "coverage is imported", id="coverage-imported"),
]


def assert_refused(proc: subprocess.CompletedProcess[str], reason: str) -> None:
    assert proc.returncode == TRACED_EXIT, (proc.returncode, proc.stderr[-2000:])
    assert "envelope timing refused: the child is traced" in proc.stderr and reason in proc.stderr, proc.stderr
    assert proc.stdout.strip() == ""                                   # no timings at all
    with pytest.raises(AssertionError, match=f"timing child exited {TRACED_EXIT}"):
        child_timings(proc)                                            # the parent fails, never passes


@pytest.mark.parametrize(("core", "reason"), [("ctrace", "sys.gettrace() is set"),
                                              ("sysmon", "sys.monitoring tool 'coverage.py' on COVERAGE_ID")],
                         ids=["ctrace", "sysmon"])
def test_r5_the_timing_child_under_coverage_run_refuses_to_time(tmp_path: Path, core: str, reason: str) -> None:
    boot = tmp_path / "envelope_child.py"
    boot.write_text(CHILD_BOOT + "\n", encoding="utf-8")
    command = [sys.executable, "-I", "-m", "coverage", "run", f"--rcfile={REPO_ROOT / '.coveragerc'}",
               f"--data-file={tmp_path / '.coverage'}", str(boot), str(REPO_ROOT)]
    proc = run_child(command, untraced_env(os.environ) | {"COVERAGE_CORE": core})   # the CI .coveragerc
    assert_refused(proc, reason)
    assert "coverage is imported" in proc.stderr


@pytest.mark.parametrize(("prelude", "reason"), TRACED_PRELUDES)
def test_r5_the_timing_child_refuses_to_time_while_traced(prelude: str, reason: str) -> None:
    assert_refused(run_child(child_command(prelude), untraced_env(os.environ)), reason)


def test_r5_the_timing_childs_environment_has_no_variable_that_starts_coverage(tmp_path: Path) -> None:
    kept = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path), "SWG_UNRELATED": "1"}
    starts = {"COV_CORE_SOURCE": "sidecar", "COV_CORE_CONFIG": ".coveragerc", "COV_CORE_DATAFILE": ".coverage",
              "COV_CORE_BRANCH": "enabled", "COV_CORE_CONTEXT": "", "COVERAGE_PROCESS_START": ".coveragerc",
              "COVERAGE_PROCESS_CONFIG": "{}", "COVERAGE_CORE": "sysmon", "COVERAGE_FILE": ".coverage",
              "COVERAGE_RCFILE": ".coveragerc"}
    assert untraced_env(kept | starts) == kept


def test_r5_coverage_process_start_would_trace_the_child_and_the_untraced_env_drops_it(tmp_path: Path) -> None:
    started = untraced_env(os.environ) | {"COVERAGE_PROCESS_START": str(REPO_ROOT / ".coveragerc"),
                                          "COVERAGE_FILE": str(tmp_path / ".coverage")}
    assert_refused(run_child(child_command(), started), "coverage is imported")   # coverage's .pth starts it
    timings = child_timings(run_child(child_command(), untraced_env(started)))
    assert timings["tracer"] == [] and timings["test_delay_seconds"] == 0


def test_r5_a_slowed_build_fails_the_budget() -> None:
    delay = 2 * MEASURED_BUILD_SECONDS               # each timed build takes the whole budget plus its own time
    timings = child_timings(run_child(child_command(), untraced_env(os.environ) | {TEST_DELAY_ENV: str(delay)}))
    assert timings["test_delay_seconds"] == delay and timings["tracer"] == []
    with pytest.raises(AssertionError, match="build .* s over budget"):
        assert_budgets(timings)
