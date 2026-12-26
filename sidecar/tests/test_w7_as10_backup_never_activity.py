"""W7 AS-10 (design reports/w7-endpoint-activity-plan.md §3.10 ":428", edge row E33): the endpoint
activity store ``endpoint_activity`` is never in a backup, a support bundle or a SIEM export. A
backup would outlive the retention. AS-2 creates the store later, so it is excluded by name now.

* ``backup_api.NEVER_IN_BACKUP`` names it, and the configuration backup refuses to write a file that
  would hold it (500, nothing written) instead of carrying it.
* A configuration backup made while the store holds rows carries none of them.
* The nightly ``run-automated-backup.sh`` dumps Mongo whole: its ``mongodump`` excludes every store in
  ``NEVER_IN_BACKUP`` by name (run with fake ``docker`` and ``curl``; nothing reaches a real host). The
  same holds for the old copy in ``remediation-bundle/`` (CTO ruling W7 AS-10 Q4: re-applying that
  bundle copies it over the live script), and for every tracked copy of the script.
* Guards (true today, kept true): no SIEM mapper reads the store; the support bundle reads no Mongo.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import backup_api as backup_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_backup_upload_integrity_w4b import _wire_backup_app
from sidecar.tests.test_logs_api import _mint_bearer

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "appliance" / "run-automated-backup.sh"
REMEDIATION_SCRIPT = ROOT / "remediation-bundle" / "scripts" / "appliance" / "run-automated-backup.sh"
BACKUP_SCRIPTS = (SCRIPT, REMEDIATION_SCRIPT)
STORE = "endpoint_activity"
MARKER = "as10-activity-row-must-never-leave-the-box"


def _never() -> frozenset[str]:
    never = getattr(backup_mod, "NEVER_IN_BACKUP", None)
    assert never is not None, "backup_api.NEVER_IN_BACKUP is missing: the activity store is not excluded by name"
    return frozenset(never)


def test_the_activity_store_is_excluded_by_name() -> None:
    assert STORE in _never(), f"backup_api.NEVER_IN_BACKUP must name {STORE!r} (design §3.10, E33)"


class _ActivityColl:
    """A populated endpoint_activity collection: any read of it hands out the marker row."""

    def __init__(self) -> None:
        self.reads = 0

    def find(self, *_a, **_k):
        self.reads += 1
        row = {"person": "alice", "kind": "program_start", "program": {"path": MARKER}}

        class _Cur:
            def sort(self, *_a, **_k):
                return self

            def limit(self, _n):
                return self

            def __aiter__(self):
                async def _g():
                    yield dict(row)

                return _g()

        return _Cur()


def _names_in(payload: dict) -> set[str]:
    manifest = payload.get("manifest") or {}
    return set(payload) | set(manifest) | set(payload.get("bundle_contents") or [])


def test_a_backup_holds_no_activity_row(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    never = _never()
    _wire_backup_app(monkeypatch, tmp_path)
    activity = _ActivityColl()
    monkeypatch.setattr(database_mod, "endpoint_activity_collection", activity, raising=False)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="global")
    with TestClient(app_main.app) as client:
        resp = client.post("/api/backup/create", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200, resp.text
    raw = gzip.decompress((tmp_path / resp.json()["filename"]).read_bytes())
    payload = json.loads(raw)
    assert not (_names_in(payload) & never), f"the backup names {sorted(_names_in(payload) & never)}"
    assert MARKER.encode() not in raw, "an endpoint_activity row is in the backup"
    assert activity.reads == 0, "the backup read endpoint_activity"


def test_a_backup_that_would_hold_it_is_refused_and_not_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Mutation of the payload just before the write: a future change that adds the store to a
    backup must fail the create, never ship the rows."""
    _never()
    meta = _wire_backup_app(monkeypatch, tmp_path)
    real_count = backup_mod.count_backup_entries

    def sneak(payload: dict) -> int:
        payload[STORE] = [{"program": {"path": MARKER}}]
        payload["bundle_contents"] = [*payload.get("bundle_contents", []), STORE]
        return real_count(payload)

    monkeypatch.setattr(backup_mod, "count_backup_entries", sneak)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], tenant_id="global")
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        resp = client.post("/api/backup/create", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 500, resp.text
    assert STORE in resp.text, resp.text
    assert not list(tmp_path.glob("swg-backup-*.json.gz")), "a backup holding endpoint_activity was written"
    assert meta.insert_one.await_count == 0


def test_the_refusal_names_each_way_a_payload_can_hold_it() -> None:
    never = _never()
    for name in never:
        for payload in ({name: []}, {"manifest": {name: 1}}, {"bundle_contents": ["redis_policies", name]}):
            with pytest.raises(ValueError, match=name):
                backup_mod.refuse_never_in_backup(payload)
    backup_mod.refuse_never_in_backup({"redis_policies": {}, "bundle_contents": ["redis_policies"]})


FAKE_DOCKER = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"$FAKE_LOG"
case "$1" in
  ps) echo "$MONGO_CONTAINER" ;;
  cp) : >"$3" ;;
esac
exit 0
"""

FAKE_CURL = """#!/usr/bin/env bash
out=""
url=""
while (($#)); do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -H|-X|--max-time) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  */health) exit 0 ;;
  */api/backup/create) echo '{"filename": "swg-backup-test.json.gz"}' ;;
  */api/backup/download/*) : >"$out" ;;
esac
exit 0
"""


def _mongodump_argv(tmp_path: Path, script: Path) -> list[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("docker", FAKE_DOCKER), ("curl", FAKE_CURL)):
        (bin_dir / name).write_text(body, encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    project = tmp_path / "project"
    project.mkdir()
    log = tmp_path / "docker.log"
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp),
        "FAKE_LOG": str(log),
        "SWG_PROJECT_DIR": str(project),
        "BACKUP_OFFSITE_DIR": str(tmp_path / "offsite"),
        "SIDECAR_URL": "http://127.0.0.1:8010",
        "AMASTAN_ADMIN_TOKEN": "unit-test-token-not-a-secret",
        "MONGO_CONTAINER": "fake-mongo",
        "MONGO_DB": "swg",
        "MONGODB_URI": "mongodb://u:p@localhost:27017/?authSource=admin",
    }
    proc = subprocess.run(["bash", str(script)], env=env, cwd=str(project), capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    dumps = [shlex.split(ln) for ln in log.read_text(encoding="utf-8").splitlines() if " mongodump " in f" {ln} "]
    assert len(dumps) == 1, f"expected one mongodump, docker calls were:\n{log.read_text(encoding='utf-8')}"
    return dumps[0]


@pytest.mark.parametrize("script", BACKUP_SCRIPTS, ids=["live", "remediation-bundle"])
def test_the_nightly_mongo_dump_leaves_the_activity_store_out(tmp_path: Path, script: Path) -> None:
    never = _never()
    argv = _mongodump_argv(tmp_path, script)
    assert "--db=swg" in argv, argv
    excluded = {a.split("=", 1)[1] for a in argv if a.startswith("--excludeCollection=")}
    assert never <= excluded, f"{script.relative_to(ROOT)}: mongodump must exclude {sorted(never - excluded)} by name; argv {argv}"


def test_every_copy_of_the_backup_script_is_checked() -> None:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*run-automated-backup.sh"],
                         capture_output=True, text=True, timeout=30, check=True).stdout.split()  # fmt: skip
    assert out, "no tracked run-automated-backup.sh found: the check cannot verify"
    assert {ROOT / rel for rel in out} == set(BACKUP_SCRIPTS), f"tracked copies {out}: add each to BACKUP_SCRIPTS"


def test_no_siem_mapper_reads_the_activity_store() -> None:
    src = (ROOT / "sidecar/app/workers/siem_forwarder.py").read_text(encoding="utf-8")
    sources = set(re.findall(r'"source":\s*\{"collection":\s*"([^"]+)"', src))
    assert sources, "no SIEM source collections found: the guard cannot verify"
    assert not (sources & _never()), f"a SIEM mapper exports {sorted(sources & _never())}"


def test_the_support_bundle_reads_no_mongo_store() -> None:
    src = (ROOT / "sidecar/app/integrations/support_bundle.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*from \.\.\s+import\s+.*\bdatabase\b|\bdatabase\.", src, re.M), (
        "the support bundle now reads Mongo: check it never carries endpoint_activity (counts only)"
    )
    assert not any(name in src for name in _never())


def test_backup_api_module_says_what_is_never_in_a_bundle() -> None:
    assert STORE in (backup_mod.__doc__ or ""), "the backup_api docstring must say endpoint_activity is never backed up"
