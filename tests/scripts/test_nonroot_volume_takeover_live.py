"""Live (real Docker): the named-volume step of stack-prepare finds a volume by the name compose
gives it under the project of the compose command, whatever that project is (W2-PF3, defect B:
it looked for `backup_data`, the volume was `amastan-community_backup_data`).

A throwaway compose project with a random name and two services (python:3.12-alpine, local
only, never pulled, no network): one runs as uid 10005 and writes `backup_data`, the other runs
as root. `docker compose create` makes the volumes exactly as an upgraded box has them: root's,
so uid 10005 cannot write (shown for real). Then the library's own functions run:

- `prep_nonroot_volumes` names `<project>_backup_data` for uid 10005, never the root service's
  volume;
- `prep_nonroot_volume_ownership` gives it to 10005 when this test runs as root (then 10005 can
  write it). Without root the data folder under Docker's root cannot be reached: the step must
  then say so in an ERROR line that names the real volume, never stay silent.

Everything the test creates (containers, volumes, network) is removed at the end.
AMASTAN_REQUIRE_LIVE=1 makes a missing Docker or image a failure instead of a skip.
"""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
IMAGE = "python:3.12-alpine"
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def _unavailable(reason: str) -> None:
    if REQUIRE:
        pytest.fail(reason)
    pytest.skip(reason)


def _run(*argv: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(list(argv), capture_output=True, text=True, timeout=120, **kw)


@pytest.fixture()
def project(tmp_path: Path):
    if not REQUIRE:
        pytest.skip("set AMASTAN_REQUIRE_LIVE=1 to run this live Docker test")
    if not shutil.which("docker") or _run("docker", "compose", "version").returncode:
        _unavailable("docker compose not available")
    if _run("docker", "image", "inspect", IMAGE).returncode:
        _unavailable(f"{IMAGE} not in the local image store (never pulled by this test)")
    name = f"pf3live{random.randrange(10**8):08d}"
    (tmp_path / "compose.yml").write_text(
        textwrap.dedent(
            f"""\
            services:
              writer:
                image: {IMAGE}
                user: "10005:10005"
                network_mode: none
                command: ["sleep", "1"]
                volumes:
                  - backup_data:/var/lib/swg-backups
              other:
                image: {IMAGE}
                network_mode: none
                command: ["sleep", "1"]
                volumes:
                  - other_data:/data
            volumes:
              backup_data: {{}}
              other_data: {{}}
            """
        ),
        encoding="utf-8",
    )
    compose = ["docker", "compose", "-p", name, "-f", str(tmp_path / "compose.yml")]
    try:
        r = _run(*compose, "create", "--pull", "never")
        assert r.returncode == 0, r.stderr[-800:]
        yield name, compose, tmp_path
    finally:
        _run(*compose, "down", "-v", "--remove-orphans")
        for v in ("backup_data", "other_data"):
            _run("docker", "volume", "rm", "-f", f"{name}_{v}")


def _lib(compose: list[str], root: Path, body: str) -> subprocess.CompletedProcess:
    script = textwrap.dedent(
        f"""\
        set -euo pipefail
        ROOT={str(root)!r}
        DOCKER=docker
        log() {{ printf '%s\\n' "$*"; }}
        die() {{ printf 'DIE %s\\n' "$*"; exit 1; }}
        source {str(LIB)!r}
        COMPOSE=({" ".join(repr(a) for a in compose)})
        """
    ) + body
    return _run("bash", "-c", script, cwd=str(root))


def _can_write_as_10005(name: str) -> bool:
    r = _run(
        "docker", "run", "--rm", "--pull", "never", "--network", "none", "--user", "10005:10005",
        "-v", f"{name}_backup_data:/v", IMAGE, "touch", "/v/written-by-10005",
    )
    return r.returncode == 0


def test_volume_found_by_its_project_name_and_taken_over_or_named(project):
    name, compose, root = project
    real = f"{name}_backup_data"
    assert _run("docker", "volume", "inspect", real).returncode == 0, "compose did not create the volume"
    # The defect, for real: a root-owned volume (as before Wave 2) is not writable by 10005.
    assert not _can_write_as_10005(name), "a fresh root-owned volume was writable by uid 10005: the case does not reproduce"

    listed = _lib(compose, root, "prep_nonroot_volumes\n")
    assert listed.returncode == 0, listed.stdout + listed.stderr
    lines = listed.stdout.split("\n")
    assert f"{real} 10005 writer:/var/lib/swg-backups" in lines, listed.stdout
    assert f"{name}_other_data" not in listed.stdout, "a root service's volume was listed"
    assert not [ln for ln in lines if ln.startswith("backup_data ")], "the bare (unprefixed) name was listed"

    took = _lib(compose, root, "prep_nonroot_volume_ownership && echo RC=0 || echo RC=$?\n")
    out = took.stdout + took.stderr
    if os.geteuid() == 0:
        assert "RC=0" in out and f"named volume {real} (writer:/var/lib/swg-backups): owned by uid 10005" in out, out
        assert _can_write_as_10005(name), "after the takeover uid 10005 still cannot write the volume"
    else:
        # Docker's data folder is root's: the step cannot reach it and must say which volume.
        assert "RC=1" in out, out
        err = [ln for ln in out.splitlines() if ln.startswith("ERROR") and real in ln]
        assert err, f"no ERROR line naming {real}: {out}"
        print(err[0])
