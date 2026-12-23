"""W9 UPDATE-COMPOSE (CTO ruling, all W9 items): an update ships the compose set it changed.

Design: docs/design/w9-1-siem-tls.md §14.17. Written before the code: must fail on the base.
Conditions 1 and 2 (signed manifest, rollback) are Go tests:
appliance-cli/internal/update/w9_update_compose_test.go.

3. ``build-update-bundle.sh`` refuses to build when a watched file (on the image allowlist, under
   ``compose/``, a ``docker-compose*.yml``, or a stack-start helper) changed since the base
   release (``scripts/release/update-base-ref``, or ``--base-ref``) and is not in
   ``UPDATE_CONFIG_PATHS``: ``update_config_path_missing:<file>``. A deleted watched file is
   ``update_config_path_deleted:<file>`` (an install cannot delete). No base release:
   ``base_ref_required``. Tested on a throw-away git repo with the real script.
4. The compose set an updated box runs (the base release's image tree, plus the bundle's
   config_paths, started with the argv ``update apply`` stores before its restart: Go's
   ``update.RebuildCommunityArgv`` run on that tree over the base release's stored argv, ruling W9-5
   Q17, the same builder and never a copy) renders with ``docker compose config --services`` to the
   same services as a fresh image of this tree. When this tree adds a ``-f`` the stored base argv
   lacks, the rebuilt argv is not the stored one and holds it. Go is required: a host without it
   fails. The live render on a box is Lab G.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
BASE_REF_FILE = ROOT / "scripts/release/update-base-ref"
ARCHIVE_LIB = ROOT / "scripts/productization/image/lib-amastan-source-archive.sh"
ALLOWLIST = ROOT / "packaging/image/amastan-source-paths.txt"
OVERLAY = "compose/overlays/mgmt-egress.yml"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, text=True, timeout=60,
    ).stdout  # fmt: skip


def _config_paths() -> list[str]:
    m = re.search(r"(?ms)^UPDATE_CONFIG_PATHS=\((.*?)\)", BUNDLE.read_text(encoding="utf-8"))
    assert m, "build-update-bundle.sh: no UPDATE_CONFIG_PATHS=( ... ) list"
    return [w.strip("'\"") for w in m.group(1).split() if not w.startswith("#")]


# ---------- 1: the shipped files are hashed into the signed members ----------


def test_the_config_files_are_copied_before_the_members_are_hashed() -> None:
    lines = BUNDLE.read_text(encoding="utf-8").splitlines()
    copy = [i for i, line in enumerate(lines) if re.search(r"\$BUNDLE/config/", line) and re.search(r"\b(cp|install)\b", line)]
    members = [i for i, line in enumerate(lines) if "members = {}" in line]
    assert copy and members and copy[0] < members[0], "config/<path> must exist before members (signed) are computed"
    assert '"config_paths": []' not in "\n".join(lines), "config_paths is still empty"


# ---------- 3: the build refuses a forgotten compose file ----------


def _throwaway_repo(tmp_path: Path, *, pin: bool, config_paths: list[str]) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    for rel in (
        "scripts/release/build-update-bundle.sh",
        "scripts/productization/image/lib-amastan-source-archive.sh",
    ):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, repo / rel)
    script = repo / "scripts/release/build-update-bundle.sh"
    text = script.read_text(encoding="utf-8")
    listed = "UPDATE_CONFIG_PATHS=(" + " ".join(config_paths) + ")"
    # The repo's own list is replaced by this case's list (the script must keep one such line).
    text = re.sub(r"(?ms)^UPDATE_CONFIG_PATHS=\(.*?\)", lambda _m: listed, text, count=1)
    script.write_text(text, encoding="utf-8")
    (repo / "scripts/release/emit-release-sbom.py").write_text("", encoding="utf-8")
    sign = repo / "scripts/release/sign-release-blob.sh"
    sign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    sign.chmod(0o755)
    (repo / "packaging/image").mkdir(parents=True)
    (repo / "packaging/image/amastan-source-paths.txt").write_text(
        "docker-compose.yml\ncompose/layout/\ncompose/overlays/\nscripts/appliance/stack-prepare/\n", encoding="utf-8"
    )
    for rel, body in {
        "docker-compose.yml": "services: {a: {}}\n",
        "docker-compose.lab-appliance.yml": "services: {lab: {}}\n",  # not on the allowlist
        "compose/layout/lite.yml": "services: {a: {}}\n",
        "compose/layout/gone.yml": "services: {}\n",
        "scripts/appliance/stack-prepare/lib-stack-prepare.sh": "# v1\n",
    }.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(body, encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base release")
    base = _git(repo, "rev-parse", "HEAD").strip()
    if pin:
        (repo / "scripts/release/update-base-ref").write_text(base + "\n", encoding="utf-8")
    (repo / "docker-compose.yml").write_text("services: {a: {}, siem-exporter: {}}\n", encoding="utf-8")
    (repo / "docker-compose.lab-appliance.yml").write_text("services: {lab2: {}}\n", encoding="utf-8")
    (repo / "compose/layout/lite.yml").write_text("services: {a: {mem_limit: 1g}}\n", encoding="utf-8")
    (repo / "compose/overlays").mkdir(parents=True)
    (repo / OVERLAY).write_text("networks: {}\n", encoding="utf-8")
    (repo / "compose/layout/gone.yml").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "w9")
    export = tmp_path / "export"
    export.mkdir()
    return repo, export


def _build(repo: Path, export: Path, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(repo / "scripts/release/build-update-bundle.sh"), "--export-dir", str(export), "--out", str(tmp_path / "out"),
         "--edition", "community", "--release-version", "9.9.9", "--git-ref", "HEAD"],
        cwd=repo, capture_output=True, text=True, timeout=120,
    )  # fmt: skip


def test_a_changed_compose_file_not_shipped_stops_the_build(tmp_path: Path) -> None:
    repo, export = _throwaway_repo(tmp_path, pin=True, config_paths=["docker-compose.yml", OVERLAY])
    proc = _build(repo, export, tmp_path)
    assert proc.returncode != 0
    assert "update_config_path_missing:compose/layout/lite.yml" in proc.stderr, proc.stderr[-2000:]
    assert "update_config_path_missing:docker-compose.yml" not in proc.stderr, "a shipped file is not named"
    assert "docker-compose.lab-appliance.yml" not in proc.stderr, "a file the image does not ship is not watched"


def test_a_deleted_compose_file_stops_the_build(tmp_path: Path) -> None:
    repo, export = _throwaway_repo(tmp_path, pin=True, config_paths=["docker-compose.yml", OVERLAY, "compose/layout/lite.yml"])
    proc = _build(repo, export, tmp_path)
    assert proc.returncode != 0 and "update_config_path_deleted:compose/layout/gone.yml" in proc.stderr, proc.stderr[-2000:]


def test_without_a_base_release_the_build_stops(tmp_path: Path) -> None:
    repo, export = _throwaway_repo(tmp_path, pin=False, config_paths=["docker-compose.yml", OVERLAY, "compose/layout/lite.yml"])
    proc = _build(repo, export, tmp_path)
    assert proc.returncode != 0 and "base_ref_required" in proc.stderr, proc.stderr[-2000:]


def test_the_repo_pins_the_base_release() -> None:
    assert BASE_REF_FILE.is_file(), "scripts/release/update-base-ref (the release an update applies on) is missing"
    ref = BASE_REF_FILE.read_text(encoding="utf-8").strip()
    subprocess.run(["git", "rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=ROOT, check=True, capture_output=True, timeout=30)


# ---------- 4: an updated box renders the same services as a fresh image ----------


def _tree_from_ref(ref: str, dest: Path) -> None:
    allow = dest.parent / f"{dest.name}-allowlist.txt"
    allow.write_text(_git(ROOT, "show", f"{ref}:packaging/image/amastan-source-paths.txt"), encoding="utf-8")
    tar = dest.parent / f"{dest.name}.tar"
    subprocess.run(
        ["bash", "-c", 'source "$1"; amastan_git_archive_source "$2" "$3"', "bash", str(ARCHIVE_LIB), ref, str(tar)],
        env={**os.environ, "AMASTAN_SOURCE_PATHS_FILE": str(allow)}, check=True, capture_output=True, timeout=600,
    )  # fmt: skip
    dest.mkdir()
    with tarfile.open(tar) as tf:
        tf.extractall(dest, filter="data")


def _tree_from_worktree(dest: Path) -> None:
    out = subprocess.run(
        ["bash", "-c", 'source "$1"; amastan_source_archive_paths', "bash", str(ARCHIVE_LIB)],
        check=True, capture_output=True, text=True, timeout=60,
    ).stdout.split()  # fmt: skip
    tracked = set(_git(ROOT, "ls-files").splitlines())
    for rel in out:
        for f in sorted(tracked):
            if f == rel.rstrip("/") or (rel.endswith("/") and f.startswith(rel)):
                (dest / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / f, dest / f)


def _child(tree: Path, pack: str, env: dict[str, str]) -> dict[str, str]:
    from compose_config_test import _APPLIANCE_SKU_FILE

    return {**env, "AMASTAN_COMMUNITY_PACK": pack, "SWG_SSO_ENABLED": "1",
            "AMASTAN_COMMUNITY_SKU_FILE": str(tree / "config/sku" / _APPLIANCE_SKU_FILE[pack])}  # fmt: skip


def _argv(tree: Path, pack: str, env: dict[str, str]) -> list[str]:
    """The argv Setup stored in runtime.env, from that tree's lib-community-compose.sh."""
    return subprocess.run(
        ["bash", "-c", "source scripts/release/lib-community-compose.sh && amastan_community_compose_argv"],
        cwd=tree, env=_child(tree, pack, env), check=True, capture_output=True, text=True, timeout=60,
    ).stdout.split()  # fmt: skip


def _services(tree: Path, pack: str, argv: list[str], env: dict[str, str], overlay: bool = True) -> set[str]:
    from compose_config_test import FIXTURE_ENV, SERVICE_SECRET_FILES

    child = _child(tree, pack, env)
    (tree / ".env").touch()
    (tree / "secrets").mkdir(exist_ok=True)
    for name in SERVICE_SECRET_FILES:
        (tree / "secrets" / name).touch()
    proc = subprocess.run(
        ["docker", "compose", "--env-file", str(FIXTURE_ENV), *argv[2:], *(["-f", OVERLAY] if overlay else []), "config", "--services"],
        cwd=tree, env=child, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert proc.returncode == 0, f"{tree.name}/{pack}: {proc.stderr[-1500:]}"
    return set(proc.stdout.split())


def _files(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, w in enumerate(argv[:-1]) if w == "-f"]


def _rebuilt_argv(tree: Path, stored: list[str], tmp_path: Path) -> list[str]:
    """What ``update apply`` writes to runtime.env on ``tree`` (RebuildCommunityArgv, through the Go
    driver TestRebuildForTheUpdateRender), from a runtime.env holding the stored argv (SSO on)."""
    go = shutil.which("go")
    if not go:
        pytest.fail("go required to run update.RebuildCommunityArgv; cannot verify")
    runtime = tmp_path / "runtime.env"
    runtime.write_text(f"SWG_COMPOSE_CMD={shlex.quote(' '.join(stored))}\nADMIN_UI_SCHEME='http'\nSWG_SSO_ENABLED='1'\n",
                       encoding="utf-8")  # fmt: skip
    runtime.chmod(0o600)
    (tree / ".env").touch()
    proc = subprocess.run(
        [go, "test", "-count=1", "-v", "-run", "^TestRebuildForTheUpdateRender$", "./internal/update/w9argv/"],
        cwd=ROOT / "appliance-cli", capture_output=True, text=True, timeout=600,
        env={**os.environ, "GOTOOLCHAIN": "local", "W9_UPDATE_RENDER_RUNTIME": str(runtime), "W9_UPDATE_RENDER_ROOT": str(tree)},
    )  # fmt: skip
    assert proc.returncode == 0 and "--- PASS: TestRebuildForTheUpdateRender" in proc.stdout, (proc.stdout + proc.stderr)[-2000:]
    m = re.search(r"(?m)^SWG_COMPOSE_CMD=(.*)$", runtime.read_text(encoding="utf-8"))
    assert m, "the rebuild left no SWG_COMPOSE_CMD"
    (line,) = shlex.split(m.group(1))
    return line.split()


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_an_updated_box_renders_the_same_services_as_a_fresh_image(tmp_path: Path, pack: str) -> None:
    if not shutil.which("docker"):
        pytest.fail("docker CLI required for the render (docker compose config); cannot verify")
    from compose_config_test import build_compose_test_env

    assert BASE_REF_FILE.is_file(), "no base release pinned (scripts/release/update-base-ref)"
    base = BASE_REF_FILE.read_text(encoding="utf-8").strip()
    updated, fresh = tmp_path / "updated", tmp_path / "fresh"
    env = build_compose_test_env()
    _tree_from_ref(base, updated)
    stored = _argv(updated, pack, env)  # the argv the base release stored at Setup
    for rel in _config_paths():
        (updated / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, updated / rel)
    _tree_from_worktree(fresh)
    fresh_argv = _argv(fresh, pack, env)
    running = _rebuilt_argv(updated, stored, tmp_path)  # update apply, before its restart
    added = [f for f in _files(fresh_argv) if f not in _files(stored)]
    if added:
        assert running != stored, f"the stored base argv was reused, though this tree adds {added}"
        assert not [f for f in added if f not in _files(running)], f"the rebuilt argv lacks {added}"
    if "sso" not in [running[i + 1] for i, w in enumerate(running[:-1]) if w == "--profile"]:
        running += ["--profile", "sso"]  # what the shipped amastan-stack-up adds at every start (SSO on)
    got, want = _services(updated, pack, running, env), _services(fresh, pack, fresh_argv, env)
    assert got == want, f"updated box: missing {sorted(want - got)}, extra {sorted(got - want)}"


# ---------- W9 UPDATE-ARGV: the restart path rebuilds the stored argv (§14.17) ----------
# Behaviour: appliance-cli/internal/update/w9argv/stored_argv_test.go (lite, community, rollback).
# Here, where the calls sit.

UPDATE_PKG = ROOT / "appliance-cli/internal/update"


def test_apply_rebuilds_the_stored_argv_before_its_restart_and_keeps_the_old_line() -> None:
    text = (UPDATE_PKG / "apply.go").read_text(encoding="utf-8")
    release = text.find("writeReleaseEnvAtomic(vr.Manifest)")
    rebuild = text.find("RebuildCommunityArgv(", release)
    restart = text.find("deps.StackRestart()", release)
    assert 0 <= release < rebuild < restart, "release.env, then the argv rebuild, then the restart"
    assert re.search(r"(?s)RebuildCommunityArgv\(.*?\).*?if err != nil \{\s*return undo\(", text[rebuild:restart]), (
        "a failed rebuild fails the update (and undoes it)"
    )
    point = (UPDATE_PKG / "rollbackfiles.go").read_text(encoding="utf-8")
    assert re.search(r'json:"runtime_argv', point), "the rollback point keeps the previous SWG_COMPOSE_CMD line"


def test_rollback_restores_the_stored_argv_before_its_restart() -> None:
    text = (UPDATE_PKG / "rollback.go").read_text(encoding="utf-8")
    restore = text.find("restoreSlot(slot)")
    argv = text.find("RestoreRuntimeArgv(", restore)
    restart = text.find("deps.StackRestart()", restore)
    assert 0 <= restore < argv < restart, "files, then the old SWG_COMPOSE_CMD line, then the restart"


# ---------- W9-1 R4i ----------


def test_the_rollback_point_snapshots_the_stored_argv_before_it_is_sealed() -> None:
    """R4i item 3: pointManifest.RuntimeArgv (omitempty); the snapshot of SWG_COMPOSE_CMD /
    SWG_MODULES_ENABLED is taken inside takeRollbackPoint, before point.json is written and the
    directory renamed into place (sealed)."""
    files = (UPDATE_PKG / "rollbackfiles.go").read_text(encoding="utf-8")
    assert re.search(r'RuntimeArgv\s+\*?\w+\s+`json:"runtime_argv,omitempty"`', files), "pointManifest.RuntimeArgv (omitempty)"
    point = (UPDATE_PKG / "rollbackpoint.go").read_text(encoding="utf-8")
    m = re.search(r"(?ms)^func takeRollbackPoint\(.*?^\}", point)
    assert m, "takeRollbackPoint not found"
    body = m.group(0)
    snap = body.find("RuntimeArgv")
    seal = body.find("writePointManifest(")
    assert 0 <= snap < seal, "snapshot the stored argv before point.json is written"


def test_undo_restores_the_stored_argv_too() -> None:
    """R4i item 3: undo() (a failure before the restart) puts the files and the argv line back."""
    text = (UPDATE_PKG / "apply.go").read_text(encoding="utf-8")
    m = re.search(r"(?ms)undo := func\(cause error\) \(\*Task, error\) \{\n(.*?)\n\t\}\n", text)
    assert m, "undo() not found"
    body = m.group(1)
    restore = body.find("restoreSlot(")
    argv = body.find("RestoreRuntimeArgv(")
    assert 0 <= restore < argv, "undo: files, then the old SWG_COMPOSE_CMD line"


def test_the_guard_watches_the_unit_files_it_ships() -> None:
    """R4i item 4, static half: the watched set names packaging/image/files/amastan-*.service."""
    text = BUNDLE.read_text(encoding="utf-8")
    assert "packaging/image/files/amastan-*.service" in text, "condition 3 must watch the unit sources the refresh installs"


def test_a_changed_unit_file_not_shipped_stops_the_build(tmp_path: Path) -> None:
    """R4i item 4: a changed packaging/image/files/amastan-stack.service missing from the list."""
    repo, export = _throwaway_repo(tmp_path, pin=True, config_paths=["docker-compose.yml", OVERLAY, "compose/layout/lite.yml"])
    unit = repo / "packaging/image/files/amastan-stack.service"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Service]\nExecStart=/usr/local/sbin/amastan-stack-up\n", encoding="utf-8")
    allow = repo / "packaging/image/amastan-source-paths.txt"
    allow.write_text(allow.read_text(encoding="utf-8") + "packaging/\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "unit")
    base = (repo / "scripts/release/update-base-ref").read_text(encoding="utf-8").strip()
    # the unit existed in the base too: change it after a commit that adds it to the base
    _git(repo, "tag", "with-unit")
    (repo / "scripts/release/update-base-ref").write_text("with-unit\n", encoding="utf-8")
    unit.write_text("[Service]\nExecStartPre=/bin/true\nExecStart=/usr/local/sbin/amastan-stack-up\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "unit change")
    assert base
    proc = _build(repo, export, tmp_path)
    assert proc.returncode != 0
    assert "update_config_path_missing:packaging/image/files/amastan-stack.service" in proc.stderr, proc.stderr[-2000:]


def test_the_guard_runs_before_the_image_walk() -> None:
    """R4i item 6: the three named stops sit after the argument checks and before the image walk,
    so the behaviour tests above reach them on a throw-away export with no images."""
    lines = BUNDLE.read_text(encoding="utf-8").splitlines()

    def first(needle: str) -> int:
        hits = [i for i, line in enumerate(lines) if needle in line and not line.lstrip().startswith("#")]
        assert hits, f"build-update-bundle.sh never says {needle}"
        return hits[0]

    walk = first("IMAGE_SRC=")
    for name in ("base_ref_required", "update_config_path_missing", "update_config_path_deleted"):
        assert first(name) < walk, f"{name} must come before the image walk (line {walk + 1})"
