"""W9 item 7 round 2 (RULINGS (CTO) Q-MODE, Q-UNITS, Q-LITE, 2026-12-25).

Q-MODE (FINDING W9-UPDATE-FILE-MODE, P1). The update wrote every file 0640 root:root, so a
container that reads it as a non-root user (haproxy 99, Prometheus and Alertmanager nobody,
cert-rotator 10004) lost it, and a script a unit runs lost its exec bit. Now each file gets the
mode a fresh image gives that path: the archive mode of its git mode (``git archive`` with this
repo's ``tar.umask``), or the mode an image script (``packaging/image/scripts/*`` and what they run
from the install root) sets for it. The derivation (``update_config_paths.py``) reads it from there
and the bundle carries it (``config_modes``, signed); a path whose image mode cannot be placed
stops the build. A 0640 left by an earlier update is repaired. The oracle here is a fresh image
tree made the way the image makes it: the allowlist ``git archive`` extracted with its modes, then
the image's own mode commands run on it.

Q-UNITS. The refresh installs the shipped units where 01-install puts them, then daemon-reload, no
restart. Every units-class file the image install copies to the host is refreshed or named "not
needed"; a "not needed" file touched since the base stops the build.

Q-LITE (fail closed). The Lite list stays frozen; ``--edition lite`` is refused with
``lite_frozen_incomplete`` while it misses a file the Lite compose reaches, named.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
DERIVE = ROOT / "scripts/release/update_config_paths.py"
REFRESH_GO = ROOT / "appliance-cli/cmd/amastan-priv/update_host_units.go"
IMAGE_INSTALL = ROOT / "packaging/image/scripts/01-install-amastan-host.sh"
DISK_TREE_LIB = ROOT / "scripts/productization/lib-install-disk-encryption-tree.sh"
ARCHIVE_LIB = ROOT / "scripts/productization/image/lib-amastan-source-archive.sh"
# A non-root reader per user the ruling names, and a file each one needs (a container reads it as
# that user from the install root).
NONROOT_READS = {
    "haproxy (uid 99)": ("haproxy", "config/haproxy.cfg"),
    "prometheus (nobody)": ("prometheus", "monitoring/prometheus/prometheus.yml"),
    "alertmanager (nobody)": ("alertmanager", "scripts/render-alertmanager-config.sh"),
    "cert-rotator (10004)": ("cert-rotator", "scripts/runtime/cert_rotation_daemon.py"),
}
# Q-UNITS: the units the ruling names, where 01-install-amastan-host.sh puts them.
RULING_UNITS = {
    "packaging/image/files/amastan-agent.service": "/etc/systemd/system/amastan-agent.service",
    "packaging/image/files/amastan-ca-activated.service": "/etc/systemd/system/amastan-ca-activated.service",
    "packaging/image/files/amastan-ca-activated.path": "/etc/systemd/system/amastan-ca-activated.path",
    "packaging/image/files/amastan-data-disk-boot.service": "/etc/systemd/system/amastan-data-disk-boot.service",
    "packaging/image/files/amastan-token-renew.service": "/etc/systemd/system/amastan-token-renew.service",
    "packaging/image/files/amastan-stack.service.d-data-disk-mount.conf": "/usr/lib/amastan/amastan-stack.service.d-data-disk-mount.conf",
    "packaging/image/files/docker.service.d-data-disk-mount.conf": "/usr/lib/amastan/docker.service.d-data-disk-mount.conf",
}

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_w9_7_update_config_derived import RED_CASE, _build, _git, _guard, _list, _set_list  # noqa: E402


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("update_config_paths_w9_7_r2", DERIVE)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def ucp() -> ModuleType:
    return _module()


def _listed() -> list[str]:
    return _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS")


def _head() -> str:
    return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


# ---------- the oracle: a fresh image tree, made as the image makes it ----------


def _fresh_tree(dest: Path) -> Path:
    """/opt/amastan as 02-stage-appliance-tag.sh leaves it (the allowlist git archive extracted as
    root keeps the archive modes), then the image's own mode commands: the disk-encryption tree
    (install_disk_encryption_tree) and 01-install-amastan-host.sh's chmod lines on the install root."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tar = dest.parent / "amastan-source.tar"
    subprocess.run(["bash", "-c", f'source {ARCHIVE_LIB} && amastan_git_archive_source HEAD "$1"', "bash", str(tar)],
                   cwd=ROOT, check=True, capture_output=True, text=True, timeout=300)  # fmt: skip
    dest.mkdir(parents=True)
    with tarfile.open(tar) as tf:
        for m in tf:
            p = dest / m.name
            if m.isdir():
                p.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                p.parent.mkdir(parents=True, exist_ok=True)
                with tf.extractfile(m) as src, open(p, "wb") as out:  # type: ignore[union-attr]
                    shutil.copyfileobj(src, out)
            else:
                continue
            os.chmod(p, m.mode & 0o7777)
    subprocess.run(["bash", "-c", f'source {DISK_TREE_LIB} && install_disk_encryption_tree "$1" "$1"', "bash", str(dest)],
                   check=True, capture_output=True, text=True, timeout=60)  # fmt: skip
    text = IMAGE_INSTALL.read_text(encoding="utf-8")
    lines = [ln.strip() for ln in text.splitlines()]
    assigns = [ln for ln in lines if re.fullmatch(r"(FW_SCRIPT|FW_DIR)=\$REPO_OPT/\S+", ln)]
    chmods = [ln for ln in lines if re.fullmatch(r'chmod 0[0-7]{3} "\$(FW_SCRIPT|REPO_OPT/[^"]+|FW_DIR/[^"]+)"', ln)]
    assert assigns and chmods, "01-install-amastan-host.sh: its install-root chmod lines moved"
    subprocess.run(["bash", "-euc", "REPO_OPT=$1\n" + "\n".join(assigns + chmods), "bash", str(dest)],
                   check=True, capture_output=True, text=True, timeout=60)  # fmt: skip
    return dest


@pytest.fixture(scope="module")
def trees(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """(fresh, updated): updated is the fresh tree with every listed file 0640 (left by an earlier
    update) and one listed file's directory gone (the update makes it), then this tree's real
    Community bundle installed into it by the real installConfigAndWasm."""
    base = tmp_path_factory.mktemp("w9-7-r2")
    fresh = _fresh_tree(base / "fresh/opt/amastan")
    live = base / "updated"
    updated = live / "opt/amastan"
    shutil.copytree(fresh, updated, symlinks=True)
    for rel in _listed():
        if (updated / rel).is_file():
            os.chmod(updated / rel, 0o640)
    shutil.rmtree(updated / "third_party/goblin/deploy/appliance/seccomp")
    bundle = _build(ROOT, base, "community", _head())
    go = shutil.which("go")
    if not go:
        pytest.fail("go required to run update.installConfigAndWasm; cannot verify")
    proc = subprocess.run(
        [go, "test", "-count=1", "-v", "-run", "^TestW97InstallForTheModeCheck$", "./internal/update/"],
        cwd=ROOT / "appliance-cli", capture_output=True, text=True, timeout=900,
        env={**os.environ, "GOTOOLCHAIN": "local", "W97_STAGE": str(bundle), "W97_LIVE": str(live)},
    )  # fmt: skip
    assert proc.returncode == 0 and "--- PASS: TestW97InstallForTheModeCheck" in proc.stdout, (proc.stdout + proc.stderr)[-3000:]
    return fresh, updated


def _mode(p: Path) -> int:
    return stat.S_IMODE(p.lstat().st_mode)


# ---------- Q-MODE ----------


def test_every_listed_path_gets_the_mode_a_fresh_image_gives_it(trees: tuple[Path, Path]) -> None:
    fresh, updated = trees
    wrong = {rel: (oct(_mode(updated / rel)), oct(_mode(fresh / rel))) for rel in _listed() if _mode(updated / rel) != _mode(fresh / rel)}
    assert not wrong, f"updated vs fresh image mode: {wrong}"
    new_dir = "third_party/goblin/deploy/appliance/seccomp"
    assert _mode(updated / new_dir) == _mode(fresh / new_dir), (oct(_mode(updated / new_dir)), oct(_mode(fresh / new_dir)))


def test_a_0640_leftover_returns_to_its_image_mode(trees: tuple[Path, Path]) -> None:
    fresh, updated = trees
    rel = "config/haproxy.cfg"
    assert _mode(fresh / rel) & 0o044 == 0o044 and not _mode(fresh / rel) & 0o111, oct(_mode(fresh / rel))
    assert _mode(updated / rel) == _mode(fresh / rel), oct(_mode(updated / rel))


@pytest.mark.parametrize("rel", ["scripts/runtime/envoy-entrypoint.sh", "scripts/productization/disk-encryption/first-boot-enrol.sh",
                                 "packaging/host/firewall/amastan-host-firewall.sh"])  # fmt: skip
def test_an_executable_regains_its_exec_bit(trees: tuple[Path, Path], rel: str) -> None:
    fresh, updated = trees
    assert _mode(fresh / rel) & 0o111 == 0o111, oct(_mode(fresh / rel))
    assert _mode(updated / rel) == _mode(fresh / rel), oct(_mode(updated / rel))


@pytest.mark.parametrize("who", sorted(NONROOT_READS))
def test_each_non_root_reader_can_read_the_files_it_needs(ucp: ModuleType, trees: tuple[Path, Path], who: str) -> None:
    """The reader is neither the owner (root) nor in its group: the other bits decide, on the file
    and on every directory above it."""
    _, updated = trees
    service, needed = NONROOT_READS[who]
    d = ucp.derive(ROOT)
    assert d.users.get(service, "root") != "root", f"{service} is not a non-root reader any more"
    mounted = sorted(p for p, r in d.reads.items() if service in r.services and p in set(_listed()))
    assert needed in mounted, f"{needed} is not a listed file {service} reads: {mounted}"
    for rel in mounted:
        assert _mode(updated / rel) & 0o004, f"{who} cannot read {rel} ({oct(_mode(updated / rel))})"
        for parent in Path(rel).parents:
            if str(parent) != ".":
                assert _mode(updated / parent) & 0o005 == 0o005, f"{who} cannot enter {parent} ({oct(_mode(updated / parent))})"


def test_a_mode_an_image_script_sets_is_read_from_that_script(ucp: ModuleType) -> None:
    modes, problems = ucp.fresh_modes(ROOT, [
        "packaging/host/firewall/amastan-host-firewall.sh",  # 01-install: chmod 0755 "$FW_SCRIPT"
        "scripts/productization/disk-encryption/first-boot-enrol.sh",  # disk-encryption.files: 755
        "scripts/productization/amastan-test-env.sh",  # disk-encryption.files: 644
        "config/haproxy.cfg",  # no image script: the archive mode of git's 100644
    ])  # fmt: skip
    assert not problems, problems
    assert modes["packaging/host/firewall/amastan-host-firewall.sh"] == 0o755
    assert modes["scripts/productization/disk-encryption/first-boot-enrol.sh"] == 0o755
    assert modes["scripts/productization/amastan-test-env.sh"] == 0o644
    umask = ucp.archive_umask(ROOT)
    assert modes["config/haproxy.cfg"] == 0o666 & ~umask
    assert modes["scripts/productization/disk-encryption/"] == 0o755  # install -d -m 0755 "$(dirname "$dest")"


def test_the_manifest_carries_the_image_mode_of_every_installed_path(ucp: ModuleType, tmp_path: Path) -> None:
    bundle = _build(ROOT, tmp_path, "community", _head())
    man = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    paths = list(man["config_paths"]) + (["config/my_wasm_filter.wasm"] if man.get("wasm") else [])
    want, problems = ucp.fresh_modes(ROOT, paths)
    assert not problems, problems
    assert man["config_modes"] == {k: f"{v:04o}" for k, v in want.items()}
    for rel in paths:
        assert rel in man["config_modes"], rel
        for parent in Path(rel).parents:
            if str(parent) != ".":
                assert f"{parent}/" in man["config_modes"], f"no mode for the directory {parent}/"


def _throwaway(tmp_path: Path) -> Path:
    """The round-1 throw-away repo (this tree's shipped files, a base, then the four RED_CASE files
    touched and listed), rebuilt here so a case can change and commit."""
    ucp = _module()
    repo = tmp_path / "repo"
    extra = (".gitattributes", "scripts/release/build-update-bundle.sh", "scripts/release/update_config_paths.py",
             "scripts/release/emit-release-sbom.py", "scripts/release/sign-release-blob.sh")  # fmt: skip
    for rel in sorted(ucp.shipped_files(ROOT) | set(extra)):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, repo / rel)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base release")
    base = _git(repo, "rev-parse", "HEAD").strip()
    for rel in RED_CASE.values():
        with open(repo / rel, "a", encoding="utf-8") as f:
            f.write("\n")
    (repo / "scripts/release/update-base-ref").write_text(base + "\n", encoding="utf-8")
    _set_list(repo, "UPDATE_CONFIG_PATHS", sorted(RED_CASE.values()))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "w9")
    return repo


@pytest.fixture(scope="module")
def throwaway_r2(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _throwaway(tmp_path_factory.mktemp("w9-7-r2-repo"))


@pytest.fixture()
def scratch(throwaway_r2: Path, tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(throwaway_r2, dest, symlinks=True)
    return dest


def test_the_throwaway_builds_with_its_modes(scratch: Path) -> None:
    proc = _guard(scratch)
    assert proc.returncode == 0 and "GUARD_OK" in proc.stdout, proc.stderr[-3000:]


def test_a_mode_that_cannot_be_placed_stops_the_build(scratch: Path) -> None:
    """An image script sets a mode the derivation cannot resolve on a listed path: no guess."""
    rel = RED_CASE["compose"]
    script = scratch / "packaging/image/scripts/01-install-amastan-host.sh"
    script.write_text(script.read_text(encoding="utf-8").rstrip("\n") + f'\nchmod "$SOME_MODE" "$REPO_OPT/{rel}"\n', encoding="utf-8")
    _git(scratch, "commit", "-qam", "an unplaceable mode")
    proc = _guard(scratch)
    assert proc.returncode != 0 and f"update_config_path_mode_unplaced:{rel} " in proc.stderr, proc.stderr[-3000:]


def test_an_archive_umask_the_derivation_cannot_know_stops_the_build(scratch: Path) -> None:
    _git(scratch, "config", "tar.umask", "user")  # git archive would take the build host's umask
    proc = _guard(scratch)
    assert proc.returncode != 0 and "update_config_path_mode_unplaced:" in proc.stderr, proc.stderr[-3000:]


# ---------- Q-UNITS ----------


def _refresh_table() -> dict[str, set[tuple[str, int]]]:
    out: dict[str, set[tuple[str, int]]] = {}
    for src, dst, mode in re.findall(r'\{"([^"]+)", "([^"]+)", 0o([0-7]{3})\}', REFRESH_GO.read_text(encoding="utf-8")):
        out.setdefault(src, set()).add((dst, int(mode, 8)))
    return out


@pytest.mark.parametrize("src", sorted(RULING_UNITS))
def test_the_refresh_installs_the_shipped_unit_where_the_image_does(ucp: ModuleType, src: str) -> None:
    assert (src_dst := (RULING_UNITS[src], 0o644)) in _refresh_table().get(src, set()), (src, src_dst)
    assert RULING_UNITS[src] in ucp.host_installs(ROOT).get(src, set()), f"01-install does not put {src} at {RULING_UNITS[src]}"
    assert src in _listed(), f"{src} is not shipped"


def test_the_refresh_reloads_and_restarts_nothing_new() -> None:
    body = re.search(r"(?ms)^func liveRefreshHostUnits\(\) error \{\n(.*?)^\}", REFRESH_GO.read_text(encoding="utf-8"))
    assert body
    restarts = re.findall(r'"(?:try-restart|restart|start|reload-or-restart|enable)",\s*"([^"]+)"', body.group(1))
    assert restarts == ["amastan-host-firewall.service"], restarts
    assert '"daemon-reload"' in body.group(1)


def test_every_units_file_the_image_installs_on_the_host_is_refreshed_or_not_needed(ucp: ModuleType) -> None:
    problems = ucp.units_coverage(ROOT)
    assert not problems, problems
    d = ucp.derive(ROOT)
    host = ucp.host_installs(ROOT)
    refreshed = set(_refresh_table())
    units_files = {p for p, r in d.reads.items() if "units" in r.classes and p in host}
    assert units_files, "no units-class file the image installs on the host"
    for src in sorted(units_files):
        assert src in refreshed or src in ucp.REFRESH_NOT_NEEDED, f"{src}: installed at {sorted(host[src])} by the image, not refreshed, not named"
    for src, why in ucp.REFRESH_NOT_NEEDED.items():
        assert src not in refreshed and why.strip(), (src, why)


def test_a_not_needed_host_file_touched_since_the_base_stops_the_build(ucp: ModuleType, scratch: Path) -> None:
    src = next(s for s, why in sorted(ucp.REFRESH_NOT_NEEDED.items()) if why.startswith("unchanged"))
    with open(scratch / src, "a", encoding="utf-8") as f:
        f.write("\n# touched\n")
    _git(scratch, "commit", "-qam", "touch a not-needed host file")
    proc = _guard(scratch)
    assert proc.returncode != 0 and f"update_host_file_not_needed_changed:{src} " in proc.stderr, proc.stderr[-3000:]


def test_the_update_result_lists_the_changed_units() -> None:
    """Pinned on the source; the behaviour is appliance-cli/internal/update/w9_7_units_result_test.go."""
    apply = (ROOT / "appliance-cli/internal/update/apply.go").read_text(encoding="utf-8")
    assert re.search(r'"units_changed"', apply), "the update's result does not list the changed units"
    assert "next_start_or_reboot" in apply, "the result does not say when a changed unit applies"


# ---------- Q-LITE ----------


def test_lite_is_refused_while_the_frozen_list_misses_a_file(ucp: ModuleType, scratch: Path) -> None:
    """In the throw-away repo the Lite compose reaches two touched files the frozen list lacks."""
    lite = set(_list((scratch / "scripts/release/build-update-bundle.sh").read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS_LITE"))
    missing = sorted(set(RED_CASE.values()) - lite)
    assert missing == sorted([RED_CASE["compose"], RED_CASE["prepare"]]), missing
    assert ucp.lite_missing(scratch, [ucp.pinned_base(scratch)]) == missing
    proc = _guard(scratch, "lite")
    assert proc.returncode != 0 and "lite_frozen_incomplete:" in proc.stderr, proc.stderr[-3000:]
    for rel in missing:
        assert rel in proc.stderr, f"the refusal does not name {rel}: {proc.stderr[-2000:]}"


def test_lite_builds_once_the_frozen_list_misses_nothing(scratch: Path) -> None:
    """Fail closed, not fail always: the refusal is about the missing files."""
    lite = _list((scratch / "scripts/release/build-update-bundle.sh").read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS_LITE")
    _set_list(scratch, "UPDATE_CONFIG_PATHS_LITE", sorted({*lite, RED_CASE["compose"], RED_CASE["prepare"]}))
    _git(scratch, "commit", "-qam", "lite carries them")
    proc = _guard(scratch, "lite")
    assert proc.returncode == 0 and "GUARD_OK" in proc.stdout, proc.stderr[-3000:]


def test_this_tree_refuses_a_lite_bundle(tmp_path: Path) -> None:
    """On this tree (any checkout: the pinned base resolved, or not, which cannot be checked and is
    refused too), --edition lite stops before anything is copied."""
    export = tmp_path / "export"
    export.mkdir()
    (export / "amastan_fixture_w9-7.tar.zst").write_bytes(b"image-bytes")
    out = tmp_path / "out"
    proc = subprocess.run(["bash", str(BUNDLE), "--export-dir", str(export), "--out", str(out), "--edition", "lite",
                           "--release-version", "9.9.9", "--git-ref", "HEAD", "--base-ref", _head()],
                          cwd=ROOT, capture_output=True, text=True, timeout=300)  # fmt: skip
    assert proc.returncode != 0 and "lite_frozen_incomplete:" in proc.stderr, proc.stderr[-3000:]
    assert not out.exists() or not any(out.iterdir()), "the refused build wrote into --out"
