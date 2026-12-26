"""W9 Goblin pins (RULING (CTO) Q-GOBLIN-BRIDGE (B), FINDING UPDATE-GOBLIN-PINS-KEPT P1), the bundle side.

The update ships config/goblin/IMAGE (the Goblin image pins), derived and not hand-added: it is
carved out of the ``config/goblin/**`` box-local rule (Goblin's hop token, CA and appliance.env
stay box-local), the updater reads it from the bundle (appliance-cli/internal/update), and the
derivation's runners class sees that read. The guard stops a build where IMAGE changed and is not
shipped. The Go side (release.env gets the pins; a bundle without them is refused) is
appliance-cli/internal/update/w9_goblin_pins_test.go.

The base is the tests' own (as in test_w9_bundle_shipped_config.py, FINDING
W9-BUNDLE-TESTS-NEED-PRIVATE-BASE): a throw-away repo of this tree's shipped files whose base commit
has older Goblin pins, passed with --base-ref; nothing resolves the pinned base (a private commit).
Written before the fix: each test here fails on its parent.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_w9_7_update_config_derived import GUARD_CALL, REPO_ROOT_LINE, _build, _git, _list, _set_list, ucp  # noqa: E402, F401

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
IMAGE = "config/goblin/IMAGE"
STILL_BOX_LOCAL = ("config/goblin/hop-token", "config/goblin/hop-ca.crt", "config/goblin/appliance.env", "config/goblin/ca.crt")
OLD_COMMIT = "0" * 40


def _old_pins(text: str) -> str:
    """config/goblin/IMAGE as an older release had it: every pin moved to another Goblin build."""
    text = re.sub(r"(?m)^GOBLIN_VENDORED_COMMIT=[0-9a-f]{40}$", f"GOBLIN_VENDORED_COMMIT={OLD_COMMIT}", text)
    new = re.sub(r"(?m)^(GOBLIN_(?:CONTROL|RUNNER)_IMAGE=goblin-(?:control|runner)):\S+$", r"\1:0000000", text)
    assert new != text and OLD_COMMIT in new, f"{IMAGE} has no pins in the form the base needs"
    return new


@pytest.fixture(scope="module")
def own_base(ucp: ModuleType, tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:  # noqa: F811
    """(repo, base): this tree's shipped files (and the bundle builder) in a throw-away repo; its base
    commit has older Goblin pins, its next commit this tree's. No scripts/release/update-base-ref:
    every use passes the base. config/goblin/.gitignore ignores everything but itself, so the files
    this tree tracks under config/goblin/ are added by force (as in this repo)."""
    repo = tmp_path_factory.mktemp("w9-goblin-pins") / "repo"
    extra = (
        ".gitattributes",
        "scripts/release/build-update-bundle.sh",
        "scripts/release/update_config_paths.py",
        "scripts/release/emit-release-sbom.py",
        "scripts/release/sign-release-blob.sh",
    )
    shipped = sorted(ucp.shipped_files(ROOT) | set(extra))
    assert IMAGE in shipped, f"the image does not ship {IMAGE}"
    for rel in shipped:
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, repo / rel)
    (repo / "scripts/release/update-base-ref").unlink(missing_ok=True)
    (repo / IMAGE).write_text(_old_pins((ROOT / IMAGE).read_text(encoding="utf-8")), encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    (repo.parent / "shipped.lst").write_text("\0".join(shipped) + "\0", encoding="utf-8")
    _git(repo, "add", "-f", "--pathspec-from-file", str(repo.parent / "shipped.lst"), "--pathspec-file-nul")
    _git(repo, "commit", "-qm", "base release")
    base = _git(repo, "rev-parse", "HEAD").strip()
    shutil.copy2(ROOT / IMAGE, repo / IMAGE)
    _git(repo, "commit", "-qam", "the Goblin pins move")
    assert IMAGE in _git(repo, "diff", "--name-only", base, "HEAD").split(), f"{IMAGE} did not change since the base"
    return repo, base


def _guard_at(repo: Path, base: str) -> subprocess.CompletedProcess[str]:
    """The real script up to its guard call, on repo, against base (--base-ref); nothing is copied or signed."""
    text = (repo / "scripts/release/build-update-bundle.sh").read_text(encoding="utf-8")
    assert REPO_ROOT_LINE in text and text.count(GUARD_CALL) == 1, "build-update-bundle.sh: REPO_ROOT line or guard call moved"
    guard_only = text.replace(REPO_ROOT_LINE, f"REPO_ROOT={str(repo)!r}", 1).split(GUARD_CALL)[0] + GUARD_CALL + "echo GUARD_OK\n"
    args = ["--export-dir", str(repo), "--out", str(repo), "--edition", "community", "--release-version", "9.9.9", "--base-ref", base]
    return subprocess.run(["bash", "-s", "--", *args], input=guard_only, cwd=repo, capture_output=True, text=True, timeout=300)


def test_image_is_product_owned_and_the_rest_of_config_goblin_stays_box_local(ucp: ModuleType) -> None:  # noqa: F811
    cls, rule, why = ucp.classify(IMAGE)
    assert cls == "product", f"{IMAGE} is {cls} by {rule!r} ({why}): the update must ship it"
    for rel in STILL_BOX_LOCAL:
        assert ucp.box_local(rel), f"{rel} is no longer box-local"
    assert IMAGE not in getattr(ucp, "NOT_ON_BOX", {}), f"{IMAGE} is read on the box (release.env): it is not NOT_ON_BOX"


def test_the_derivation_ships_image_through_the_updaters_read(ucp: ModuleType, own_base: tuple[Path, str]) -> None:  # noqa: F811
    d = ucp.derive(ROOT)
    assert IMAGE in d.reads, f"the derivation does not see a reader of {IMAGE}"
    via = d.reads[IMAGE].classes.get("runners", "")
    assert via.startswith("appliance-cli/internal/update/"), f"{IMAGE}: the runners class reaches it through {via!r}, not the updater that reads it"
    repo, base = own_base  # the pins changed since this base (as since a real one)
    assert IMAGE in ucp.derived_list(repo, base), f"{IMAGE} changed since the base and is not derived"
    assert IMAGE in _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS"), f"UPDATE_CONFIG_PATHS does not ship {IMAGE}"
    assert IMAGE not in _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS_LITE"), "the Lite list is frozen"


def test_a_bundle_built_from_this_tree_ships_image(own_base: tuple[Path, str], tmp_path: Path) -> None:
    repo, base = own_base
    bundle = _build(repo, tmp_path, "community", base)
    man = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    assert IMAGE in man["config_paths"], f"the update does not ship {IMAGE}: {man['config_paths']}"
    assert (bundle / "config" / IMAGE).read_bytes() == (ROOT / IMAGE).read_bytes()
    assert f"config/{IMAGE}" in man["members"], f"{IMAGE} is not a signed member"
    assert IMAGE in man["config_modes"] and "config/goblin/" in man["config_modes"], f"{IMAGE} or its directory has no image mode"


def test_the_guard_stops_when_image_changes_and_is_not_shipped(own_base: tuple[Path, str], tmp_path: Path) -> None:
    src, base = own_base
    repo = tmp_path / "repo"
    shutil.copytree(src, repo, symlinks=True)
    script = repo / "scripts/release/build-update-bundle.sh"
    _set_list(repo, "UPDATE_CONFIG_PATHS", [p for p in _list(script.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS") if p != IMAGE])
    _git(repo, "commit", "-qam", "the list forgets the Goblin pins")
    proc = _guard_at(repo, base)
    assert proc.returncode != 0, f"the build went on with {IMAGE} changed and not shipped: {proc.stderr[-2000:]}"
    assert f"update_config_path_underived:{IMAGE} " in proc.stderr or f"update_config_path_missing:{IMAGE} " in proc.stderr, proc.stderr[-3000:]
    assert f"update_box_local_changed:{IMAGE}" not in proc.stderr, f"{IMAGE} is still treated as box-local"
    # The same tree with IMAGE listed passes the guard (the case is the missing entry, nothing else).
    _set_list(repo, "UPDATE_CONFIG_PATHS", _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS"))
    _git(repo, "commit", "-qam", "the list ships the Goblin pins")
    proc = _guard_at(repo, base)
    assert proc.returncode == 0 and "GUARD_OK" in proc.stdout, proc.stderr[-3000:]
