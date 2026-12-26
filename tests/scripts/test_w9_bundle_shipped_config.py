"""W9 bundle fix (RULINGS (CTO) W9 BUNDLE FIX, 2026-12-25; FINDING UPDATE-BUNDLE-MISSES-SHIPPED-CONFIG).

The update bundle shipped ``scripts/runtime/render-envoy-configs.py`` but not the four
``config/envoy*.yaml.tmpl`` it reads (``config_dir / f"{name}.tmpl"`` over its ``CONFIGS``), so an
updated box's stack start failed to render Envoy. Written before the fix: every test here fails on
caebe76d5.

(a) A bundle built from this tree holds the four templates; on the base release's image tree
    overlaid with the bundle's config files, the renderer the bundle ships renders all four (the
    fixture of test_envoy_config_rendering.py). The base is the tests' own (FINDING
    W9-BUNDLE-TESTS-NEED-PRIVATE-BASE): a throw-away repo of this tree's shipped files whose base
    commit has base-shaped templates (no connect-IP marker), passed with --base-ref; the pinned
    base (scripts/release/update-base-ref) is a private commit a public clone does not have.
(b) The guard watches config/ and scripts/runtime/: a changed image-shipped file there that is
    neither in UPDATE_CONFIG_PATHS nor on NOT_ON_BOX stops the build, named.
(b2) A stale NOT_ON_BOX entry stops the build: its file is gone, or a reader the derivation sees
    now reads it.
(b3) The derivation reaches the four templates from the renderer's CONFIGS (not by hand): a name
    added there is derived, and a renderer that builds the path another way stops the derivation.
(b4) P2 W9-BUNDLE-PATH-BUILD-SUBSTRING: that check reads the renderer's code, not its text: a
    renderer that builds or reads another path while the old lines survive in a comment or a string
    stops the derivation and the build. Written before that fix: those cases fail on 94f84de9d.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from types import ModuleType
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_envoy_config_rendering import FIXTURE_ENV, make_fixture_source  # noqa: E402
from test_w9_7_update_config_derived import RED_CASE, _build, _git, _guard, _list, _set_list, scratch, throwaway, ucp  # noqa: E402, F401

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
RENDERER = "scripts/runtime/render-envoy-configs.py"
TEMPLATES = ("config/envoy.yaml.tmpl", "config/envoy-a.yaml.tmpl", "config/envoy-b.yaml.tmpl", "config/envoy-standard.yaml.tmpl")
# The brief's NOT_ON_BOX entries (from the lead's triage), one per file.
NOT_ON_BOX_WANT = {
    "config/packs/memory-limits.json",
    "config/packs/connection-ceilings.json",
    "config/sku/community-standard.env",
    "config/systemd/amastan-selftest.service",
    "config/oss.env.example",
    "config/pilot.env.example",
    "config/pilot.local-prod-test.env.example",
    "config/my_wasm_filter.wasm",
    "scripts/runtime/bootstrap_appliance_tls.py",
    "scripts/runtime/bootstrap-policy-lists.sh",
    "scripts/runtime/install-amastan-selftest-systemd.sh",
    "scripts/runtime/reload-envoy-listeners.sh",
}
GOBLIN_IMAGE = "config/goblin/IMAGE"  # shipped since W9 Goblin pins (round 2)


def _load(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _not_on_box(mod: ModuleType) -> dict[str, str]:
    return getattr(mod, "NOT_ON_BOX", {})


def _commit(repo: Path, msg: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", msg)


# ---------- (a) the bundle ships the templates, and the shipped renderer renders on a base box ----------


CONNECT_IP_MARKER = "# __AMASTAN_CONNECT_IP_TO_BUMP__"
BASE_SHAPED = "# w9 test base: this template as a base release shipped it (no connect-IP marker)\n"


def _base_shaped(text: str) -> str:
    """A template as the base release had it: without the connect-IP marker line the renderer of this
    tree needs in a template with the TLS bump (one header line also marks every template touched)."""
    return BASE_SHAPED + "".join(ln for ln in text.splitlines(keepends=True) if ln.strip() != CONNECT_IP_MARKER)


@pytest.fixture(scope="module")
def own_base(ucp: ModuleType, tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:  # noqa: F811
    """(repo, base): a throw-away repo of this tree's shipped files (and the bundle builder), whose base
    commit has the four templates base-shaped and whose next commit is this tree. It has no
    scripts/release/update-base-ref: every use passes the base explicitly, and nothing resolves the
    pinned base (a private commit; FINDING W9-BUNDLE-TESTS-NEED-PRIVATE-BASE)."""
    repo = tmp_path_factory.mktemp("w9-bundle-base") / "repo"
    extra = (
        ".gitattributes",
        "scripts/release/build-update-bundle.sh",
        "scripts/release/update_config_paths.py",
        "scripts/release/emit-release-sbom.py",
        "scripts/release/sign-release-blob.sh",
    )
    copied = sorted(ucp.shipped_files(ROOT) | set(extra))
    for rel in copied:
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, repo / rel)
    (repo / "scripts/release/update-base-ref").unlink(missing_ok=True)
    for t in TEMPLATES:
        (repo / t).write_text(_base_shaped((ROOT / t).read_text(encoding="utf-8")), encoding="utf-8")
    assert CONNECT_IP_MARKER in (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8"), "the marker moved: the base is not base-shaped"
    _git(repo, "init", "-q")
    # Every copied file is tracked here, as in this repo (some by force: config/goblin/.gitignore
    # ignores everything but itself, and this repo tracks config/goblin/IMAGE).
    (repo.parent / "copied.lst").write_text("\0".join(copied) + "\0", encoding="utf-8")
    _git(repo, "add", "-f", "--pathspec-from-file", str(repo.parent / "copied.lst"), "--pathspec-file-nul")
    _commit(repo, "base release")
    base = _git(repo, "rev-parse", "HEAD").strip()
    for t in TEMPLATES:
        shutil.copy2(ROOT / t, repo / t)
    _commit(repo, "the release line")
    return repo, base


def _tree_at(repo: Path, ref: str, dest: Path) -> None:
    """The tree of ref in repo (the files the image installed on a box of that release)."""
    tar = dest.parent / f"{dest.name}.tar"
    subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", "-o", str(tar), ref], check=True, capture_output=True, timeout=600)
    dest.mkdir()
    with tarfile.open(tar) as tf:
        tf.extractall(dest, filter="data")


@pytest.fixture(scope="module")
def bundle(own_base: tuple[Path, str], tmp_path_factory: pytest.TempPathFactory) -> Path:
    """This tree's Community bundle against the tests' own base (--base-ref)."""
    repo, base = own_base
    return _build(repo, tmp_path_factory.mktemp("w9-bundle-shipped"), "community", base)


def test_the_bundle_holds_the_four_envoy_templates(bundle: Path) -> None:
    man = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    missing = [t for t in TEMPLATES if t not in man["config_paths"]]
    assert not missing, f"the update does not ship {missing}; it ships the renderer that reads them: {RENDERER in man['config_paths']}"
    for t in TEMPLATES:
        assert (bundle / "config" / t).read_bytes() == (ROOT / t).read_bytes(), t
        assert f"config/{t}" in man["members"], f"{t} is not a signed member"
        assert t in man["config_modes"], f"{t} has no image mode"


def test_the_shipped_renderer_renders_all_four_on_a_base_box(own_base: tuple[Path, str], bundle: Path, tmp_path: Path) -> None:
    repo, base = own_base
    box = tmp_path / "box"
    _tree_at(repo, base, box)
    assert CONNECT_IP_MARKER not in (box / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8"), "the base box is not base-shaped"
    man = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    assert RENDERER in man["config_paths"], "the bundle no longer ships the renderer: this case is stale"
    for rel in man["config_paths"]:
        (box / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bundle / "config" / rel, box / rel)
    make_fixture_source(box)
    (box / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
    renderer = _load(box / RENDERER, "render_envoy_configs_w9_bundle_box")
    with mock.patch.dict(os.environ, {}, clear=True):
        outputs = renderer.render(box, resolv_conf=box / "absent", host_addresses=[], docker_gateway_addresses=[],
                                  docker_subnets=("unavailable", [], "test: no Docker query"))  # fmt: skip
    assert sorted(p.name for p in outputs) == sorted(renderer.CONFIGS)
    for p in outputs:
        text = p.read_text(encoding="utf-8")
        assert text.strip() and renderer.PLACEHOLDER not in text, f"{p.name}: empty, or the Wasm config placeholder is left"


# ---------- (b) the guard watches config/ and scripts/runtime/ ----------


def _unread(ucp: ModuleType, prefix: str) -> str:  # noqa: F811
    """An image-shipped, product-owned text file under prefix the box does not read and NOT_ON_BOX
    does not name (the first, sorted)."""
    d = ucp.derive(ROOT)
    for rel in sorted(ucp.shipped_files(ROOT)):
        if not rel.startswith(prefix) or rel.startswith("config/ai-guard/") or rel in TEMPLATES:
            continue
        if rel in d.reads or rel in _not_on_box(ucp) or ucp.classify(rel)[0] != "product":
            continue
        try:
            (ROOT / rel).read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        return rel
    pytest.fail(f"no unread shipped text file under {prefix}: pick the case by hand")


def test_a_changed_unaccounted_config_or_runtime_file_stops_the_build(ucp: ModuleType, scratch: Path) -> None:  # noqa: F811
    cases = [_unread(ucp, "config/"), _unread(ucp, "scripts/runtime/")]
    named = "config/oss.env.example"  # on NOT_ON_BOX: changed, unlisted, not named missing
    for rel in [*cases, named]:
        with open(scratch / rel, "a", encoding="utf-8") as f:
            f.write("\n")
    _commit(scratch, "touch unaccounted files")
    proc = _guard(scratch)
    assert proc.returncode != 0, f"the build went on with {cases} changed, unlisted and not on NOT_ON_BOX"
    for rel in cases:
        assert f"update_config_path_missing:{rel} " in proc.stderr, proc.stderr[-3000:]
    assert f"update_config_path_missing:{named} " not in proc.stderr, f"{named} is on NOT_ON_BOX: {proc.stderr[-2000:]}"
    assert named in _not_on_box(ucp), f"{named} is not on NOT_ON_BOX"


def test_not_on_box_names_each_file_once_with_its_reader_evidence(ucp: ModuleType) -> None:  # noqa: F811
    nob = _not_on_box(ucp)
    assert set(nob) == NOT_ON_BOX_WANT, f"extra {sorted(set(nob) - NOT_ON_BOX_WANT)}, missing {sorted(NOT_ON_BOX_WANT - set(nob))}"
    listed = _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS")
    for rel, why in nob.items():
        cites = re.findall(r"([A-Za-z0-9_./-]+\.[A-Za-z0-9_]+|Makefile):(\d+)(?:-(\d+))?", why)
        assert cites, f"{rel}: its reason cites no file:line ({why})"
        for path, first, last in cites:
            target = ROOT / path
            assert target.is_file(), f"{rel}: cites {path}, which is not a file"
            n = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
            assert int(last or first) <= n, f"{rel}: cites {path}:{last or first}, past its end ({n} lines)"
        assert rel not in listed, f"{rel} is on NOT_ON_BOX and in UPDATE_CONFIG_PATHS"
    # W9 Goblin pins (round 2, RULING (CTO) Q-R2-ASSERT (b)): IMAGE ships now, and stays off NOT_ON_BOX.
    assert GOBLIN_IMAGE not in nob and GOBLIN_IMAGE in listed, f"{GOBLIN_IMAGE}: listed {GOBLIN_IMAGE in listed}, on NOT_ON_BOX {GOBLIN_IMAGE in nob}"
    assert ucp.not_on_box_problems(ROOT, listed) == []


# ---------- (b2) a stale NOT_ON_BOX entry stops the build ----------


def test_a_not_on_box_entry_whose_file_is_gone_stops_the_build(scratch: Path) -> None:
    derive = scratch / "scripts/release/update_config_paths.py"
    gone = "config/w9-no-such-file.example"
    text = derive.read_text(encoding="utf-8")
    new, n = re.subn(r"(?m)^(NOT_ON_BOX: dict\[str, str\] = \{\n)", lambda m: m.group(1) + f'    "{gone}": "test: gone",\n', text, count=1)
    assert n == 1, "update_config_paths.py has no NOT_ON_BOX block"
    derive.write_text(new, encoding="utf-8")
    _commit(scratch, "a stale entry")
    proc = _guard(scratch)
    assert proc.returncode != 0 and f"update_config_path_not_on_box_stale:{gone} " in proc.stderr, proc.stderr[-3000:]


def test_a_not_on_box_entry_a_shipped_reader_now_reads_stops_the_build(ucp: ModuleType, scratch: Path) -> None:  # noqa: F811
    rel = "config/pilot.env.example"
    reader = "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    with open(scratch / reader, "a", encoding="utf-8") as f:
        f.write(f'\nw9_bundle_reads() {{ cat "$ROOT/{rel}" >/dev/null; }}\n')
    _set_list(scratch, "UPDATE_CONFIG_PATHS", sorted({*RED_CASE.values(), reader}))
    _commit(scratch, "a shipped reader reads a NOT_ON_BOX file")
    assert rel in ucp.derive(scratch).reads, f"the derivation does not see {reader} read {rel}"
    proc = _guard(scratch)
    assert proc.returncode != 0 and f"update_config_path_not_on_box_stale:{rel} " in proc.stderr, proc.stderr[-3000:]


# ---------- (b3) the templates are derived from the renderer's CONFIGS ----------


def test_the_derivation_reaches_the_templates_through_the_renderers_configs(ucp: ModuleType, own_base: tuple[Path, str]) -> None:  # noqa: F811
    renderer = _load(ROOT / RENDERER, "render_envoy_configs_w9_bundle")
    want = {f"config/{n}.tmpl" for n in renderer.CONFIGS}
    assert want == set(TEMPLATES), f"the renderer's CONFIGS changed: {sorted(want)}"
    d = ucp.derive(ROOT)
    for t in sorted(want):
        assert t in d.reads, f"the derivation does not see that the box reads {t}"
        assert d.reads[t].via == f"{RENDERER} (CONFIGS)", f"{t}: reached through {d.reads[t].via}, not the renderer's CONFIGS"
    repo, base = own_base  # the templates changed since this base (as since a real one)
    derived = ucp.derived_list(repo, base)
    listed = _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS")
    for t in sorted(want):
        assert t in derived and t in listed, f"{t}: derived {t in derived}, listed {t in listed}"


def test_a_name_added_to_configs_is_derived(ucp: ModuleType, scratch: Path) -> None:  # noqa: F811
    path = scratch / RENDERER
    text = path.read_text(encoding="utf-8")
    new, n = re.subn(r'(?m)^(CONFIGS = \()"envoy\.yaml",', r'\1"envoy.yaml", "envoy-w9.yaml",', text, count=1)
    assert n == 1, "the renderer's CONFIGS line moved"
    path.write_text(new, encoding="utf-8")
    shutil.copy2(scratch / "config/envoy.yaml.tmpl", scratch / "config/envoy-w9.yaml.tmpl")
    with open(scratch / "packaging/image/amastan-source-paths.txt", "a", encoding="utf-8") as f:
        f.write("config/envoy-w9.yaml.tmpl\n")  # the image ships it (the allowlist names each template)
    _commit(scratch, "a fifth template")
    d = ucp.derive(scratch)
    assert "config/envoy-w9.yaml.tmpl" in d.reads, "a template the renderer's CONFIGS names is not derived"
    assert "config/envoy-w9.yaml.tmpl" in ucp.derived_list(scratch), "a new, touched template is not in the derived list"


def test_a_renderer_that_builds_the_path_another_way_stops_the_derivation(ucp: ModuleType, scratch: Path) -> None:  # noqa: F811
    path = scratch / RENDERER
    text = path.read_text(encoding="utf-8")
    assert 'config_dir / f"{name}.tmpl"' in text, "the renderer's template path moved"
    path.write_text(text.replace('config_dir / f"{name}.tmpl"', 'config_dir / (name + ".tmpl")'), encoding="utf-8")
    with pytest.raises(SystemExit, match="render-envoy-configs.py"):
        ucp.derive(scratch)


# ---------- (b4) the path build is checked in the code, not as text (P2 W9-BUNDLE-PATH-BUILD-SUBSTRING) ----------

LOOP_PATH = '        template_path = config_dir / f"{name}.tmpl"\n'
DIR_BIND = '    config_dir = root / "config"\n'
# Each renderer builds or reads another path, while the old lines survive in a comment or a string:
# a check that matched the text would still derive the four templates (fail open).
FAIL_OPEN_RENDERERS = {
    "loop path changed, old one in a comment": (
        LOOP_PATH,
        '        template_path = config_dir / "templates" / f"{name}.tmpl"  # config_dir / f"{name}.tmpl"\n',
    ),
    "config_dir rebound, old binding in a comment": (
        DIR_BIND,
        '    # config_dir = root / "config"\n    config_dir = root / "etc" / "envoy"\n',
    ),
    "loop reads another file, old path kept unused": (
        '            template = template_path.read_text(encoding="utf-8")\n',
        '            template = (config_dir / "other" / f"{name}.tmpl").read_text(encoding="utf-8")\n',
    ),
    "old lines only in a string": (
        LOOP_PATH,
        '        _old = \'config_dir / f"{name}.tmpl" for name in CONFIGS: config_dir = root / "config"\'\n'
        '        template_path = Path("/etc/envoy") / f"{name}.tmpl"\n',
    ),
}


@pytest.mark.parametrize("case", sorted(FAIL_OPEN_RENDERERS))
def test_a_renderer_that_keeps_the_old_build_only_as_text_stops_the_derivation(ucp: ModuleType, scratch: Path, case: str) -> None:  # noqa: F811
    old, new = FAIL_OPEN_RENDERERS[case]
    path = scratch / RENDERER
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"the renderer's line moved: {old!r}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    _set_list(scratch, "UPDATE_CONFIG_PATHS", sorted({*RED_CASE.values(), RENDERER}))  # listed: only the derivation can stop it
    _commit(scratch, f"a renderer: {case}")
    with pytest.raises(SystemExit, match="render-envoy-configs.py"):
        ucp.derive(scratch)
    proc = _guard(scratch)
    assert proc.returncode != 0 and "read its templates again" in proc.stderr, f"the build went on ({case}): {proc.stderr[-2000:]}"


def test_the_renderer_of_this_tree_passes_the_code_check(ucp: ModuleType) -> None:  # noqa: F811
    assert sorted(ucp.envoy_templates(ROOT)) == sorted(TEMPLATES)
