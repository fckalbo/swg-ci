"""W9 item 7 (RULING (CTO) Q-ITEM7, a cut blocker): the update list is derived, and no W9 read is missing.

A box updated to r1.1.0 must not run W9 features without the files they read from /opt/amastan.
Acceptance (CTO):

(a) The list is derived, not kept by hand: ``scripts/release/update_config_paths.py`` derives it
    from what the box reads from its install root, in four classes (compose mounts, the stack
    start and its ``prep_*`` readers, the host units the refresh and the image install, the files
    the Go programs run), keeps the product-owned files the release line touched since the base,
    and ``build-update-bundle.sh`` carries exactly that (its guard stops a build that does not).
(b) A test fails when a file a W9 feature reads is missing from the bundle: one case per class,
    on a throw-away git repo made of this tree's shipped files (no base release history needed),
    the real script with that file removed from its list stops with the file named.

Box-local files (secrets/, the stack .env, config/sku/active.env, certs/, operator state) are never
in a bundle: refused in either list, and absent from a built bundle even when the tree holds them.
Lite is frozen (CTO lock): a Lite update ships the list every edition shipped before item 7.

That this tree's list equals the derivation against the pinned base
(``scripts/release/update-base-ref``) is checked by the real guard on this tree, in
``test_w9_5_update_config_paths.py::test_the_bundle_guard_passes_on_this_tree`` (the guard runs the
exact check when the base is the pinned one).
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
DERIVE = ROOT / "scripts/release/update_config_paths.py"
REPO_ROOT_LINE = 'REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"'
GUARD_CALL = "\nupdate_config_paths_guard\n"

# A W9 read per class: (path, what reads it). Each must be reached by the derivation in that class,
# be product-owned and be in UPDATE_CONFIG_PATHS.
W9_READS: dict[str, tuple[tuple[str, str], ...]] = {
    "compose": (
        ("scripts/identity/keycloak_configure_ai_swg.py", "W9-4: keycloak-init runs it from the install root"),
        ("sidecar/app/identity/broker_host.py", "W9-4: compose/modules/keycloak-broker.yml mounts it into keycloak-init"),
        ("monitoring/alertmanager/alertmanager.pagerduty.yml.tpl", "W9-5: compose/modules/alertmanager-pagerduty.yml mounts it"),
        ("compose/modules/keycloak-broker.yml", "W9-4: lib-modules.sh appends it"),
        ("compose/modules/own-monitoring-env.yml", "W9-6: lib-modules.sh appends it"),
        ("compose/overlays/mgmt-egress.yml", "W9-1e: the stack start adds it"),
        ("docker-compose.yml", "W9-1 / W9-2: the siem-exporter and metrics-push services"),
    ),
    "prepare": (
        ("config/packs/gateway-reserve.json", "W9-1e: the siem-exporter's 192 MiB, read at every stack start"),
        ("scripts/goblin/pack_memory_budget.py", "W9-1e: the reserve's reader (prep_goblin_gateway_reserve imports it)"),
        ("scripts/appliance/stack-prepare/lib-stack-prepare.sh", "W9-1 / W9-SEC1: the prepare library"),
        ("scripts/integrations/check_mgmt_egress_subnet.py", "W9-1e: the management egress gate"),
        ("scripts/productization/amastan-test-env.sh", "W9-SEC1: the test-env gate the start sources"),
    ),
    "units": (
        ("packaging/image/files/amastan-selftest.service", "W9-SEC1: the refresh installs it (its root on the command line)"),
        ("packaging/image/files/amastan-host-firewall.service", "W9-1e: the refresh installs it"),
        ("packaging/host/firewall/amastan-wait-online", "W9-SEC1: run in place by the wait-online drop-in"),
        ("packaging/host/firewall/amastan-egress-state-write", "W9-1e: the management egress state writer"),
    ),
    "runners": (
        ("scripts/appliance/resolve_modules.py", "W9-6: amastan-priv own-monitoring runs it from the install root"),
        ("scripts/release/lib-community-compose.sh", "W9-2 / W9-6: amastan-agent builds the compose argv with it"),
        ("scripts/appliance/lib-modules.sh", "W9-5 / W9-6: the module argv"),
    ),
}
# The case removed from the list in the throw-away repo, per class (red proof).
RED_CASE = {
    "compose": "scripts/identity/keycloak_configure_ai_swg.py",
    "prepare": "config/packs/gateway-reserve.json",
    "units": "packaging/image/files/amastan-selftest.service",
    "runners": "scripts/appliance/resolve_modules.py",
}
BOX_LOCAL = (".env", "secrets/sidecar.env", "config/sku/active.env", "certs/ca.crt", "config/goblin/hop-token")
# What every edition shipped before item 7 (45eb457ff): the frozen Lite list (CTO lock).
LITE_FROZEN = (
    "docker-compose.yml docker-compose.appliance-data.yml compose/admin-ui-https.yml compose/archive/docker-compose.ha-data.yml "
    "compose/community/appliance-ai-guard.yml compose/community/appliance-ha-deps.yml compose/community/appliance-mail.yml "
    "compose/community/appliance-scan.yml compose/community/appliance-services.yml compose/layout/lite.yml compose/layout/standard.yml "
    "compose/modules/alertmanager-pagerduty.yml compose/modules/goblin.yml compose/modules/keycloak-broker.yml "
    "compose/modules/own-monitoring-env.yml compose/modules/sidecar-core-deps-standard.yml compose/modules/sidecar-core-deps.yml "
    "compose/modules/sidecar-runtime-env.yml compose/overlays/mgmt-egress.yml compose/packs/community-pack.yml "
    "compose/packs/lite-ml-pin.yml compose/packs/lite-pack.yml monitoring/alertmanager/alertmanager.pagerduty.yml.tpl "
    "scripts/appliance/lib-modules.sh scripts/appliance/lib-runtime-env.sh scripts/appliance/lib-sso-enabled.sh "
    "scripts/appliance/resolve_modules.py scripts/appliance/stack-prepare/appeal-base.py "
    "scripts/appliance/stack-prepare/lib-stack-prepare.sh scripts/appliance/stack-prepare/redis-with-maxmemory.sh "
    "scripts/appliance/stack-prepare/safe-owner.py scripts/appliance/stack-prepare/sidecar-helper.py "
    "scripts/appliance/stack-prepare/tls-bootstrap.py scripts/integrations/check_mgmt_egress_subnet.py "
    "scripts/render-alertmanager-config.sh scripts/release/lib-community-compose.sh scripts/release/lib-verify-preloaded-images.sh "
    "packaging/host/firewall/amastan-host-firewall.sh packaging/host/firewall/amastan-egress-state-write "
    "packaging/host/firewall/amastan-wait-online packaging/host/firewall/amastan-host-firewall-check.service "
    "packaging/host/firewall/amastan-host-firewall-check.timer packaging/host/firewall/docker.service.d-amastan-host-firewall.conf "
    "packaging/host/firewall/amastan-stack.service.d-amastan-host-firewall.conf packaging/image/files/amastan-stack-up "
    "packaging/image/files/amastan-stack.service packaging/image/files/amastan-host-firewall.service "
    "packaging/image/files/amastan-agent.service packaging/image/files/amastan-ca-activated.service "
    "packaging/image/files/amastan-data-disk-boot.service packaging/image/files/amastan-token-renew.service "
    "packaging/image/files/amastan-selftest.service packaging/image/files/amastan-token-renew packaging/image/files/amastan-ca-activated "
    "packaging/image/files/amastan-data-disk-boot packaging/image/files/amastan-data-disk-enrol packaging/image/files/amastan-grow-later "
    "packaging/image/files/amastan-grow-root scripts/productization/amastan-test-env.sh"
).split()


def _module() -> ModuleType:
    assert DERIVE.is_file(), "scripts/release/update_config_paths.py (the derivation of UPDATE_CONFIG_PATHS) is missing"
    spec = importlib.util.spec_from_file_location("update_config_paths_w9_7", DERIVE)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def ucp() -> ModuleType:
    return _module()


@pytest.fixture(scope="module")
def derivation(ucp: ModuleType):  # noqa: ANN201
    return ucp.derive(ROOT)


def _list(text: str, name: str) -> list[str]:
    m = re.search(r"(?ms)^%s=\((.*?)\)" % re.escape(name), text)
    assert m, f"build-update-bundle.sh: no {name}=( ... ) list"
    return m.group(1).split()


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, text=True, timeout=120,
    ).stdout  # fmt: skip


# ---------- (a) the derivation reaches every W9 read, by class ----------


@pytest.mark.parametrize(("cls", "rel", "why"), [(c, r, w) for c, rows in W9_READS.items() for r, w in rows])
def test_the_derivation_reaches_each_w9_read_and_the_list_ships_it(ucp: ModuleType, derivation, cls: str, rel: str, why: str) -> None:  # noqa: ANN001
    assert (ROOT / rel).is_file(), f"{rel} is gone: the case list here is stale"
    read = derivation.reads.get(rel)
    assert read is not None, f"the derivation does not see that the box reads {rel} ({why})"
    assert cls in read.classes, f"{rel} is not reached through {cls} ({why}); reached through {sorted(read.classes)}"
    assert not ucp.box_local(rel), f"{rel} is classified box-local"
    assert rel in _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS"), f"the update does not ship {rel} ({why})"


def test_each_class_starts_where_the_ruling_says(ucp: ModuleType) -> None:
    """The four sources: the stack start (prepare), the refresh and the image install (units), the
    Go programs (runners); compose starts at the compose files those reach."""
    assert ucp.STACK_UP == "packaging/image/files/amastan-stack-up"
    assert ucp.REFRESH_GO == "appliance-cli/cmd/amastan-priv/update_host_units.go"
    assert "packaging/image/scripts/01-install-amastan-host.sh" in ucp.IMAGE_INSTALL
    assert ucp.CLASSES == ("compose", "prepare", "units", "runners")
    for rel in (ucp.STACK_UP, ucp.REFRESH_GO, *ucp.IMAGE_INSTALL):
        assert (ROOT / rel).is_file(), rel


def test_the_list_block_is_generated(ucp: ModuleType) -> None:
    """One path per line, no comment inside, sorted as --write writes it (a hand edit shows)."""
    text = BUNDLE.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^UPDATE_CONFIG_PATHS=\(\n(.*?)^\)", text)
    assert m, "UPDATE_CONFIG_PATHS=( ... ) is not one path per line"
    lines = m.group(1).splitlines()
    assert all(re.fullmatch(r"  [A-Za-z0-9_.@/-]+", ln) for ln in lines), "a comment or two paths on one line"
    paths = [ln.strip() for ln in lines]
    assert paths == sorted(paths) and len(paths) == len(set(paths)), "not in the order --write gives"
    assert "update_config_paths.py --write" in text, "the block does not name its generator"


# ---------- (b) red proof per class, on a throw-away repo of this tree's shipped files ----------


@pytest.fixture(scope="module")
def throwaway(ucp: ModuleType, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """This tree's shipped files, a base commit, then one commit touching each RED_CASE file. The
    pinned base is that base, so the derived list is exactly the RED_CASE files."""
    repo = tmp_path_factory.mktemp("w9-7") / "repo"
    extra = (
        ".gitattributes",
        "scripts/release/build-update-bundle.sh",
        "scripts/release/update_config_paths.py",
        "scripts/release/emit-release-sbom.py",
        "scripts/release/sign-release-blob.sh",
    )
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


def _set_list(repo: Path, name: str, paths: list[str]) -> None:
    script = repo / "scripts/release/build-update-bundle.sh"
    text = script.read_text(encoding="utf-8")
    block = f"{name}=(\n" + "".join(f"  {p}\n" for p in paths) + ")"
    new, n = re.subn(r"(?ms)^%s=\(.*?\)" % re.escape(name), lambda _m: block, text, count=1)
    assert n == 1, f"no {name} block"
    script.write_text(new, encoding="utf-8")


def _guard(repo: Path, edition: str = "community") -> subprocess.CompletedProcess[str]:
    """The real script up to its guard call, on repo; nothing is copied or signed."""
    text = (repo / "scripts/release/build-update-bundle.sh").read_text(encoding="utf-8")
    assert REPO_ROOT_LINE in text and text.count(GUARD_CALL) == 1, "build-update-bundle.sh: REPO_ROOT line or guard call moved"
    guard_only = text.replace(REPO_ROOT_LINE, f"REPO_ROOT={str(repo)!r}", 1).split(GUARD_CALL)[0] + GUARD_CALL + "echo GUARD_OK\n"
    return subprocess.run(
        ["bash", "-s", "--", "--export-dir", str(repo), "--out", str(repo), "--edition", edition, "--release-version", "9.9.9"],
        input=guard_only, cwd=repo, capture_output=True, text=True, timeout=300,
    )  # fmt: skip


@pytest.fixture()
def scratch(throwaway: Path, tmp_path: Path) -> Path:
    """A scratch copy of the throw-away repo (a case edits its list)."""
    dest = tmp_path / "repo"
    shutil.copytree(throwaway, dest, symlinks=True)
    return dest


def test_the_throwaway_derives_exactly_the_red_cases(ucp: ModuleType, throwaway: Path) -> None:
    assert ucp.derived_list(throwaway) == sorted(RED_CASE.values())
    proc = _guard(throwaway)
    assert proc.returncode == 0 and "GUARD_OK" in proc.stdout, proc.stderr[-3000:]


@pytest.mark.parametrize("cls", sorted(RED_CASE))
def test_a_w9_read_missing_from_the_list_stops_the_build(ucp: ModuleType, scratch: Path, cls: str) -> None:
    rel = RED_CASE[cls]
    assert cls in ucp.derive(scratch).reads[rel].classes, f"{rel} is not a {cls} read in the throw-away repo"
    _set_list(scratch, "UPDATE_CONFIG_PATHS", sorted(set(RED_CASE.values()) - {rel}))
    probs = ucp.check(scratch, ucp.listed(scratch), "", exact=True)
    assert any(p.startswith(f"update_config_path_underived:{rel} ") for p in probs), probs
    proc = _guard(scratch)
    assert proc.returncode != 0, f"the build went on without {rel} ({cls})"
    assert f"update_config_path_underived:{rel} " in proc.stderr or f"update_config_path_missing:{rel} " in proc.stderr, proc.stderr[-3000:]


def test_a_hand_added_path_stops_the_build_against_the_pinned_base(scratch: Path) -> None:
    extra = "config/loki/loki-config.yaml"  # read by the box, untouched since the base
    _set_list(scratch, "UPDATE_CONFIG_PATHS", sorted([*RED_CASE.values(), extra]))
    proc = _guard(scratch)
    assert proc.returncode != 0 and f"update_config_path_overlisted:{extra} " in proc.stderr, proc.stderr[-3000:]


# ---------- box-local: never in a bundle ----------


def test_no_list_holds_a_box_local_path(ucp: ModuleType) -> None:
    text = BUNDLE.read_text(encoding="utf-8")
    for name in ("UPDATE_CONFIG_PATHS", "UPDATE_CONFIG_PATHS_LITE"):
        bad = [p for p in _list(text, name) if ucp.box_local(p)]
        assert not bad, f"{name} holds box-local paths: {bad}"


def test_box_local_reads_are_seen_and_never_listed(ucp: ModuleType, derivation) -> None:  # noqa: ANN001
    """The derivation sees the box read them (a mount of config/goblin, config/jwt, config/dynamic)
    and decides never."""
    seen = sorted(p for p in derivation.reads if ucp.box_local(p))
    for prefix in ("config/goblin/", "config/jwt/", "config/dynamic/"):
        assert any(p.startswith(prefix) for p in seen), f"no box-local read under {prefix}: {seen}"
    rows = {row[0]: row[2] for row in ucp.table(ROOT, "HEAD")}
    assert all(rows[p] == "never" for p in seen), {p: rows[p] for p in seen}
    for rel in BOX_LOCAL:
        assert ucp.box_local(rel), rel


@pytest.mark.parametrize("edition", ["community", "lite"])
@pytest.mark.parametrize("rel", BOX_LOCAL)
def test_a_box_local_path_in_a_list_stops_the_build(scratch: Path, edition: str, rel: str) -> None:
    (scratch / rel).parent.mkdir(parents=True, exist_ok=True)
    (scratch / rel).write_text("box\n", encoding="utf-8")
    name = "UPDATE_CONFIG_PATHS" if edition == "community" else "UPDATE_CONFIG_PATHS_LITE"
    base_list = sorted(RED_CASE.values()) if edition == "community" else _list((scratch / "scripts/release/build-update-bundle.sh").read_text(encoding="utf-8"), name)
    _set_list(scratch, name, sorted({*base_list, rel}))
    proc = _guard(scratch, edition)
    assert proc.returncode != 0 and f"update_config_path_box_local:{rel} " in proc.stderr, proc.stderr[-3000:]


def _build(repo: Path, tmp_path: Path, edition: str, base: str = "") -> Path:
    export = tmp_path / "export"
    export.mkdir(exist_ok=True)
    (export / "amastan_fixture_w9-7.tar.zst").write_bytes(b"image-bytes")
    args = ["bash", str(repo / "scripts/release/build-update-bundle.sh"), "--export-dir", str(export), "--out", str(tmp_path / "out"),
            "--edition", edition, "--release-version", "9.9.9", "--git-ref", "HEAD", *(["--base-ref", base] if base else [])]  # fmt: skip
    proc = subprocess.run(args, cwd=repo, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-3000:]
    return Path(proc.stdout.strip().splitlines()[-1])


def test_a_built_bundle_holds_no_box_local_file(scratch: Path, tmp_path: Path) -> None:
    """The box-local files exist in the tree (an operator checkout): the bundle still has none."""
    for rel in BOX_LOCAL:
        (scratch / rel).parent.mkdir(parents=True, exist_ok=True)
        (scratch / rel).write_text("box\n", encoding="utf-8")
    bundle = _build(scratch, tmp_path, "community")
    man = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    assert man["config_paths"] == sorted(RED_CASE.values()), man["config_paths"]
    members = sorted(m for m in man["members"] if m.startswith("config/"))
    assert members == [f"config/{p}" for p in sorted(RED_CASE.values())], members
    for rel in BOX_LOCAL:
        assert not (bundle / "config" / rel).exists(), f"{rel} is in the bundle"


# RULING (CTO) W9-5b PART 4, Q-ORDER (A): the overlay part 4 ships is derived by the compose class
# and named in the list; a Lite box never loads it (appended only with the PagerDuty module).
_AM_OVERLAY = "compose/overlays/mgmt-egress-alertmanager.yml"


def test_the_compose_class_derives_the_alertmanager_egress_overlay_and_names_it(ucp: ModuleType) -> None:
    d = ucp.derive(ROOT)
    assert _AM_OVERLAY in d.reads, "the derivation does not reach the Alertmanager egress overlay"
    classes = d.reads[_AM_OVERLAY].classes
    assert "compose" in classes, f"reached, but not by the compose class: {classes}"
    assert _AM_OVERLAY in ucp.derived_list(ROOT, ucp.pinned_base(ROOT))
    text = BUNDLE.read_text(encoding="utf-8")
    assert _AM_OVERLAY in _list(text, "UPDATE_CONFIG_PATHS"), "UPDATE_CONFIG_PATHS does not name it"
    lite = ucp.derive(ROOT, edition="lite")
    assert _AM_OVERLAY not in lite.reads, "a Lite box never loads it (no PagerDuty module on the Lite pack)"
    assert "alertmanager-pagerduty.yml" in ucp.lite_never(ROOT)[_AM_OVERLAY]


# ---------- Lite is frozen ----------


def test_lite_keeps_the_list_it_shipped_before_item_7() -> None:
    assert _list(BUNDLE.read_text(encoding="utf-8"), "UPDATE_CONFIG_PATHS_LITE") == LITE_FROZEN


@pytest.mark.parametrize("edition", ["lite", "community"])
def test_each_edition_ships_its_own_list(tmp_path: Path, edition: str) -> None:
    """The real tree, built against its own HEAD (no base history needed): Community gets the
    derived list. Round 2, Q-LITE (fail closed): Lite is refused (lite_frozen_incomplete) while the
    frozen list misses a file the Lite compose reaches (was: Lite got the frozen list)."""
    text = BUNDLE.read_text(encoding="utf-8")
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if edition == "lite":
        export = tmp_path / "export"
        export.mkdir()
        (export / "amastan_fixture_w9-7.tar.zst").write_bytes(b"image-bytes")
        args = ["bash", str(BUNDLE), "--export-dir", str(export), "--out", str(tmp_path / "out"), "--edition", "lite",
                "--release-version", "9.9.9", "--git-ref", "HEAD", "--base-ref", head]  # fmt: skip
        proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=300)
        assert proc.returncode != 0 and "lite_frozen_incomplete:" in proc.stderr, proc.stderr[-3000:]
        return
    bundle = _build(ROOT, tmp_path, edition, head)
    man = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    assert man["config_paths"] == sorted(_list(text, "UPDATE_CONFIG_PATHS"))
