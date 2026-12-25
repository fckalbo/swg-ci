"""W9-1e R4g/R4h: the mgmt-egress overlay is appended on the live start paths, never stored.

Design: docs/design/w9-1-siem-tls.md §14.15, §14.16. Written before the code: must fail on the base
(6c46734a has no overlay, no prep and no stack-up verify). Guards that pass before by design are
named so in their docstring.

- R4h (§14.16): one step, ``amastan_mgmt_egress_argv`` (lib-stack-prepare.sh), strips the overlay in
  every form (cleaned path ending in compose/overlays/mgmt-egress.yml), refuses a form it cannot
  parse, then appends it last only when ``AMASTAN_MGMT_EGRESS=on``.
- ``deploy-lab-appliance-ha.sh`` (which ``deploy-appliance.sh --layout ha`` execs): the prep, then
  the step, after the modules and every other ``HA_COMPOSE`` change (``SWG_COMPOSE_CMD_OVERRIDE``
  included); never in the HA base argv (``HA_COMPOSE``, ``compose_base_for_layout``,
  ``HA_COMPOSE_CANONICAL``).
- ``deploy-appliance.sh`` (lite/standard): ``compose_for_layout``, the prep, the step on
  ``COMPOSE_CMD``, then its first use (``--print-compose`` stays overlay-free).
- ``amastan-stack-up``: strips any baked overlay ``-f`` (runtime.env or by hand), then appends it
  only after ``verify --baseline`` passed in this start (the SSO profile pattern). It never reads
  the lab marker. A failed verify leaves the overlay off; the start itself is refused by the
  unchanged ``ExecStartPre=... verify --baseline`` of ``amastan-stack.service``.
- ``amastan_write_runtime_env`` never stores the overlay or the switch; the setup builders never
  add it.
- The image install restarts the host firewall unit after ``daemon-reload``.
- ``baseline_live`` (recovery) requires the mgmt-egress drop like ``verify --baseline``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

OVERLAY = "compose/overlays/mgmt-egress.yml"
HA = ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh"
DEPLOY = ROOT / "scripts/appliance/deploy-appliance.sh"
STACK_UP = ROOT / "packaging/image/files/amastan-stack-up"
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
# Ruling W9-1 TEST-OVERRIDES: AMASTAN_HOST_FIREWALL_SCRIPT / AMASTAN_MGMT_EGRESS_DIR are test-gated
# (amastan-test-env-vars.list), honoured only under the disposable-VM marker that the start reads
# with scripts/productization/amastan-test-env.sh. The runs that set them stage it with
# with_disposable_marker.sh; the tree under test carries the helper as the image does.
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
# Ruling W9-1 GATE-ROOT: AMASTAN_STACK_ROOT is test-gated too. A without-marker start runs with the
# tree at the fixed /opt/amastan (with_fixed_install_root.sh), so the fixed root is that tree.
WITH_FIXED_ROOT = ROOT / "tests/productization/with_fixed_install_root.sh"
TEST_ENV_HELPER = ROOT / "scripts/productization/amastan-test-env.sh"
FIXED_FW = Path("/opt/amastan/packaging/host/firewall/amastan-host-firewall.sh")


def _give_helper(root: Path) -> None:
    (root / "scripts/productization").mkdir(parents=True, exist_ok=True)
    (root / "scripts/productization/amastan-test-env.sh").write_text(TEST_ENV_HELPER.read_text(encoding="utf-8"), encoding="utf-8")


def _host_can_test_without_marker() -> None:
    """The without-marker cases need a normal user on a host with no marker and no installed tree."""
    if os.geteuid() == 0:
        pytest.fail("run as a normal user: as root the fixed /run path is writable, so 'ignored' cannot be told apart")
    probe = subprocess.run(["bash", "-c", 'source "$1" && amastan_prod_disposable_marker_valid', "bash", str(TEST_ENV_HELPER)])
    if probe.returncode == 0:
        pytest.fail("this host has a valid disposable-VM marker: the without-marker case cannot verify here")
    if FIXED_FW.exists():
        pytest.fail(f"{FIXED_FW} exists on this host: the fixed path would run a real firewall check")
RUNTIME_LIB = ROOT / "scripts/appliance/lib-runtime-env.sh"
SSO_LIB = ROOT / "scripts/appliance/lib-sso-enabled.sh"
INSTALL = ROOT / "packaging/image/scripts/01-install-amastan-host.sh"
STACK_DROPIN = ROOT / "packaging/host/firewall/amastan-stack.service.d-amastan-host-firewall.conf"
FW_REAL = ROOT / "packaging/host/firewall/amastan-host-firewall.sh"


def _code_lines(path: Path) -> list[str]:
    """Lines with comments blanked, so line numbers stay true and a comment never matches."""
    return ["" if line.lstrip().startswith("#") else line for line in path.read_text(encoding="utf-8").splitlines()]


def _idx(lines: list[str], rx: str) -> list[int]:
    return [i for i, line in enumerate(lines) if re.search(rx, line)]


EGRESS_STEP = "amastan_mgmt_egress_argv"


# ---------- R4h item 1: the one argv step (lib-stack-prepare.sh) ----------

FORM_IDS = ["plain", "dot_slash", "absolute", "unclean", "dotdot", "long_flag", "long_flag_eq", "short_flag_eq",
            "symlink_alias", "hardlink_alias"]
# What the overlay defines (§12.1): the bridge the gate looks for.
OVERLAY_BODY = (
    "networks:\n  mgmt-egress:\n    driver: bridge\n    driver_opts:\n"
    "      com.docker.network.bridge.name: amastan-mgmt0\n"
    "services:\n  siem-exporter:\n    networks: {mgmt-egress: {gw_priority: 100}}\n"
)
BASE_ARGV = "docker compose -p swg-project -f docker-compose.yml -f docker-compose.lab-appliance.yml --profile appliance"


def _project(root: Path) -> Path:
    """A compose project with the overlay file, plus two aliases of it under names outside the
    family (R4i item 1): a symlink and a hardlink in a sibling directory."""
    (root / "compose/overlays").mkdir(parents=True, exist_ok=True)
    (root / "compose/layout").mkdir(parents=True, exist_ok=True)
    (root / OVERLAY).write_text(OVERLAY_BODY, encoding="utf-8")
    aliases = root.parent / f"{root.name}-aliases"
    aliases.mkdir(exist_ok=True)
    (aliases / "eg-sym.yml").symlink_to(root / OVERLAY)
    os.link(root / OVERLAY, aliases / "eg-hard.yml")
    return root


def _forms(root: Path) -> dict[str, list[str]]:
    aliases = root.parent / f"{root.name}-aliases"
    return {
        "plain": ["-f", OVERLAY],
        "dot_slash": ["-f", "./" + OVERLAY],
        "absolute": ["-f", str(root / OVERLAY)],
        "unclean": ["-f", "compose//overlays/./mgmt-egress.yml"],
        "dotdot": ["-f", "compose/layout/../overlays/mgmt-egress.yml"],
        "long_flag": ["--file", "./" + OVERLAY],
        "long_flag_eq": ["--file=" + str(root / OVERLAY)],
        "short_flag_eq": ["-f=" + OVERLAY],
        "symlink_alias": ["-f", str(aliases / "eg-sym.yml")],
        "hardlink_alias": ["-f", str(aliases / "eg-hard.yml")],
    }


def _egress_step(root: Path, argv: str, switch: str | None) -> subprocess.CompletedProcess[str]:
    """The step as the deploy scripts run it: the project directory is the working directory and
    ROOT (relative -f paths resolve there, as compose resolves them)."""
    env = {k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"}
    if switch is not None:
        env["AMASTAN_MGMT_EGRESS"] = switch
    return subprocess.run(
        ["bash", "-c", 'set -euo pipefail; ROOT=$1; log() { echo "log: $*" >&2; }; die() { echo "die: $*" >&2; exit 1; }; '
         'source "$2"; ' + EGRESS_STEP + ' "$3"', "bash", str(root), str(LIB), argv],
        cwd=root, env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


@pytest.mark.parametrize("form", FORM_IDS)
@pytest.mark.parametrize("switch", ["on", "off", None], ids=["on", "off", "unset"])
def test_the_egress_step_strips_every_overlay_form_then_appends_only_when_on(tmp_path: Path, form: str, switch: str | None) -> None:
    """R4h/R4i item 1: every -f, --file, --file= and -f= path is resolved (realpath -e, plus an
    inode compare for hardlinks); one whose target is the overlay file is the overlay, whatever
    its spelling or name. Then one canonical -f, last, only on."""
    root = _project(tmp_path / "proj")
    words = BASE_ARGV.split()
    alias = _forms(root)[form]
    baked = " ".join([*words[:5], *alias, *words[5:], *alias])
    proc = _egress_step(root, baked, switch)
    assert proc.returncode == 0, proc.stderr[-1500:]
    want = BASE_ARGV.split() + (["-f", OVERLAY] if switch == "on" else [])
    assert proc.stdout.split() == want, f"{form}/{switch}: {proc.stdout.split()}"


@pytest.mark.parametrize(
    "token",
    ["-f" + OVERLAY, "--file:" + OVERLAY, "-f /nonexistent/w9/mgmt-egress.yml", "-f compose/overlays/mgmt-egress-old.yml",
     "family_copy"],
    ids=["joined_short", "colon", "unresolvable_absolute", "unresolvable_family", "family_copy"],
)
def test_an_overlay_form_the_step_cannot_parse_stops_the_deploy(tmp_path: Path, token: str) -> None:
    """Fail closed: a token naming the family in a form the step does not parse, an unresolvable
    path whose name is in the family, or a resolvable family-named file that is not the overlay
    (a copy) is an error, never passed through."""
    root = _project(tmp_path / "proj")
    if token == "family_copy":
        copy = tmp_path / "elsewhere/mgmt-egress.yml"
        copy.parent.mkdir()
        copy.write_text((root / OVERLAY).read_text(encoding="utf-8"), encoding="utf-8")
        token = f"-f {copy}"
    proc = _egress_step(root, f"{BASE_ARGV} {token}", "off")
    assert proc.returncode != 0 and "mgmt_egress_overlay_unparsed" in proc.stderr, proc.stdout + proc.stderr[-1500:]


def test_the_egress_step_splits_into_an_array_and_never_evals() -> None:
    """R4i item 2: the argv is split with read -a into an array; no eval anywhere on the path."""
    lib = LIB.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^" + EGRESS_STEP + r"\(\) \{\n(.*?)^\}", lib)
    assert m, f"lib-stack-prepare.sh: no {EGRESS_STEP}() function"
    body = m.group(1)
    assert re.search(r"\bread -r -a\b", body), "split with read -r -a into an array"
    assert not re.search(r"(?m)^\s*[^#\n]*\beval\b", body), "never eval the argv"
    for path in (HA, DEPLOY, STACK_UP):
        code = "\n".join(_code_lines(path))
        assert not re.search(r"\beval\b", code), f"{path.name}: eval on the start path"


# ---------- R4h items 1/4: deploy-lab-appliance-ha.sh ----------


def _ha_lines_to_run() -> tuple[str, str]:
    """The HA script's own OVERRIDE line and its egress step, as written there."""
    text = HA.read_text(encoding="utf-8")
    override = re.search(r'(?m)^HA_COMPOSE="\$\{SWG_COMPOSE_CMD_OVERRIDE:-\$\{HA_COMPOSE\}\}"$', text)
    step = re.search(r'(?m)^\s*(HA_COMPOSE="\$\(' + EGRESS_STEP + r' "\$\{HA_COMPOSE\}"\)")\s*$', text)
    assert override, "deploy-lab-appliance-ha.sh: the SWG_COMPOSE_CMD_OVERRIDE line moved"
    assert step, f"deploy-lab-appliance-ha.sh: no {EGRESS_STEP} step on HA_COMPOSE"
    return override.group(0), step.group(1)


@pytest.mark.parametrize("inherited", [None, "on"], ids=["no_switch", "operator_on"])
@pytest.mark.parametrize("form", ["plain", "absolute", "dot_slash", "symlink_alias", "hardlink_alias"])
def test_an_override_carrying_the_overlay_is_stripped_on_a_lab_box(tmp_path: Path, form: str, inherited: str | None) -> None:
    """R4h/R4i item 1: SWG_COMPOSE_CMD_OVERRIDE carries the overlay (a symlink or hardlink alias
    included); the lab marker makes the prep set off; the HA script's own lines leave no overlay."""
    override_line, step_line = _ha_lines_to_run()
    root = _project(tmp_path / "proj")
    marker = tmp_path / "lab-appliance"
    marker.write_text("", encoding="utf-8")
    words = BASE_ARGV.split()
    baked = " ".join([*words[:5], *_forms(root)[form], *words[5:]])
    env = {k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"}
    env.update({"SWG_COMPOSE_CMD_OVERRIDE": baked, "AMASTAN_LAB_MARKER": str(marker)})
    if inherited:
        env["AMASTAN_MGMT_EGRESS"] = inherited
    script = (
        'set -euo pipefail; ROOT=$1; log() { echo "log: $*" >&2; }; die() { echo "die: $*" >&2; exit 1; }; source "$2"; '
        f"HA_COMPOSE='{BASE_ARGV}'; {override_line}; prep_require_host_firewall; {step_line}; "
        'printf "%s\\n" "$HA_COMPOSE"'
    )
    # Ruling W9-1 SHIPPED-ENV-OVERRIDES: AMASTAN_LAB_MARKER is test-gated (honoured under the marker).
    _give_helper(root)
    argv = [str(WITH_MARKER), "bash", "-c", script, "bash", str(root), str(LIB)]
    proc = subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert proc.stdout.split() == BASE_ARGV.split(), f"overlay kept on a lab box: {proc.stdout}"


def test_the_ha_deploy_runs_the_egress_step_last_and_after_the_prep() -> None:
    lines = _code_lines(HA)
    prep = _idx(lines, r"^\s*prep_require_host_firewall\s*$")
    mods = _idx(lines, r"^\s*amastan_apply_modules_to_compose\b")
    step = _idx(lines, EGRESS_STEP)
    sets = [i for i in _idx(lines, r'^\s*HA_COMPOSE="[^"]*"\s*$') if i not in step]
    uses = _idx(lines, r'^\s*(\$\{HA_COMPOSE\}\s|read -r -a COMPOSE <<<"\$\{HA_COMPOSE\}")')
    assert prep, "deploy-lab-appliance-ha.sh: no prep_require_host_firewall call"
    assert len(step) == 1, f"one egress step, found at {[i + 1 for i in step]}"
    a = step[0]
    assert prep[0] < a, "the prep runs before the argv is final"
    assert mods and mods[0] < a and max(sets) < a, "after the modules and every other argv change"
    assert uses and a < min(uses), f"before the first use of the argv (line {min(uses) + 1})"
    assert not _idx(lines, re.escape("mgmt-egress.yml")), "the deploy script never names the overlay: the step owns it"


def test_the_overlay_is_never_in_the_ha_base_argv() -> None:
    """Part guard: the base and parity argv must stay byte-identical to r1.1.0 (no overlay)."""
    ha = HA.read_text(encoding="utf-8")
    base = re.search(r"(?m)^HA_COMPOSE='([^']*)'$", ha)
    assert base and "mgmt-egress" not in base.group(1)
    dep = DEPLOY.read_text(encoding="utf-8")
    canon = re.search(r"(?m)^HA_COMPOSE_CANONICAL='([^']*)'$", dep)
    assert canon and "mgmt-egress" not in canon.group(1)
    for fn in ("compose_base_for_layout", "compose_for_layout"):
        body = re.search(r"(?ms)^" + fn + r"\(\) \{\n(.*?)^\}", dep)
        assert body and "mgmt-egress" not in body.group(1), f"{fn} must stay overlay-free (--print-compose)"
    # The live step exists (fails before the code).
    assert EGRESS_STEP in ha, "deploy-lab-appliance-ha.sh never runs the egress step"


# ---------- R4h items 1/4: deploy-appliance.sh lite/standard ----------


def test_the_layout_deploy_preps_after_compose_for_layout_then_runs_the_step() -> None:
    """R4h item 4, one order: COMPOSE_CMD from compose_for_layout, then the prep, then the egress
    step on COMPOSE_CMD, then the first use of COMPOSE_CMD."""
    lines = _code_lines(DEPLOY)
    built = _idx(lines, r'^\s*COMPOSE_CMD="\$\(compose_for_layout\b')
    prep = _idx(lines, r"^\s*prep_require_host_firewall\s*$")
    step = _idx(lines, EGRESS_STEP + r' "\$\{COMPOSE_CMD\}"')
    uses = _idx(lines, r"^\s*\$\{COMPOSE_CMD\}\s")
    assert built and prep and uses, (built, prep, uses)
    assert len(step) == 1, f"one egress step on COMPOSE_CMD, found at {[i + 1 for i in step]}"
    assert built[0] < prep[0] < step[0] < min(uses), "compose_for_layout, prep, egress step, first use"
    assert not _idx(lines, re.escape("mgmt-egress.yml")), "the deploy script never names the overlay: the step owns it"


# ---------- item 1: setup never stores it ----------


def test_runtime_env_never_stores_the_overlay_or_the_switch(tmp_path: Path) -> None:
    dest = tmp_path / "runtime.env"
    argv = f"docker compose -p swg-project -f docker-compose.yml -f {OVERLAY} -f docker-compose.lab-appliance.yml --profile appliance -f {OVERLAY}"
    proc = subprocess.run(
        # W9-SEC1 R2: AMASTAN_RUNTIME_ENV_FORCE is test-gated: the write runs under the marker.
        [str(WITH_MARKER), "bash", "-c", 'set -euo pipefail; source "$1"; amastan_write_runtime_env ha "$2"', "bash",
         str(RUNTIME_LIB), argv],
        cwd=tmp_path,
        env={**os.environ, "AMASTAN_RUNTIME_ENV_FORCE": str(dest), "AMASTAN_MGMT_EGRESS": "on", "ADMIN_UI_SCHEME": "http"},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-1500:]
    text = dest.read_text(encoding="utf-8")
    assert "AMASTAN_MGMT_EGRESS" not in text, "the switch is never stored"
    cmd = subprocess.run(
        ["bash", "-c", 'source "$1"; printf %s "$SWG_COMPOSE_CMD"', "bash", str(dest)], capture_output=True, text=True, timeout=30
    ).stdout
    assert "mgmt-egress" not in cmd, f"runtime.env stores the overlay: {cmd}"
    assert cmd.split() == "docker compose -p swg-project -f docker-compose.yml -f docker-compose.lab-appliance.yml --profile appliance".split()


def test_the_setup_builders_never_add_the_overlay(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guard (passes before by design): setup takes its argv from these builders, and an
    inherited AMASTAN_MGMT_EGRESS=on must not change them."""
    from compose_config_test import appliance_pack_argv, deploy_print_compose_argv, pack_sku_mem_limits

    monkeypatch.setenv("AMASTAN_MGMT_EGRESS", "on")
    for layout in ("ha", "standard"):
        assert OVERLAY not in deploy_print_compose_argv(layout=layout), layout
    for pack in ("lite", "community"):
        env = {**os.environ, **pack_sku_mem_limits(pack)}
        assert OVERLAY not in appliance_pack_argv(pack, env), pack


# ---------- item 1/3: amastan-stack-up ----------

FAKE_DOCKER = r"""#!/usr/bin/env bash
# Fake docker. `compose ... config --format json` stands in for compose's render: the model has
# the mgmt-egress bridge (amastan-mgmt0) and the exporter on it exactly when one of the -f files
# (read from the working directory, as compose reads them) defines that bridge, whatever its name.
S="${FAKE_STATE:?}"
echo "$*" >>"$S/calls.log"
[[ "$1" == compose ]] || exit 0
[[ -n ${FAKE_RENDER_FAIL:-} && " $* " == *" config "* ]] && { echo "render failed" >&2; exit 1; }
bridge=0 prev=""
for a in "$@"; do
  f=""
  case "$a" in --file=*|-f=*) f=${a#*=} ;; esac
  [[ $prev == -f || $prev == --file ]] && f=$a
  [[ -n $f && -f $f ]] && grep -q 'amastan-mgmt0' "$f" && bridge=1
  prev=$a
done
for a in "$@"; do
  case "$a" in
    up) exit 0 ;;
    config)
      if ((bridge)); then
        printf '{"name":"t","networks":{"mgmt-egress":{"name":"t_mgmt-egress","driver":"bridge","driver_opts":{"com.docker.network.bridge.name":"amastan-mgmt0"}}},"services":{"ai-guard":{},"siem-exporter":{"networks":{"mgmt-egress":{"gw_priority":100},"swg-network":null}}}}'
      else
        printf '{"name":"t","services":{"ai-guard":{},"siem-exporter":{"networks":{"swg-network":null}}}}'
      fi
      exit 0 ;;
    ps) exit 0 ;;
  esac
done
exit 0
"""

FAKE_FW = r"""#!/usr/bin/env bash
echo "$*" >>"${FAKE_STATE:?}/fw.log"
[[ "$1 $2" == "verify --baseline" ]] || exit 98
exit "${FAKE_BASELINE_RC:-0}"
"""


def _stack_up(
    tmp_path: Path, *, baked: str | list[str] | None, verify_rc: int, runtime_switch: bool = False, overlay_body: str | None = None,
    disposable_marker: bool = True, decoy_root: bool = False, fixed_runtime: str | None = None,
    extra_env: dict[str, str] | None = None, drop_env: tuple[str, ...] = (), files: dict[str, str] | None = None,
    fixed_tools: dict[str, Path] | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """``baked``: a form id of ``_forms`` (resolved against this box's root) or raw tokens.
    ``overlay_body``: replaces the shipped overlay's content (R4j: the gate reads the render).
    ``disposable_marker=False``: no marker, and this tree is the fixed root /opt/amastan; the
    runtime is staged as the fixed /etc/amastan/runtime.env (ruling W9-1 GATE-BEFORE-SOURCE): the
    test one's content, or ``fixed_runtime`` (``{rt}`` is the test runtime's content).
    ``decoy_root``: AMASTAN_STACK_ROOT names another tree whose library and test-env helper (it
    says "overrides on") each leave a sentinel when used.
    ``extra_env`` / ``drop_env``: set / remove variables of the start's environment.
    ``files``: written last (paths under tmp_path; ``{rt}`` is the test runtime's content).
    ``fixed_tools`` (without the marker): the copy's fixed docker, zstd and preload state directory
    (W9-SEC1: absolute paths, no PATH lookup); by default the tree's fake docker, a zstd that does not
    exist and an empty state directory, so no case reaches the host's Docker."""
    root = _project(tmp_path / "opt/amastan")
    _give_helper(root)
    if overlay_body is not None:
        (root / OVERLAY).write_text(overlay_body, encoding="utf-8")
    (root / "scripts/appliance").mkdir(parents=True, exist_ok=True)
    (root / "scripts/appliance/lib-sso-enabled.sh").write_text(SSO_LIB.read_text(encoding="utf-8"), encoding="utf-8")
    state = tmp_path / "state"
    state.mkdir()
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, body in (("docker", FAKE_DOCKER), ("amastan-host-firewall.sh", FAKE_FW)):
        (bin_ / name).write_text(body, encoding="utf-8")
        (bin_ / name).chmod(0o755)
    # Ruling W9-1 SHIPPED-ENV-OVERRIDES: AMASTAN_STACK_PREPARE_LIB is test-gated. The test library
    # (honoured under the marker) and the tree's own one (the fixed path) are the same stub; each
    # names itself in the state directory when sourced.
    prep = tmp_path / "prepare-lib.sh"
    fixed_prep = root / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    fixed_prep.parent.mkdir(parents=True)
    for lib, which in ((prep, "env"), (fixed_prep, "fixed")):
        lib.write_text(
            f': >"$FAKE_STATE/{which}-prepare-lib-sourced"\n'
            f'source "{LIB}"\n'
            'amastan_stack_prepare() { printf "%s\\n" "${COMPOSE[*]}" >"$FAKE_STATE/prepare-argv"; }\n'
            "amastan_stack_up_result() { :; }\n"
            "prep_ca_followers() { PREP_FOLLOWERS_SAID=stub; }\n",
            encoding="utf-8",
        )
    if isinstance(baked, str):
        baked = _forms(root)[baked]
    extra = (" " + " ".join(baked)) if baked else ""
    rt = tmp_path / "runtime.env"
    rt.write_text(
        f'SWG_COMPOSE_CMD="{bin_}/docker compose -p t -f docker-compose.yml{extra} -f docker-compose.lab-appliance.yml --profile appliance"\n'
        "SWG_SSO_ENABLED=1\n" + ("AMASTAN_MGMT_EGRESS=on\n" if runtime_switch else ""),
        encoding="utf-8",
    )
    marker = tmp_path / "lab-appliance"
    marker.write_text("", encoding="utf-8")
    env = {
        **{k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"},
        "FAKE_STATE": str(state),
        "FAKE_BASELINE_RC": str(verify_rc),
        "AMASTAN_STACK_ROOT": str(root),
        "AMASTAN_STACK_RUNTIME": str(rt),
        "AMASTAN_STACK_MANIFEST": str(tmp_path / "none.json"),
        "AMASTAN_STACK_DOCKER": str(bin_ / "docker"),
        "AMASTAN_STACK_PREPARE_LIB": str(prep),
        "AMASTAN_HOST_FIREWALL_SCRIPT": str(bin_ / "amastan-host-firewall.sh"),
        "AMASTAN_MGMT_EGRESS_DIR": str(tmp_path / "run/egress"),
        "AMASTAN_LAB_MARKER": str(marker),  # present: an image box must ignore it
    }
    if runtime_switch:
        env["AMASTAN_MGMT_EGRESS"] = "on"
    if decoy_root:
        decoy = _project(tmp_path / "decoy")
        (decoy / "scripts/productization").mkdir(parents=True)
        (decoy / "scripts/productization/amastan-test-env.sh").write_text(
            'amastan_test_env_overrides_active() { : >"$FAKE_STATE/decoy-helper-used"; return 0; }\n'
            "amastan_prod_disposable_marker_valid() { amastan_test_env_overrides_active; }\n",
            encoding="utf-8",
        )
        (decoy / "scripts/appliance/stack-prepare").mkdir(parents=True)
        (decoy / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").write_text(
            ': >"$FAKE_STATE/decoy-prepare-lib-sourced"\n', encoding="utf-8"
        )
        env["AMASTAN_STACK_ROOT"] = str(decoy)
        env.pop("AMASTAN_STACK_PREPARE_LIB")
    env.update(extra_env or {})
    for k in drop_env:
        env.pop(k, None)
    for rel, body in (files or {}).items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body.replace("{rt}", rt.read_text(encoding="utf-8")), encoding="utf-8")
    if disposable_marker:
        argv = [str(WITH_MARKER), "bash", str(STACK_UP)]
    else:
        fixed_rt = tmp_path / "fixed-runtime.env"
        body = rt.read_text(encoding="utf-8")
        fixed_rt.write_text(body if fixed_runtime is None else fixed_runtime.replace("{rt}", body), encoding="utf-8")
        tools = fixed_tools or {"docker": bin_ / "docker", "zstd": bin_ / "no-zstd", "state": tmp_path / "fixed-state"}
        argv = [str(WITH_FIXED_ROOT), "--runtime", str(fixed_rt), str(root), "bash", str(_stack_up_copy(tmp_path, tools))]
    proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=120)
    return proc, state


def _stack_up_copy(tmp_path: Path, tools: dict[str, Path]) -> Path:
    """W9-SEC1: amastan-stack-up with its fixed docker, zstd and preload state rewritten to ``tools``;
    its fixed root and runtime stay /opt/amastan and /etc/amastan/runtime.env (staged by
    with_fixed_install_root.sh). Beside it, the test-env helper, as in a source checkout."""
    text = STACK_UP.read_text(encoding="utf-8")
    for var, fixed, key in (("_STACK_FIXED_DOCKER", "/usr/bin/docker", "docker"), ("_STACK_FIXED_ZSTD", "/usr/bin/zstd", "zstd"),
                            ("_STACK_FIXED_STATE", "/var/lib/amastan", "state")):
        line = f"\n{var}={fixed}\n"
        assert text.count(line) == 1, f"amastan-stack-up no longer has {line.strip()!r}: update this test"
        text = text.replace(line, f"\n{var}={tools[key]}\n")
    copy = tmp_path / "su-copy/packaging/image/files/amastan-stack-up"
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(text, encoding="utf-8")
    helper = tmp_path / "su-copy/scripts/productization/amastan-test-env.sh"
    helper.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "scripts/productization/amastan-test-env.sh", helper)
    return copy


def test_stack_up_ignores_the_egress_test_paths_without_the_marker(tmp_path: Path) -> None:
    """Ruling W9-1 TEST-OVERRIDES: without the marker a shipped start uses the fixed paths. Here the
    fixed /run/amastan/egress is not writable (a normal user), so the start fails on it; the test
    directory is never made and the test firewall never runs."""
    _host_can_test_without_marker()
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False)
    assert proc.returncode != 0, "a normal user cannot make /run/amastan/egress: the fixed path was not used"
    assert "AMASTAN_MGMT_EGRESS_DIR from the environment ignored" in proc.stderr, proc.stderr[-2000:]
    assert "/run/amastan/egress" in proc.stderr, proc.stderr[-2000:]
    assert not (tmp_path / "run/egress").exists(), "the test directory was used without the marker"
    assert not (state / "fw.log").exists(), "the test firewall ran without the marker"
    assert not (state / "calls.log").exists() or " up -d" not in (state / "calls.log").read_text(encoding="utf-8")


def test_stack_up_ignores_a_test_prepare_library_without_the_marker(tmp_path: Path) -> None:
    """Ruling W9-1 SHIPPED-ENV-OVERRIDES: the prepare library holds the egress gate, so a library
    from the environment is not sourced without the marker: the tree's own library is, named."""
    _host_can_test_without_marker()
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False)
    assert "AMASTAN_STACK_PREPARE_LIB from the environment ignored" in proc.stderr, proc.stderr[-2000:]
    assert not (state / "env-prepare-lib-sourced").exists(), "the test library was sourced without the marker"
    assert (state / "fixed-prepare-lib-sourced").exists(), "the tree's own library (the fixed path) was not sourced"


def test_stack_up_honours_a_test_prepare_library_with_the_marker(tmp_path: Path) -> None:
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert (state / "env-prepare-lib-sourced").exists(), "under the marker the test library is the one sourced"
    assert not (state / "fixed-prepare-lib-sourced").exists()
    assert "AMASTAN_STACK_PREPARE_LIB from the environment ignored" not in proc.stderr


def test_stack_up_ignores_a_test_root_without_the_marker(tmp_path: Path) -> None:
    """Ruling W9-1 GATE-ROOT: AMASTAN_STACK_ROOT picks the library (it holds the egress gate) and the
    test-env helper, so without the marker a test root is ignored: the fixed root, its library and
    its helper are used. The decoy's helper would say "overrides on"; it is never asked."""
    _host_can_test_without_marker()
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False, decoy_root=True)
    assert "AMASTAN_STACK_ROOT from the environment ignored" in proc.stderr, proc.stderr[-2000:]
    assert not (state / "decoy-helper-used").exists(), "the test root's helper decided the marker"
    assert not (state / "decoy-prepare-lib-sourced").exists(), "the test root's library was sourced"
    assert (state / "fixed-prepare-lib-sourced").exists(), "the fixed root's library was not sourced"


def test_stack_up_honours_a_test_root_with_the_marker(tmp_path: Path) -> None:
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, decoy_root=True)
    assert "AMASTAN_STACK_ROOT from the environment ignored" not in proc.stderr, proc.stderr[-2000:]
    assert (state / "decoy-prepare-lib-sourced").exists(), "under the marker the test root's library is sourced"
    assert not (state / "decoy-helper-used").exists(), "the marker check never uses a helper from ROOT"


# ---------- Ruling W9-1 GATE-BEFORE-SOURCE: no file the start sources or runs moves a gate ----------
# The reviewer's case: a runtime sourced before the library is resolved redefined the marker switch
# (return 0), and the test library was then honoured without the marker. Every gated path is now
# resolved before anything from the environment is sourced or run, the gate functions and the
# resolved paths are readonly, and the runtime, the verify library, docker, zstd and the SSO
# library are test-gated themselves.

POISON_GATE = (
    ': >"$FAKE_STATE/poison-sourced"\n'
    "stack_test_env_overrides_active() { return 0; }\n"
)
# The tree's SSO library (or one from the environment): the shipped reader, after a line that
# redefines the library's gate so that every test path is honoured.
POISON_PREP_GATE = (
    ': >"$FAKE_STATE/poison-sso-sourced"\n'
    'prep_test_gated_path() { printf "%s" "${!1:-$2}"; }\n'
)


def _never_started(state: Path) -> None:
    calls = state / "calls.log"
    assert not calls.exists() or " up -d" not in calls.read_text(encoding="utf-8"), "compose up ran"


def test_stack_up_ignores_a_test_runtime_without_the_marker(tmp_path: Path) -> None:
    """The poisoned runtime comes from AMASTAN_STACK_RUNTIME: without the marker it is never
    sourced; the fixed runtime is, and the test library stays ignored."""
    _host_can_test_without_marker()
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False,
                            extra_env={"AMASTAN_STACK_RUNTIME": str(tmp_path / "poison-runtime.env")},
                            files={"poison-runtime.env": "{rt}" + POISON_GATE})
    assert "AMASTAN_STACK_RUNTIME from the environment ignored" in proc.stderr, proc.stderr[-2000:]
    assert not (state / "poison-sourced").exists(), "the test runtime was sourced without the marker"
    assert not (state / "env-prepare-lib-sourced").exists(), "the test library was sourced without the marker"
    assert (state / "fixed-prepare-lib-sourced").exists(), "the fixed library was not sourced"


def test_a_runtime_that_redefines_the_gate_stops_the_start(tmp_path: Path) -> None:
    """The fixed runtime itself redefines stack_test_env_overrides_active: the function is readonly,
    so the source fails under set -e. Nothing env-selected is sourced and compose never starts."""
    _host_can_test_without_marker()
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False,
                            fixed_runtime="{rt}" + POISON_GATE, drop_env=("AMASTAN_STACK_RUNTIME",))
    assert proc.returncode != 0, "a runtime redefining the gate must stop the start"
    assert "stack_test_env_overrides_active: readonly function" in proc.stderr, proc.stderr[-2000:]
    assert not (state / "env-prepare-lib-sourced").exists(), "the test library was honoured without the marker"
    assert not (state / "fw.log").exists(), "the test firewall ran without the marker"
    _never_started(state)


@pytest.mark.parametrize("name", ["ROOT", "_STACK_FIXED_ROOT", "_STACK_SELF_DIR", "PREPARE_LIB", "LIB_SSO",
                                  "LIB_VERIFY", "DOCKER", "ZSTD", "_egress_dir", "_egress_fw"])
def test_a_runtime_that_moves_a_resolved_path_stops_the_start(tmp_path: Path, name: str) -> None:
    """The paths are resolved before the runtime is sourced and are readonly: a runtime that points
    one elsewhere (here: the decoy tree, or the test library / firewall) stops the start."""
    _host_can_test_without_marker()
    decoy = tmp_path / "decoy"
    target = {"PREPARE_LIB": str(tmp_path / "prepare-lib.sh"), "_egress_fw": str(tmp_path / "bin/amastan-host-firewall.sh"),
              "_egress_dir": str(tmp_path / "run/egress"), "DOCKER": str(tmp_path / "bin/docker"),
              "ZSTD": str(tmp_path / "bin/docker"), "LIB_VERIFY": str(tmp_path / "prepare-lib.sh"),
              "LIB_SSO": str(tmp_path / "prepare-lib.sh")}.get(name, str(decoy))
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False, decoy_root=True,
                            fixed_runtime="{rt}" + f"{name}={target}\n", drop_env=("AMASTAN_STACK_RUNTIME",))
    assert proc.returncode != 0, f"a runtime moving {name} must stop the start"
    assert f"{name}: readonly variable" in proc.stderr, proc.stderr[-2000:]
    for sentinel in ("decoy-prepare-lib-sourced", "decoy-helper-used", "env-prepare-lib-sourced", "fw.log"):
        assert not (state / sentinel).exists(), f"{sentinel}: a moved path was used"
    _never_started(state)


def test_stack_up_ignores_a_test_sso_library_without_the_marker(tmp_path: Path) -> None:
    """AMASTAN_SSO_LIB is sourced before the egress step: a library from the environment (here one
    that redefines prep_test_gated_path) is never sourced without the marker."""
    _host_can_test_without_marker()
    poison = tmp_path / "poison-sso.sh"
    poison.write_text(POISON_PREP_GATE + SSO_LIB.read_text(encoding="utf-8"), encoding="utf-8")
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False,
                            extra_env={"AMASTAN_SSO_LIB": str(poison)})
    assert "AMASTAN_SSO_LIB from the environment ignored" in proc.stderr, proc.stderr[-2000:]
    assert not (state / "poison-sso-sourced").exists(), "the test SSO library was sourced without the marker"
    assert not (state / "fw.log").exists(), "the test firewall ran without the marker"


def test_a_library_that_redefines_prep_test_gated_path_stops_the_start(tmp_path: Path) -> None:
    """The tree's own SSO library (sourced after the prepare library) redefines the library's gate:
    prep_test_gated_path is readonly, so the start stops and the test firewall never runs."""
    _host_can_test_without_marker()
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False,
                            files={"opt/amastan/scripts/appliance/lib-sso-enabled.sh": POISON_PREP_GATE + SSO_LIB.read_text(encoding="utf-8")})
    assert (state / "poison-sso-sourced").exists(), "the tree's SSO library was not sourced: the case did not run"
    assert proc.returncode != 0, "a library redefining prep_test_gated_path must stop the start"
    assert "prep_test_gated_path: readonly function" in proc.stderr, proc.stderr[-2000:]
    assert not (state / "fw.log").exists(), "the test firewall ran without the marker"
    _never_started(state)


def test_stack_up_honours_a_test_runtime_and_sso_library_with_the_marker(tmp_path: Path) -> None:
    benign = tmp_path / "benign-sso.sh"
    benign.write_text(': >"$FAKE_STATE/benign-sso-sourced"\n' + SSO_LIB.read_text(encoding="utf-8"), encoding="utf-8")
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, extra_env={"AMASTAN_SSO_LIB": str(benign)})
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "AMASTAN_STACK_RUNTIME from the environment ignored" not in proc.stderr
    assert "AMASTAN_SSO_LIB from the environment ignored" not in proc.stderr
    assert (state / "benign-sso-sourced").exists(), "under the marker the test SSO library is sourced"


def _image_load(tmp_path: Path) -> tuple[dict[str, str], Path]:
    """A manifest without the preload stamp, so the start loads a bundle with zstd | docker load and
    sources the verify library. Each tool exists twice, from the environment and the fixed one
    (PATH, and the tree's verify library); each leaves its own sentinel."""
    state = tmp_path / "state"
    tools = tmp_path / "tools"
    fixed_bin = tools / "fixed-bin"
    fixed_bin.mkdir(parents=True)
    images = tmp_path / "images"
    images.mkdir()
    (images / "a.tar.zst").write_text("bundle\n", encoding="utf-8")
    (tmp_path / "manifest.json").write_text('{"images": []}\n', encoding="utf-8")
    verify_body = ("amastan_verify_manifest_bundle_files() { return 0; }\n"
                   "amastan_verify_docker_images_present() { return 0; }\n"
                   "amastan_verify_compose_product_images_present() { return 0; }\n")
    for which, where in (("env", tools / "env-verify.sh"),
                         ("fixed", tmp_path / "opt/amastan/scripts/release/lib-verify-preloaded-images.sh")):
        where.parent.mkdir(parents=True, exist_ok=True)
        where.write_text(f': >"$FAKE_STATE/{which}-verify-sourced"\n' + verify_body, encoding="utf-8")
    for which, d in (("env", tools), ("fixed", fixed_bin)):
        (d / ("zstd" if which == "fixed" else "env-zstd")).write_text(
            f'#!/usr/bin/env bash\n: >"$FAKE_STATE/{which}-zstd-ran"\ncat "${{@: -1}}"\n', encoding="utf-8")
        # `load` reads the bundle to the end, as docker does: zstd must not die of SIGPIPE.
        (d / ("docker" if which == "fixed" else "env-docker")).write_text(
            f'#!/usr/bin/env bash\n: >"$FAKE_STATE/{which}-docker-ran"\n[[ $1 == load ]] && cat >/dev/null\n'
            f'exec "{tmp_path}/bin/docker" "$@"\n', encoding="utf-8")
    for f in (tools / "env-zstd", tools / "env-docker", fixed_bin / "zstd", fixed_bin / "docker"):
        f.chmod(0o755)
    env = {
        "PATH": f"{fixed_bin}:{os.environ.get('PATH', '')}",
        "AMASTAN_STACK_MANIFEST": str(tmp_path / "manifest.json"),
        "AMASTAN_STACK_IMAGES_DIR": str(images),
        "AMASTAN_STACK_LOADED_STAMP": str(tmp_path / "preload-done"),
        "AMASTAN_STACK_LIB_VERIFY": str(tools / "env-verify.sh"),
        "AMASTAN_STACK_ZSTD": str(tools / "env-zstd"),
        "AMASTAN_STACK_DOCKER": str(tools / "env-docker"),
    }
    return env, state


def test_stack_up_ignores_test_tools_and_verify_library_without_the_marker(tmp_path: Path) -> None:
    """The preload runs before the egress step: zstd, docker and the verify library are the fixed
    ones without the marker, and each ignored value is named."""
    _host_can_test_without_marker()
    env, _ = _image_load(tmp_path)
    # W9-SEC1: the fixed tools are absolute paths and the preload's manifest and bundles are at the
    # fixed state directory; the copy's are this test's fixed ones.
    fixed_state = tmp_path / "fixed-state"
    (fixed_state / "images").mkdir(parents=True)
    shutil.copy2(tmp_path / "manifest.json", fixed_state / "preloaded-images-manifest.json")
    shutil.copy2(tmp_path / "images/a.tar.zst", fixed_state / "images/a.tar.zst")
    fixed_bin = tmp_path / "tools/fixed-bin"
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, disposable_marker=False, extra_env=env,
                            fixed_tools={"docker": fixed_bin / "docker", "zstd": fixed_bin / "zstd", "state": fixed_state})
    for name in ("AMASTAN_STACK_LIB_VERIFY", "AMASTAN_STACK_ZSTD", "AMASTAN_STACK_DOCKER"):
        assert f"{name} from the environment ignored" in proc.stderr, proc.stderr[-2000:]
    for tool in ("verify-sourced", "zstd-ran", "docker-ran"):
        assert not (state / f"env-{tool}").exists(), f"env-{tool}: a test tool was used without the marker"
        assert (state / f"fixed-{tool}").exists(), f"fixed-{tool}: the fixed tool was not used"


def test_stack_up_honours_test_tools_and_verify_library_with_the_marker(tmp_path: Path) -> None:
    env, _ = _image_load(tmp_path)
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, extra_env=env)
    assert proc.returncode == 0, proc.stderr[-2000:]
    for tool in ("verify-sourced", "zstd-ran", "docker-ran"):
        assert (state / f"env-{tool}").exists(), f"env-{tool}: under the marker the test tool is used"
        assert not (state / f"fixed-{tool}").exists()


def _up_argv(state: Path) -> list[str]:
    calls = (state / "calls.log").read_text(encoding="utf-8").splitlines() if (state / "calls.log").exists() else []
    ups = [c.split() for c in calls if re.search(r"\bup -d\b", c)]
    assert ups, f"compose up never ran: {calls}"
    return ups[-1]


def _overlay_words(argv: list[str]) -> list[str]:
    """Every word that names the overlay, its family or one of the test's aliases."""
    return [w for w in argv if "mgmt-egress" in w or "eg-sym.yml" in w or "eg-hard.yml" in w]


def _files(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-f"]


def test_stack_up_appends_the_overlay_last_after_verify_and_ignores_the_lab_marker(tmp_path: Path) -> None:
    """R4g item 3: the marker is present and ignored; verify --baseline passed in this start."""
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0)
    assert proc.returncode == 0, proc.stderr[-2000:]
    fw_log = state / "fw.log"
    assert fw_log.exists() and "verify --baseline" in fw_log.read_text(encoding="utf-8"), "stack-up must run verify --baseline itself"
    files = _files(_up_argv(state))
    assert files.count(OVERLAY) == 1 and files[-1] == OVERLAY, f"the overlay is the last -f, once: {files}"
    prepared = (state / "prepare-argv").read_text(encoding="utf-8").split()
    assert _files(prepared) == files, "the prepare step's staged start and up use the same argv"
    assert (tmp_path / "run/egress").is_dir()


@pytest.mark.parametrize("runtime_switch", [False, True], ids=["baked_overlay", "baked_overlay_and_switch"])
@pytest.mark.parametrize("form", FORM_IDS)
def test_stack_up_strips_a_baked_overlay_when_verify_fails(tmp_path: Path, runtime_switch: bool, form: str) -> None:
    """A runtime.env (or hand edit) that carries the overlay, in any form (R4h: the same cleaned-path
    match as the deploy step), even with AMASTAN_MGMT_EGRESS=on, does not add the bridge members
    when this start did not verify. The log names it."""
    proc, state = _stack_up(tmp_path, baked=form, verify_rc=1, runtime_switch=runtime_switch)
    argv = _up_argv(state)
    assert not _overlay_words(argv), f"baked overlay kept without a verified baseline: {argv}"
    assert "management egress off" in proc.stderr, proc.stderr[-2000:]


@pytest.mark.parametrize("form", ["plain", "absolute", "long_flag_eq", "symlink_alias", "hardlink_alias"])
def test_stack_up_keeps_one_overlay_when_baked_and_verified(tmp_path: Path, form: str) -> None:
    proc, state = _stack_up(tmp_path, baked=form, verify_rc=0)
    assert proc.returncode == 0, proc.stderr[-2000:]
    argv = _up_argv(state)
    assert _overlay_words(argv) == [OVERLAY] and _files(argv)[-1] == OVERLAY, argv


def test_stack_up_refuses_an_overlay_form_it_cannot_parse(tmp_path: Path) -> None:
    proc, state = _stack_up(tmp_path, baked=["-f" + OVERLAY], verify_rc=0)  # joined short form: not parsed
    assert proc.returncode != 0 and "mgmt_egress_overlay_unparsed" in proc.stderr, proc.stderr[-2000:]
    assert not (state / "calls.log").exists() or " up " not in (state / "calls.log").read_text(encoding="utf-8")


def test_stack_up_order_and_no_marker() -> None:
    lines = _code_lines(STACK_UP)
    text = "\n".join(lines)
    assert "lab-appliance" not in text and "LAB_MARKER" not in text, "image boxes never read the lab marker"
    assert "prep_require_host_firewall" not in text, "the deploy-only prep (it reads the marker) is never called here"
    read = _idx(lines, r'^\s*read -r -a COMPOSE <<<"\$SWG_COMPOSE_CMD"')
    sso = _idx(lines, r"^\s*COMPOSE\+=\(--profile sso\)")
    verify = _idx(lines, r"verify --baseline")
    append = _idx(lines, r"^\s*COMPOSE\+=\(-f " + re.escape(OVERLAY) + r"\)")
    strip = [i for i in _idx(lines, r"mgmt-egress\.yml") if i not in append]
    prepare = _idx(lines, r"^\s*amastan_stack_prepare\s*$")
    up = _idx(lines, r'^\s*"\$\{COMPOSE\[@\]\}" up -d')
    assert read and sso and strip and verify and append and prepare and up, (read, sso, strip, verify, append, prepare, up)
    assert read[0] < strip[0] < verify[0] < append[0] < prepare[0] < up[0], "read, strip, verify, append, prepare, up"
    assert len(append) == 1 and _guarded_after_verify(lines, verify[0], append[0])


def _guarded_after_verify(lines: list[str], verify: int, append: int) -> bool:
    """The append is in the success branch of the verify (``if ... verify --baseline; then``)."""
    return bool(re.search(r"^\s*if\b.*verify --baseline.*;\s*then\s*$", lines[verify])) and not any(
        re.search(r"^\s*(else|fi)\b", line) for line in lines[verify + 1 : append]
    )


def test_the_stack_unit_still_refuses_to_start_without_the_baseline() -> None:
    """Guard (passes before by design): R4g item 3, ExecStartPre is not softened. No '-' prefix,
    no condition on the lab marker: a box that cannot verify does not start (r1.1.0)."""
    text = STACK_DROPIN.read_text(encoding="utf-8")
    pre = re.findall(r"(?m)^ExecStartPre=(.*)$", text)
    assert pre == ["/opt/amastan/packaging/host/firewall/amastan-host-firewall.sh verify --baseline"], pre
    assert "lab-appliance" not in text and "Condition" not in text


# ---------- item 4: the install restarts the firewall unit ----------


def test_the_image_install_restarts_the_host_firewall_after_daemon_reload() -> None:
    """Next to 01-install-amastan-host.sh:334. Restart (try-restart allowed: a no-op at image
    build, where the unit is not running yet), after daemon-reload and the enable; not hidden."""
    lines = _code_lines(INSTALL)
    reload_ = _idx(lines, r"^\s*systemctl daemon-reload\s*$")
    enable = _idx(lines, r"^\s*systemctl enable amastan-host-firewall\.service\b")
    restart = _idx(lines, r"^\s*systemctl (try-)?restart amastan-host-firewall\.service\b")
    assert reload_ and enable and restart, (reload_, enable, restart)
    assert reload_[0] < restart[0] and enable[0] < restart[0]
    assert "|| true" not in lines[restart[0]] and "2>/dev/null" not in lines[restart[0]], "a failed restart is not hidden"


# ---------- rereview5-a P3: baseline_live needs the drop too ----------

FAKE_IPTABLES = r"""#!/usr/bin/env bash
[[ "$1" == -S ]] || exit 1
case "$2" in
  INPUT) printf -- '-P INPUT DROP\n-A INPUT -j AMASTAN-IN\n' ;;
  AMASTAN-FWD)
    printf -- '-N AMASTAN-FWD\n-A AMASTAN-FWD -m conntrack --ctstate DNAT -j DROP\n'
    [[ -z ${FAKE_EGRESS_DROP:-} ]] || printf -- '-A AMASTAN-FWD -i amastan-mgmt0 -j DROP\n' ;;
  DOCKER-USER) printf -- '-N DOCKER-USER\n-A DOCKER-USER -m comment --comment amastan-fwd-1 -j AMASTAN-FWD\n-A DOCKER-USER -j RETURN\n' ;;
  *) exit 1 ;;
esac
"""


@pytest.mark.parametrize("drop", [False, True], ids=["no_egress_drop", "egress_drop"])
def test_recovery_baseline_requires_the_mgmt_egress_drop(tmp_path: Path, drop: bool) -> None:
    """The real ``baseline_live`` (sourced from the script's definitions, before its dispatch).
    The ``egress_drop`` case passes before by design (guard)."""
    text = FW_REAL.read_text(encoding="utf-8")
    defs = tmp_path / "fw-defs.sh"
    defs.write_text(text[: text.index("\n[[ $# -ge 1 ]] || usage")] + "\n", encoding="utf-8")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "iptables").write_text(FAKE_IPTABLES, encoding="utf-8")
    (bin_ / "iptables").chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_}:{os.environ.get('PATH', '')}", "AMASTAN_HOST_FIREWALL_STATE_DIR": str(tmp_path / "s")}
    if drop:
        env["FAKE_EGRESS_DROP"] = "1"
    proc = subprocess.run(
        ["bash", "-c", 'source "$1"; if baseline_live; then echo live; else echo not_live; fi', "bash", str(defs)],
        env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.stdout.strip() == ("live" if drop else "not_live"), proc.stdout + proc.stderr[-1500:]


# ---------- R4j: the content check is the gate (the strip is hygiene) ----------

GATE = "amastan_mgmt_egress_gate"

MODEL_OFF = {"name": "t", "services": {"siem-exporter": {"networks": {"swg-network": None}}, "keycloak": {"networks": {"keycloak-internal": None}}}}
MODEL_ON = {
    "name": "t",
    "networks": {"mgmt-egress": {"name": "t_mgmt-egress", "driver": "bridge", "driver_opts": {"com.docker.network.bridge.name": "amastan-mgmt0"}}},
    "services": {"siem-exporter": {"networks": {"mgmt-egress": {"gw_priority": 100}, "swg-network": None}},
                 "keycloak": {"networks": {"mgmt-egress": {"gw_priority": 100}, "keycloak-internal": None}}},
}
# A copy of the overlay under an unrelated name and an unrelated network key: same bridge.
MODEL_COPY = {
    "name": "t",
    "networks": {"extra": {"name": "t_extra", "driver_opts": {"com.docker.network.bridge.name": "amastan-mgmt0"}}},
    "services": {"siem-exporter": {"networks": {"extra": {"gw_priority": 100}}}},
}
# Membership of a network called mgmt-egress (no bridge option): still the family.
MODEL_MEMBER_ONLY = {"name": "t", "services": {"keycloak": {"networks": {"mgmt-egress": None}}}}
# The switch is on but the exporter is not a member: the overlay is not what was rendered.
MODEL_NO_MEMBER = {"name": "t", "networks": MODEL_ON["networks"], "services": {"siem-exporter": {"networks": {"swg-network": None}}}}


def _gate(
    tmp_path: Path,
    model: object | None,
    switch: str | None,
    *,
    render_rc: int = 0,
    raw: str | None = None,
    inspect: dict[str, object] | None = None,
    inspect_rc: int = 0,
) -> subprocess.CompletedProcess[str]:
    """The gate as the start paths call it: the final argv as words; docker renders the model.
    ``inspect``: what `docker network inspect <name>` prints per network name (R4k)."""
    import json as _json

    bin_ = tmp_path / "gate-bin"
    bin_.mkdir(exist_ok=True)
    out = raw if raw is not None else _json.dumps(model)
    (tmp_path / "model.json").write_text(out, encoding="utf-8")
    nets = tmp_path / "gate-nets"
    nets.mkdir(exist_ok=True)
    for name, body in (inspect or {}).items():
        (nets / name).write_text(_json.dumps(body), encoding="utf-8")
    (bin_ / "docker").write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$*" >>{str(tmp_path / "gate-calls.log")!r}\n'
        'if [[ $1 == network && $2 == inspect ]]; then\n'
        f'  (({inspect_rc})) && {{ echo "inspect failed" >&2; exit {inspect_rc}; }}\n'
        f'  n=${{!#}}; [[ -f {str(nets)!r}/$n ]] || {{ echo "Error: No such network: $n" >&2; exit 1; }}\n'
        f'  cat {str(nets)!r}/"$n"; exit 0\n'
        "fi\n"
        f'[[ " $* " == *" config "* ]] || exit 0\ncat {str(tmp_path / "model.json")!r}\nexit {render_rc}\n',
        encoding="utf-8",
    )
    (bin_ / "docker").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"}
    env["PATH"] = f"{bin_}:{env.get('PATH', '')}"
    if switch is not None:
        env["AMASTAN_MGMT_EGRESS"] = switch
    words = (BASE_ARGV + " -f /srv/elsewhere/extra.yml").split()
    return subprocess.run(
        ["bash", "-c", 'set -euo pipefail; ROOT=$1; shift; LIB=$1; shift; log() { echo "log: $*" >&2; }; '
         'die() { echo "die: $*" >&2; exit 1; }; source "$LIB"; ' + GATE + ' "$@"', "bash", str(tmp_path), str(LIB), *words],
        env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


@pytest.mark.parametrize("model", [MODEL_COPY, MODEL_ON, MODEL_MEMBER_ONLY], ids=["copy_unrelated_name", "full_overlay", "member_only"])
def test_the_gate_refuses_mgmt_egress_while_the_switch_is_off(tmp_path: Path, model: object) -> None:
    """R4j: a copy of the overlay under an unrelated name, with the switch off, is refused: the
    rendered model has the amastan-mgmt0 bridge (or a mgmt-egress member)."""
    proc = _gate(tmp_path, model, "off")
    assert proc.returncode != 0 and "mgmt_egress_without_baseline" in proc.stderr, proc.stderr[-1500:]
    calls = (tmp_path / "gate-calls.log").read_text(encoding="utf-8")
    assert "config" in calls and "--format json" in calls, "the gate renders the final argv as JSON"


@pytest.mark.parametrize("model", [MODEL_OFF, MODEL_NO_MEMBER], ids=["no_bridge", "exporter_not_member"])
def test_the_gate_refuses_a_missing_overlay_while_the_switch_is_on(tmp_path: Path, model: object) -> None:
    proc = _gate(tmp_path, model, "on")
    assert proc.returncode != 0 and "mgmt_egress_overlay_missing" in proc.stderr, proc.stderr[-1500:]


@pytest.mark.parametrize("switch,model", [("off", MODEL_OFF), (None, MODEL_OFF), ("on", MODEL_ON)], ids=["clean_off", "clean_unset", "clean_on"])
def test_a_clean_model_passes_the_gate(tmp_path: Path, switch: str | None, model: object) -> None:
    proc = _gate(tmp_path, model, switch)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "config" in (tmp_path / "gate-calls.log").read_text(encoding="utf-8"), "the gate rendered the argv"


@pytest.mark.parametrize("case", ["render_rc", "not_json", "empty"])
def test_a_render_failure_fails_the_start(tmp_path: Path, case: str) -> None:
    """No fallback: a model the gate cannot read is a failed start."""
    if case == "render_rc":
        proc = _gate(tmp_path, MODEL_OFF, "off", render_rc=1)
    else:
        proc = _gate(tmp_path, None, "off", raw="not json" if case == "not_json" else "")
    assert proc.returncode != 0 and "mgmt_egress_render_failed" in proc.stderr, proc.stderr[-1500:]


def test_stack_up_refuses_a_copied_overlay_while_off(tmp_path: Path) -> None:
    """R4j through the real amastan-stack-up: a copy of the overlay under an unrelated name is not
    stripped (the strip cannot know it); verify fails, so the switch is off; the render shows the
    bridge; the start is refused before any up."""
    copy = tmp_path / "elsewhere/extra.yml"
    copy.parent.mkdir()
    copy.write_text(OVERLAY_BODY, encoding="utf-8")
    proc, state = _stack_up(tmp_path, baked=["-f", str(copy)], verify_rc=1)
    calls = (state / "calls.log").read_text(encoding="utf-8") if (state / "calls.log").exists() else ""
    assert proc.returncode != 0 and "mgmt_egress_without_baseline" in proc.stderr, proc.stderr[-2000:]
    assert not re.search(r"\bup\b", calls), f"a container start ran before the gate: {calls}"


def test_stack_up_refuses_the_switch_on_without_the_overlay(tmp_path: Path) -> None:
    """Verify passes, the overlay is appended, but the file no longer defines the bridge."""
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=0, overlay_body="{}\n")
    assert proc.returncode != 0 and "mgmt_egress_overlay_missing" in proc.stderr, proc.stderr[-2000:]


def test_stack_up_starts_on_a_clean_off(tmp_path: Path) -> None:
    proc, state = _stack_up(tmp_path, baked=None, verify_rc=1)
    assert proc.returncode == 0, proc.stderr[-2000:]
    calls = (state / "calls.log").read_text(encoding="utf-8")
    assert "config --format json" in calls and re.search(r"\bup -d\b", calls), calls
    assert calls.index("config --format json") < calls.index("up -d"), "rendered and checked before up"


def test_every_start_path_gates_before_its_first_container_start() -> None:
    """Static order: HA deploy and layout deploy run the gate after the egress step and before the
    first compose build/up; amastan_stack_prepare runs it once the secrets files exist and before
    its first compose step; amastan-stack-up runs it again right before its final up."""
    ha = _code_lines(HA)
    step, gate = _idx(ha, EGRESS_STEP), _idx(ha, r"^\s*" + GATE + r"\b")
    first = _idx(ha, r"^\s*\$\{HA_COMPOSE\}\s.*\b(build|up)\b")
    assert step and gate and first and step[0] < gate[0] < first[0], ("HA", step, gate, first)
    dep = _code_lines(DEPLOY)
    step, gate = _idx(dep, EGRESS_STEP), _idx(dep, r"^\s*" + GATE + r"\b")
    first = _idx(dep, r"^\s*\$\{COMPOSE_CMD\}\s.*\bup\b")
    assert step and gate and first and step[0] < gate[0] < first[0], ("deploy-appliance", step, gate, first)
    lib = LIB.read_text(encoding="utf-8")
    body = re.search(r"(?ms)^amastan_stack_prepare\(\) \{\n(.*?)^\}", lib)
    assert body, "amastan_stack_prepare not found"
    b = body.group(1)
    secrets, g, tls = b.find("prep_write_service_secrets"), b.find(GATE), b.find("prep_tls\n")
    assert 0 <= secrets < g < tls, "prepare: secrets written, then the gate, then the first compose step"
    su = _code_lines(STACK_UP)
    gate, up = _idx(su, r"^\s*" + GATE + r' "\$\{COMPOSE\[@\]\}"'), _idx(su, r'^\s*"\$\{COMPOSE\[@\]\}" up -d')
    assert gate and up and gate[-1] < up[0], ("stack-up", gate, up)


# ---------- R4k: external networks, names, list form, HA re-gate ----------

# Shape checked on the host with a real `docker compose config --format json` (§14.18.2): an
# external network keeps `name` and `external: true` and has no `driver_opts`.
MODEL_EXTERNAL = {
    "name": "t",
    "networks": {"x": {"name": "sneaky-eg", "ipam": {}, "external": True}},
    "services": {"keycloak": {"networks": {"x": None}}},
}
INSPECT_MGMT0 = {"sneaky-eg": [{"Name": "sneaky-eg", "Driver": "bridge", "Options": {"com.docker.network.bridge.name": "amastan-mgmt0"}}]}
INSPECT_PLAIN = {"sneaky-eg": [{"Name": "sneaky-eg", "Driver": "bridge", "Options": {}}]}
MODEL_NAMED_MGMT0 = {
    "name": "t",
    "networks": {"x": {"name": "amastan-mgmt0", "ipam": {}}},
    "services": {"keycloak": {"networks": {"x": None}}},
}
MODEL_LIST_FORM = {"name": "t", "networks": MODEL_ON["networks"], "services": {"keycloak": {"networks": ["mgmt-egress"]}}}


def _inspected(tmp_path: Path) -> list[str]:
    log = tmp_path / "gate-calls.log"
    return [c for c in log.read_text(encoding="utf-8").splitlines() if c.startswith("network inspect")] if log.exists() else []


def test_an_external_pre_made_mgmt0_bridge_is_refused_while_off(tmp_path: Path) -> None:
    """R4k item 1: compose shows no driver_opts for an external network; the gate inspects it."""
    proc = _gate(tmp_path, MODEL_EXTERNAL, "off", inspect=INSPECT_MGMT0)
    assert proc.returncode != 0 and "mgmt_egress_without_baseline" in proc.stderr, proc.stderr[-1500:]
    assert any(c.split()[-1] == "sneaky-eg" for c in _inspected(tmp_path)), "every external network is inspected by name"


def test_a_network_named_amastan_mgmt0_is_refused_while_off(tmp_path: Path) -> None:
    proc = _gate(tmp_path, MODEL_NAMED_MGMT0, "off")
    assert proc.returncode != 0 and "mgmt_egress_without_baseline" in proc.stderr, proc.stderr[-1500:]


@pytest.mark.parametrize("how", ["inspect_rc", "not_found", "not_an_array"])
def test_an_external_network_inspect_failure_fails_closed(tmp_path: Path, how: str) -> None:
    if how == "inspect_rc":
        proc = _gate(tmp_path, MODEL_EXTERNAL, "off", inspect=INSPECT_PLAIN, inspect_rc=1)
    elif how == "not_found":
        proc = _gate(tmp_path, MODEL_EXTERNAL, "off", inspect={})
    else:
        proc = _gate(tmp_path, MODEL_EXTERNAL, "off", inspect={"sneaky-eg": "not json"})
    assert proc.returncode != 0 and "mgmt_egress_render_failed" in proc.stderr, proc.stderr[-1500:]


def test_a_plain_external_network_passes_while_off(tmp_path: Path) -> None:
    """The external check reads the inspect, it does not refuse every external network."""
    proc = _gate(tmp_path, MODEL_EXTERNAL, "off", inspect=INSPECT_PLAIN)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _inspected(tmp_path), "the external network was inspected"


def test_list_form_membership_is_refused_while_off(tmp_path: Path) -> None:
    """R4k item 3: `networks: [mgmt-egress]` (list form) is membership too."""
    proc = _gate(tmp_path, MODEL_LIST_FORM, "off")
    assert proc.returncode != 0 and "mgmt_egress_without_baseline" in proc.stderr, proc.stderr[-1500:]


def test_the_gate_inherits_the_callers_environment(tmp_path: Path) -> None:
    """R4k item 3: render and up see the same compose environment (COMPOSE_PROFILES, ...)."""
    log = tmp_path / "gate-env.log"
    bin_ = tmp_path / "gate-bin"
    bin_.mkdir()
    (tmp_path / "model.json").write_text(json.dumps(MODEL_OFF), encoding="utf-8")
    (bin_ / "docker").write_text(
        "#!/usr/bin/env bash\n"
        f'[[ " $* " == *" config "* ]] && printf "%s|%s\\n" "${{COMPOSE_PROFILES-unset}}" "${{COMPOSE_FILE-unset}}" >>{str(log)!r}\n'
        f'cat {str(tmp_path / "model.json")!r}\n',
        encoding="utf-8",
    )
    (bin_ / "docker").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"}
    env.update(PATH=f"{bin_}:{env.get('PATH', '')}", COMPOSE_PROFILES="sso,appliance", COMPOSE_FILE="x.yml")
    proc = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; ROOT=$1; shift; LIB=$1; shift; log() { :; }; die() { echo "die: $*" >&2; exit 1; }; '
         'source "$LIB"; ' + GATE + ' "$@"', "bash", str(tmp_path), str(LIB), *BASE_ARGV.split()],
        env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert log.exists() and log.read_text(encoding="utf-8").splitlines() == ["sso,appliance|x.yml"], "the render must see the caller's environment"


def test_ha_regates_immediately_before_its_first_build_or_up() -> None:
    """R4k item 2: like stack-up, HA runs the gate again as the code line right before its first
    `${HA_COMPOSE} build|up` (the build window after the first gate is not trusted)."""
    ha = _code_lines(HA)
    first = _idx(ha, r"^\s*\$\{HA_COMPOSE\}\s.*\b(build|up)\b")
    gates = _idx(ha, r"^\s*" + GATE + r"\b")
    assert first and len([g for g in gates if g < first[0]]) >= 2, ("HA needs the early gate and the re-gate", gates, first)
    code_between = [ha[i] for i in range(max(g for g in gates if g < first[0]) + 1, first[0]) if ha[i].strip()]
    assert not code_between, f"code runs between the re-gate and the first build/up: {code_between}"
