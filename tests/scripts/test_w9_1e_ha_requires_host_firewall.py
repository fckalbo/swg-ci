"""W9-1e R4c: the management egress needs the host firewall on every layout, HA included.

Design: docs/design/w9-1-siem-tls.md §14.12. Written before the code: must fail on deb4bd4e's base
(6c46734a has neither the function nor the unit lines).

- The packed image installs ``amastan-host-firewall.service`` (01-install-amastan-host.sh:291-301)
  and ``amastan-stack.service`` refuses to start without its baseline. The HA deploy paths
  (``deploy-lab-appliance-ha.sh``, ``deploy-appliance.sh``) did not check it: on a box without the
  firewall nothing writes the egress state and nothing SNATs ``amastan-mgmt0``.
- New ``prep_require_host_firewall`` (lib-stack-prepare.sh, W9-1's) stops the deploy with a named
  error before any ``up``: ``host_firewall_missing:<script|unit:<name>|egress_dir|baseline>``.
  So no ``mgmt-egress`` member (exporter, Keycloak) is ever started without the SNAT rules.
- The firewall unit creates ``/run/amastan/egress`` (``RuntimeDirectory=``) before Docker and the
  stack start, so the exporter's read-only directory mount never makes Docker create it.
Run with fake ``systemctl`` and a fake firewall script: nothing on the host is read or changed.

R4e (design §14.13): ``refuse_lab`` stays, so the firewall never loads on the founder's lab.
- R4f: no flag. The lab path is selected only by the lab marker ``/etc/amastan/lab-appliance``
  (the condition ``refuse_lab`` uses): there ``prep_require_host_firewall`` does not require the
  firewall and sets ``AMASTAN_MGMT_EGRESS=off`` (no mgmt-egress overlay; exporter held with
  ``lab_no_host_firewall``). Without the marker and without the firewall the deploy stops. Any
  option is refused. ``AMASTAN_MGMT_EGRESS`` is set by the prep only: an inherited value is
  ignored and logged.
- Otherwise it sets ``AMASTAN_MGMT_EGRESS=on`` once everything verifies.
- ``verify --baseline`` (the real script) fails unless ``AMASTAN-FWD`` drops ``-i amastan-mgmt0``.
- ``--print-compose`` never runs the prep; ``amastan-stack-up`` (every start, also after an update)
  creates ``/run/amastan/egress`` and turns the overlay on only after ``verify --baseline``.
- The state file is written by ``amastan-egress-state-write``: 0644 in a 0755 directory, atomic.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
# Ruling W9-1 TEST-OVERRIDES: AMASTAN_HOST_FIREWALL_SCRIPT / AMASTAN_MGMT_EGRESS_DIR are test-gated
# (amastan-test-env-vars.list), honoured only under the disposable-VM marker that the start reads
# with scripts/productization/amastan-test-env.sh. The runs that set them stage it with
# with_disposable_marker.sh; the tree under test carries the helper as the image does.
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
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
UNIT = ROOT / "packaging/image/files/amastan-host-firewall.service"
DEPLOYS = [ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh", ROOT / "scripts/appliance/deploy-appliance.sh"]
UNITS = ("amastan-host-firewall.service", "amastan-host-firewall-check.timer")

FAKE_SYSTEMCTL = r"""#!/usr/bin/env bash
# is-enabled [--quiet] <unit>: enabled when the unit is listed in $FAKE_ENABLED.
[[ "$1" == is-enabled ]] || { echo "fake systemctl: unexpected $*" >&2; exit 98; }
unit="${@: -1}"
case " ${FAKE_ENABLED:-} " in *" $unit "*) [[ " $* " == *" --quiet "* ]] || echo enabled; exit 0 ;; esac
[[ " $* " == *" --quiet "* ]] || echo disabled
exit 1
"""

FAKE_FW = r"""#!/usr/bin/env bash
[[ "$1 $2" == "verify --baseline" ]] || { echo "fake firewall: unexpected $*" >&2; exit 98; }
exit "${FAKE_BASELINE_RC:-0}"
"""


def _setup(tmp_path: Path) -> dict[str, str]:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    sc = bin_ / "systemctl"
    sc.write_text(FAKE_SYSTEMCTL, encoding="utf-8")
    sc.chmod(0o755)
    fw = tmp_path / "amastan-host-firewall.sh"
    fw.write_text(FAKE_FW, encoding="utf-8")
    fw.chmod(0o755)
    egress = tmp_path / "run-amastan" / "egress"
    egress.mkdir(parents=True)
    return {
        "PATH": f"{bin_}:{os.environ.get('PATH', '')}",
        "AMASTAN_HOST_FIREWALL_SCRIPT": str(fw),
        "AMASTAN_MGMT_EGRESS_DIR": str(egress),
        "FAKE_ENABLED": " ".join(UNITS),
        "FAKE_BASELINE_RC": "0",
        "AMASTAN_LAB_MARKER": str(tmp_path / "no-lab-marker"),  # never the host's marker
    }


def _require(
    env: dict[str, str], *args: str, inherited: str | None = None, marker: bool = True, rogue_helper: Path | None = None
) -> subprocess.CompletedProcess[str]:
    """Runs the check, then prints the overlay switch it left (AMASTAN_MGMT_EGRESS).
    ``inherited``: an AMASTAN_MGMT_EGRESS value already in the operator's environment.
    ``rogue_helper``: $ROOT's test-env helper says "overrides on" and touches this file when used."""
    root = Path(env["AMASTAN_MGMT_EGRESS_DIR"]).parents[1] / "stack-root"
    root.mkdir(exist_ok=True)
    _give_helper(root)
    if rogue_helper is not None:
        (root / "scripts/productization/amastan-test-env.sh").write_text(
            f'amastan_test_env_overrides_active() {{ : >"{rogue_helper}"; return 0; }}\n', encoding="utf-8"
        )
    return subprocess.run(
        ([str(WITH_MARKER)] if marker else []) + ["bash", "-c", 'set -euo pipefail; ROOT=$1; shift; LIB=$1; shift; log() { echo "log: $*" >&2; }; '
         'die() { echo "die: $*" >&2; exit 1; }; source "$LIB"; prep_require_host_firewall "$@"; '
         'echo "AMASTAN_MGMT_EGRESS=${AMASTAN_MGMT_EGRESS:-unset}"', "bash", str(root), str(LIB), *args],
        env={**{k: v for k, v in {**os.environ, **env}.items() if k != "AMASTAN_MGMT_EGRESS"},
             **({"AMASTAN_MGMT_EGRESS": inherited} if inherited is not None else {})},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip


def test_without_the_marker_the_check_uses_the_fixed_firewall_path(tmp_path: Path) -> None:
    """Ruling W9-1 TEST-OVERRIDES: the test firewall (which would pass) is ignored without the
    marker; the fixed path is checked, absent here, so the deploy stops."""
    _host_can_test_without_marker()
    proc = _require(_setup(tmp_path), marker=False)
    assert proc.returncode != 0, "a test firewall path must not pass the check without the marker"
    assert "host_firewall_missing:script" in proc.stderr, proc.stderr[-1500:]
    assert "AMASTAN_HOST_FIREWALL_SCRIPT from the environment ignored" in proc.stderr, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=on" not in proc.stdout


def test_the_marker_check_never_uses_a_helper_from_root(tmp_path: Path) -> None:
    """Ruling W9-1 GATE-ROOT: the marker switch comes from the fixed install path, else the copy in
    the library's own tree; never from $ROOT. A ROOT whose helper says "overrides on" changes
    nothing without the marker: the test firewall is still ignored."""
    _host_can_test_without_marker()
    env = _setup(tmp_path)
    root = Path(env["AMASTAN_MGMT_EGRESS_DIR"]).parents[1] / "stack-root"
    sentinel = tmp_path / "rogue-helper-used"
    proc = _require(env, marker=False, rogue_helper=sentinel)
    assert not sentinel.exists(), "the marker check used the helper under $ROOT"
    assert proc.returncode != 0, "a helper under $ROOT must not turn the test overrides on"
    assert "AMASTAN_HOST_FIREWALL_SCRIPT from the environment ignored" in proc.stderr, proc.stderr[-1500:]
    assert root.is_dir()


def test_a_box_with_the_host_firewall_passes(tmp_path: Path) -> None:
    proc = _require(_setup(tmp_path))
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=on" in proc.stdout, "R4e: the overlay is applied only after the check passes"


@pytest.mark.parametrize(
    "missing,reason",
    [
        ("script", "host_firewall_missing:script"),
        ("amastan-host-firewall.service", "host_firewall_missing:unit:amastan-host-firewall.service"),
        ("amastan-host-firewall-check.timer", "host_firewall_missing:unit:amastan-host-firewall-check.timer"),
        ("egress_dir", "host_firewall_missing:egress_dir"),
        ("baseline", "host_firewall_missing:baseline"),
    ],
)
def test_without_the_host_firewall_the_deploy_stops_with_a_named_error(tmp_path: Path, missing: str, reason: str) -> None:
    env = _setup(tmp_path)
    if missing == "script":
        Path(env["AMASTAN_HOST_FIREWALL_SCRIPT"]).unlink()
    elif missing == "egress_dir":
        Path(env["AMASTAN_MGMT_EGRESS_DIR"]).rmdir()
    elif missing == "baseline":
        env["FAKE_BASELINE_RC"] = "1"
    else:
        env["FAKE_ENABLED"] = " ".join(u for u in UNITS if u != missing)
    proc = _require(env)
    assert proc.returncode != 0, "no silent start without the host firewall"
    assert reason in proc.stderr, proc.stderr[-1500:]


# ---------- R4e item 1: the lab (refuse_lab stays) ----------


def _lab(env: dict[str, str], tmp_path: Path) -> dict[str, str]:
    marker = tmp_path / "lab-appliance"
    marker.write_text("", encoding="utf-8")
    return {**env, "AMASTAN_LAB_MARKER": str(marker)}


@pytest.mark.parametrize("firewall", ["absent", "files_present"])
def test_on_the_lab_the_deploy_runs_without_the_overlay(tmp_path: Path, firewall: str) -> None:
    """R4f: the lab marker alone selects the lab path (no flag). No host firewall is required, and
    the overlay stays off even if its files exist (refuse_lab means it never loads there). Named."""
    env = _lab(_setup(tmp_path), tmp_path)
    if firewall == "absent":
        Path(env["AMASTAN_HOST_FIREWALL_SCRIPT"]).unlink()
        env["FAKE_ENABLED"] = ""
    proc = _require(env)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=off" in proc.stdout, proc.stdout
    assert "lab_no_host_firewall" in proc.stderr, "the deploy log names why the egress is off"


def test_without_the_marker_a_test_lab_marker_is_ignored(tmp_path: Path) -> None:
    """Ruling W9-1 SHIPPED-ENV-OVERRIDES: AMASTAN_LAB_MARKER is test-gated. Without the disposable-VM
    marker a lab marker named in the environment does not select the lab path: the fixed one is
    read (absent here), so the firewall is required, and the deploy stops without it."""
    _host_can_test_without_marker()
    if Path("/etc/amastan/lab-appliance").exists():
        pytest.fail("this host has the lab marker: the without-marker case cannot verify here")
    proc = _require(_lab(_setup(tmp_path), tmp_path), marker=False)
    assert proc.returncode != 0, "a lab marker from the environment must not skip the firewall requirement"
    assert "AMASTAN_LAB_MARKER from the environment ignored" in proc.stderr, proc.stderr[-1500:]
    assert "lab_no_host_firewall" not in proc.stderr, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=off" not in proc.stdout


@pytest.mark.parametrize("option", ["--allow-lab", "--skip-host-firewall", "--force"])
def test_the_check_takes_no_option(tmp_path: Path, option: str) -> None:
    """R4f: RULES forbid a switch that weakens a check. Any option is an error, on a lab box too."""
    env = _lab(_setup(tmp_path), tmp_path)
    proc = _require(env, option)
    assert proc.returncode != 0, f"{option} must fail the deploy"
    assert f"unknown option {option}" in proc.stderr, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=" not in proc.stdout


@pytest.mark.parametrize("deploy", DEPLOYS, ids=lambda p: p.name)
def test_the_deploy_scripts_have_no_lab_switch(deploy: Path) -> None:
    text = deploy.read_text(encoding="utf-8")
    calls = re.findall(r"(?m)^\s*prep_require_host_firewall\b(.*)$", text)
    assert calls, f"{deploy.name}: prep_require_host_firewall is never called"
    assert all(c.strip() in ("", "||", "|| exit 1") or c.strip().startswith(("#", "||")) for c in calls), (
        f"{deploy.name}: the check is called with arguments: {calls}"
    )
    assert "allow-lab" not in text and "allow-lab" not in LIB.read_text(encoding="utf-8")


@pytest.mark.parametrize("inherited", ["on", "yes"])
def test_an_operator_set_egress_switch_is_ignored_without_the_firewall(tmp_path: Path, inherited: str) -> None:
    """R4f item 2: AMASTAN_MGMT_EGRESS comes from the prep only. An inherited 'on' neither skips
    the check nor survives it; the deploy log says it was ignored."""
    env = _setup(tmp_path)
    Path(env["AMASTAN_HOST_FIREWALL_SCRIPT"]).unlink()
    proc = _require(env, inherited=inherited)
    assert proc.returncode != 0 and "host_firewall_missing:script" in proc.stderr, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS from the environment ignored" in proc.stderr, proc.stderr[-1500:]


def test_an_operator_set_off_does_not_turn_a_verified_box_off(tmp_path: Path) -> None:
    """The other direction: the prep alone decides. A verified box gets the overlay even if the
    operator's shell carried AMASTAN_MGMT_EGRESS=off, and the log names the ignored value."""
    proc = _require(_setup(tmp_path), inherited="off")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=on" in proc.stdout, proc.stdout
    assert "AMASTAN_MGMT_EGRESS from the environment ignored" in proc.stderr, proc.stderr[-1500:]


def test_an_operator_set_egress_switch_is_ignored_on_the_lab(tmp_path: Path) -> None:
    env = _lab(_setup(tmp_path), tmp_path)
    proc = _require(env, inherited="on")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=off" in proc.stdout, "the lab stays off whatever the operator set"
    assert "AMASTAN_MGMT_EGRESS from the environment ignored" in proc.stderr, proc.stderr[-1500:]


def test_print_compose_never_runs_the_prep(tmp_path: Path) -> None:
    """R4e item 6: render only. The prep comes after the --print-compose exit, and a render with
    no host firewall at all (fake systemctl that records any call) succeeds without touching it."""
    lines = DEPLOYS[1].read_text(encoding="utf-8").splitlines()
    exit_at = next(i for i, line in enumerate(lines) if "PRINT_COMPOSE" in line and line.lstrip().startswith("if "))
    req = [i for i, line in enumerate(lines) if re.search(r"^\s*prep_require_host_firewall\b", line)]
    assert req and min(req) > exit_at, f"deploy-appliance.sh: prep at {[i + 1 for i in req]}, print exit at {exit_at + 1}"
    env = _setup(tmp_path)
    log = tmp_path / "systemctl.calls"
    sc = Path(env["PATH"].split(":", 1)[0]) / "systemctl"
    sc.write_text(f'#!/usr/bin/env bash\necho "$*" >> {str(log)!r}\nexit 1\n', encoding="utf-8")
    Path(env["AMASTAN_HOST_FIREWALL_SCRIPT"]).unlink()
    proc = subprocess.run(
        ["bash", str(DEPLOYS[1]), "--layout", "ha", "--print-compose"],
        cwd=ROOT, env={**os.environ, **env}, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "host_firewall_missing" not in proc.stderr
    assert not log.exists(), f"--print-compose called systemctl: {log.read_text() if log.exists() else ''}"


@pytest.mark.parametrize("deploy", DEPLOYS, ids=lambda p: p.name)
def test_each_ha_deploy_path_checks_the_host_firewall_before_any_up(deploy: Path) -> None:
    """Static order: the check runs before the first ``compose ... up``, on every layout the script
    starts (not only inside an ``ha`` branch), so the bridge members never start without SNAT."""
    lines = deploy.read_text(encoding="utf-8").splitlines()
    req = [i for i, line in enumerate(lines) if re.search(r"^\s*prep_require_host_firewall\b", line)]
    ups = [i for i, line in enumerate(lines) if re.search(r"\bup -d\b", line) and not line.lstrip().startswith(("#", "echo"))]
    assert ups, f"{deploy.name}: no up -d found to compare with"
    assert req, f"{deploy.name}: prep_require_host_firewall is never called"
    assert req[0] < ups[0], f"{deploy.name}: first up -d at line {ups[0] + 1} runs before the host firewall check"


def test_the_firewall_unit_creates_the_egress_state_directory() -> None:
    """R4c item 1: /run is a tmpfs, so the directory is made at every boot by the unit that runs
    before docker.service and amastan-stack.service; it outlives the oneshot."""
    text = UNIT.read_text(encoding="utf-8")
    service = text.split("[Service]", 1)[-1].split("[Install]", 1)[0]
    assert re.search(r"(?m)^RuntimeDirectory=amastan/egress$", service), "the unit must create /run/amastan/egress"
    assert re.search(r"(?m)^RuntimeDirectoryMode=0755$", service), "readable by the exporter (uid 10005), writable by root only"
    assert re.search(r"(?m)^RuntimeDirectoryPreserve=yes$", service), "a oneshot unit must not remove it when it ends"
    assert re.search(r"(?m)^Before=.*\bdocker\.service\b.*\bamastan-stack\.service\b", text), "made before Docker and the stack"


# ---------- R4e item 2: the real verify --baseline requires the mgmt-egress drop ----------

FW_REAL = ROOT / "packaging/host/firewall/amastan-host-firewall.sh"

FAKE_IPTABLES = r"""#!/usr/bin/env bash
# Read-only fake: answers -S for the three chains verify --baseline reads.
[[ "$1" == -S ]] || { echo "fake iptables: only -S" >&2; exit 1; }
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
def test_verify_baseline_requires_the_mgmt_egress_drop(tmp_path: Path, drop: bool) -> None:
    """The real script, read-only fake iptables. Today's baseline (INPUT DROP, one jump, DNAT drop,
    DOCKER-USER placement) is not enough: until SNAT is installed, -i amastan-mgmt0 must be dropped.
    The ``egress_drop`` case passes before by design (guard)."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    ipt = bin_ / "iptables"
    ipt.write_text(FAKE_IPTABLES, encoding="utf-8")
    ipt.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bin_}:{os.environ.get('PATH', '')}",
        "AMASTAN_HOST_FIREWALL_STATE_DIR": str(tmp_path / "state"),
        "AMASTAN_LAB_MARKER": str(tmp_path / "no-lab-marker"),
    }
    if drop:
        env["FAKE_EGRESS_DROP"] = "1"
    # W9-SEC1: the state directory and the lab marker are test-gated: the run is under the marker.
    proc = subprocess.run([str(WITH_MARKER), "bash", str(FW_REAL), "verify", "--baseline"], env=env, capture_output=True, text=True,
                          timeout=60)
    if drop:
        assert proc.returncode == 0, proc.stderr[-1500:]
    else:
        assert proc.returncode != 0, "a baseline that lets amastan-mgmt0 forward must not verify"
        assert "amastan-mgmt0" in proc.stderr, proc.stderr[-1500:]


# ---------- R4e item 5: after an update from r1.1.0 the directory exists before the first up ----------

STACK_UP = ROOT / "packaging/image/files/amastan-stack-up"


def test_every_stack_start_makes_the_egress_directory_and_gates_the_overlay_before_up() -> None:
    """An update restarts amastan-stack.service (update.StackRestart via amastan-priv), so
    amastan-stack-up runs before the first up after an r1.1.0 upgrade, even when the new firewall
    unit (RuntimeDirectory=) has not been restarted yet. It creates the directory 0755 itself, and
    sets AMASTAN_MGMT_EGRESS=on only after the firewall's verify --baseline passes."""
    lines = STACK_UP.read_text(encoding="utf-8").splitlines()

    def first(rx: str) -> int:
        hits = [i for i, line in enumerate(lines) if re.search(rx, line) and not line.lstrip().startswith("#")]
        assert hits, f"amastan-stack-up: nothing matches {rx}"
        return hits[0]

    up = first(r'"\$\{COMPOSE\[@\]\}" up -d')
    clear = first(r"^\s*(unset AMASTAN_MGMT_EGRESS|AMASTAN_MGMT_EGRESS=off)\b")
    # Ruling W9-1 TEST-OVERRIDES: the directory is the fixed path unless the marker allows the test one.
    # Ruling W9-1 GATE-BEFORE-SOURCE: resolved by the start's own gate, before the runtime is sourced.
    mk = first(r'install -d -m 0755 "\$_egress_dir"')
    gated = first(r"stack_test_gated_path AMASTAN_MGMT_EGRESS_DIR /run/amastan/egress\b")
    runtime = first(r'^source "\$RUNTIME"$')
    assert gated < runtime < mk, "the directory is resolved under the marker rule before the runtime is sourced"
    ver = first(r'"\$_egress_fw" verify --baseline')
    assert first(r"stack_test_gated_path AMASTAN_HOST_FIREWALL_SCRIPT /opt/amastan/packaging/host/firewall/amastan-host-firewall\.sh\b") < runtime < ver
    on = first(r"AMASTAN_MGMT_EGRESS=on")
    assert mk < up, "the directory is made before the first up"
    assert ver < on < up, "the overlay is turned on only after the baseline verifies, before up"
    assert clear < ver, "R4f: an inherited AMASTAN_MGMT_EGRESS is cleared before the check, never used"


# ---------- R4e item 4: the state file is 0644 in a 0755 directory, written atomically ----------

WRITER = ROOT / "packaging/host/firewall/amastan-egress-state-write"


def _write_state(path: Path, body: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", 'umask 077; exec "$1" "$2"', "bash", str(WRITER), str(path)],
        input=body, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


def test_the_state_writer_makes_a_file_the_exporter_can_read(tmp_path: Path) -> None:
    """Even under umask 077: directory 0755, file 0644 (uid 10005 reads it through the read-only
    directory mount), replaced by rename (a new inode), and garbage is refused with the old file kept."""
    path = tmp_path / "egress" / "mgmt-egress.json"
    first_body = '{"state": "ready", "src": "10.0.2.15", "iface": "ens3", "subnet": "172.31.4.0/28", "reason": null}'
    proc = _write_state(path, first_body)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert path.parent.stat().st_mode & 0o777 == 0o755, oct(path.parent.stat().st_mode)
    assert path.stat().st_mode & 0o777 == 0o644, oct(path.stat().st_mode)
    inode = path.stat().st_ino
    proc = _write_state(path, '{"state": "not_ready", "reason": "management_plane_closed"}')
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert path.stat().st_ino != inode, "replaced by an atomic rename, never rewritten in place"
    kept = path.read_text(encoding="utf-8")
    proc = _write_state(path, "{not json")
    assert proc.returncode != 0, "garbage is refused"
    assert path.read_text(encoding="utf-8") == kept, "the previous state stays"
    assert not [p for p in path.parent.iterdir() if p.name != path.name], "no temp file left behind"


def test_the_firewall_script_writes_the_state_through_the_writer() -> None:
    text = FW_REAL.read_text(encoding="utf-8")
    assert "amastan-egress-state-write" in text, "apply and refresh publish the state through the one writer"
