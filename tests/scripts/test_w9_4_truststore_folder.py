"""W9-4 ruling R3b item 5: the installer creates the Keycloak truststore folder.

keycloak and keycloak-init bind /var/lib/amastan/keycloak-truststore read-only (Q4). The image
install step creates it, and prep_dirs (stack-prepare at every Community start, and the HA deploy,
which calls prep_dirs before any compose up) creates it too. The HA path only creates the folder:
nothing is written into it, nothing is chowned, and no firewall step is added (the founder's lab
firewall is not touched).

Ruling W9-1 TEST-OVERRIDES (on the rebase onto W9-1): the test path AMASTAN_KEYCLOAK_TRUSTSTORE_DIR
is a folder prep_dirs creates as root, so it is test-gated like the library's other paths: on
amastan-test-env-vars.list, resolved through prep_test_gated_path when the library is sourced
(after the gate is readonly), readonly, and honoured only under the disposable-VM marker. The
prep_dirs cases below run under the marker (tests/productization/with_disposable_marker.sh).
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
FOLDER = "/var/lib/amastan/keycloak-truststore"
LIB = REPO / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
INSTALL = REPO / "packaging/image/scripts/01-install-amastan-host.sh"
HA_DEPLOY = REPO / "scripts/appliance/deploy-lab-appliance-ha.sh"
LIST = REPO / "appliance-cli/internal/diskencrypt/amastan-test-env-vars.list"
WITH_MARKER = REPO / "tests/productization/with_disposable_marker.sh"
HELPER = REPO / "scripts/productization/amastan-test-env.sh"
GATED = "AMASTAN_KEYCLOAK_TRUSTSTORE_DIR"


def test_the_compose_binds_this_folder() -> None:
    """Ruling W9-4 LITE: the two binds live in the company sign-in module (every layout but the
    Lite pack), never in the shared base, which the frozen Lite render also reads."""
    module = (REPO / "compose/modules/keycloak-broker.yml").read_text()
    assert module.count(f"{FOLDER}:/opt/amastan/truststore:ro") == 2
    assert FOLDER not in (REPO / "docker-compose.yml").read_text()


def test_the_image_install_step_creates_it() -> None:
    text = INSTALL.read_text()
    assert re.search(rf"^install -d -m 0755 {re.escape(FOLDER)}$", text, re.M), "01-install-amastan-host.sh"


def _run_prep_dirs(tmp_path: Path, folder: Path) -> subprocess.CompletedProcess[str]:
    root = tmp_path / "root"
    root.mkdir()
    script = f"""
set -euo pipefail
ROOT={root}
log() {{ echo "$*"; }}
die() {{ echo "ERROR: $*" >&2; exit 1; }}
source {LIB}
prep_fix_nonroot_ownership() {{ :; }}
prep_dirs
"""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TMPDIR": os.environ.get("TMPDIR", str(tmp_path)),
        "AMASTAN_KEYCLOAK_TRUSTSTORE_DIR": str(folder),
        "SWG_KERBEROS_DIR": str(tmp_path / "kerberos"),
    }
    # The test folder is a test-gated path: honoured only under the disposable-VM marker.
    argv = [str(WITH_MARKER), "bash", "-c", script]
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60, check=False)


def test_prep_dirs_creates_the_folder_empty_0755(tmp_path: Path) -> None:
    folder = tmp_path / "var/lib/amastan/keycloak-truststore"
    r = _run_prep_dirs(tmp_path, folder)
    assert r.returncode == 0, r.stderr
    assert folder.is_dir() and not any(folder.iterdir())
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755


def test_prep_dirs_keeps_what_is_in_the_folder(tmp_path: Path) -> None:
    folder = tmp_path / "truststore"
    folder.mkdir(mode=0o750)
    (folder / "corp-ca.pem").write_text("operator file\n")
    r = _run_prep_dirs(tmp_path, folder)
    assert r.returncode == 0, r.stderr
    assert (folder / "corp-ca.pem").read_text() == "operator file\n"


def test_prep_dirs_names_a_folder_it_cannot_create(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("a file where the parent should be\n")
    r = _run_prep_dirs(tmp_path, blocker / "keycloak-truststore")
    assert r.returncode == 0, r.stderr
    assert "WARNING" in r.stdout and "keycloak-truststore" in r.stdout


def test_the_truststore_step_only_creates_the_folder() -> None:
    lines = [ln.strip() for ln in LIB.read_text().splitlines() if "PREP_KEYCLOAK_TRUSTSTORE" in ln and not ln.strip().startswith("#")]
    assert lines, "lib-stack-prepare.sh has no truststore step"
    for ln in lines:
        assert not re.search(r"\b(chown|chmod|rm|cp|mv|nft|iptables|ufw|install-host-firewall)\b", ln), ln


def test_the_ha_deploy_runs_prep_dirs_before_any_compose_up_and_adds_no_firewall_step() -> None:
    text = HA_DEPLOY.read_text()
    first_up = text.index(" up -d")
    assert 0 <= text.index("prep_dirs") < first_up
    # The deploy script gets no step of its own for this: no folder line, so no firewall line.
    assert "keycloak-truststore" not in text and "TRUSTSTORE" not in text


# --- Ruling W9-1 TEST-OVERRIDES: the truststore test path is test-gated ---------------------------


def _code(path: Path) -> list[str]:
    """Lines with comments blanked, so indexes stay true and a comment never matches."""
    return ["" if line.lstrip().startswith("#") else line for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_truststore_test_path_is_read_only_through_the_gate() -> None:
    listed = {line.split("#", 1)[0].strip() for line in LIST.read_text(encoding="utf-8").splitlines()}
    assert GATED in listed, f"{GATED} is not on {LIST.name}"
    lines = _code(LIB)
    ro = [i for i, ln in enumerate(lines) if re.match(r"\s*readonly -f\b", ln) and re.search(r"\bprep_test_gated_path\b", ln)]
    assert len(ro) == 1, f"one readonly -f line for the gate: {ro}"
    name = re.compile(rf"(^|[^A-Z0-9_]){GATED}([^A-Z0-9_]|$)")
    reads = [i for i, ln in enumerate(lines) if name.search(ln)]
    assert reads, f"lib-stack-prepare.sh no longer reads {GATED}: update this test with the code"
    want = rf"^PREP_KEYCLOAK_TRUSTSTORE=\$\(prep_test_gated_path {GATED} {re.escape(FOLDER)}\)$"
    for i in reads:
        assert re.match(want, lines[i]), f"lib-stack-prepare.sh:{i + 1} reads {GATED} outside the gate: {lines[i].strip()}"
        assert i > ro[0], f"lib-stack-prepare.sh:{i + 1} resolves {GATED} before the gate is readonly"
    assert any(re.match(r"^readonly\b.*\bPREP_KEYCLOAK_TRUSTSTORE\b", ln) for ln in lines[reads[-1]:]), \
        "PREP_KEYCLOAK_TRUSTSTORE is not readonly"


def _no_marker() -> None:
    probe = subprocess.run(["bash", "-c", 'source "$1" && amastan_prod_disposable_marker_valid', "bash", str(HELPER)])
    if probe.returncode == 0:
        pytest.fail("this host has a valid disposable-VM marker: the without-marker case cannot verify here")


def _resolve(tmp_path: Path, value: str, *, marker: bool) -> subprocess.CompletedProcess[str]:
    root = tmp_path / "root"
    root.mkdir()
    script = f"""
set -euo pipefail
ROOT={root}
log() {{ echo "log: $*" >&2; }}
die() {{ echo "die: $*" >&2; exit 1; }}
source {LIB}
printf '%s' "$PREP_KEYCLOAK_TRUSTSTORE"
"""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TMPDIR": os.environ.get("TMPDIR", str(tmp_path)),
        GATED: value,
    }
    argv = ([str(WITH_MARKER)] if marker else []) + ["bash", "-c", script]
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60, check=False)


def test_without_the_marker_the_truststore_test_path_is_ignored_and_named(tmp_path: Path) -> None:
    _no_marker()
    r = _resolve(tmp_path, str(tmp_path / "elsewhere"), marker=False)
    assert r.returncode == 0, r.stderr[-1500:]
    assert r.stdout == FOLDER, r.stdout
    assert f"{GATED} from the environment ignored" in r.stderr, r.stderr[-1500:]


def test_with_the_marker_the_truststore_test_path_is_honoured(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    r = _resolve(tmp_path, str(elsewhere), marker=True)
    assert r.returncode == 0, r.stderr[-1500:]
    assert r.stdout == str(elsewhere), r.stdout
    assert f"{GATED} from the environment ignored" not in r.stderr
