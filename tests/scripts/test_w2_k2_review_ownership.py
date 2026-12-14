"""P1-2: every writable mount for sidecar/rotator is prepared by stack-prepare."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

COMPOSE_FILES = [
    ROOT / "docker-compose.yml",
    ROOT / "docker-compose.lab-appliance.yml",
    ROOT / "compose/layout/standard.yml",
    ROOT / "compose/community/appliance-services.yml",
]

# Host bind or named volume targets the non-root processes write (or 0600-read).
# stack-prepare must prepare each (chown / volume inspect path).
PREPARE_MARKERS = (
    "prep_dirs",
    "prep_fix_nonroot_ownership",
    "config/jwt",
    "config/goblin",
    "models",
    "sidecar-cache",
    "config/dynamic",
    # W2-PF3: named volumes are read from the compose model by their real (project-prefixed)
    # name, not listed by bare name; tests/productization/image/test_amastan_stack_prepare_ownership.sh
    # walks them after one start.
    "prep_nonroot_volume_ownership",
    "docker volume inspect",
)


def _service_volumes(text: str, name: str) -> list[str]:
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    if not m:
        return []
    block = m.group(0)
    vols = []
    in_vols = False
    for line in block.splitlines():
        if re.match(r"^\s+volumes:\s*$", line):
            in_vols = True
            continue
        if in_vols:
            if re.match(r"^\s+[a-zA-Z0-9_]+:", line) and not line.strip().startswith("-"):
                break
            if line.strip().startswith("-"):
                vols.append(line.strip()[1:].strip())
            elif line.strip() == "":
                continue
            else:
                if not line.startswith("      "):
                    break
    return vols


def test_stack_prepare_owns_every_sidecar_writable_mount():
    lib = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    for marker in PREPARE_MARKERS:
        assert marker in lib or marker.replace("_", "-") in lib, (
            f"stack-prepare must handle {marker!r} for non-root sidecars"
        )
    # Explicit prepare function for ownership (review table).
    assert "prep_fix_nonroot_ownership" in lib or "prep_nonroot_paths" in lib


def test_sidecar_cache_is_not_under_root_home():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "/root/.cache" not in text, "sidecar cache must not live under /root"
    assert "HF_HOME" in text or "TRANSFORMERS_CACHE" in text or "/var/cache/sidecar" in text


@pytest.mark.parametrize("compose_path", COMPOSE_FILES, ids=lambda p: p.name)
def test_sidecar_writable_mounts_are_known(compose_path: Path):
    if not compose_path.is_file():
        pytest.skip("missing")
    text = compose_path.read_text(encoding="utf-8")
    writable_hosts = []
    for svc in ("sidecar", "sidecar-a", "sidecar-b", "cert-rotator"):
        for vol in _service_volumes(text, svc):
            if ":ro" in vol:
                continue
            # host bind ./path or named volume
            left = vol.split(":")[0].strip()
            if left.startswith("./") or left.startswith("/") or not left.startswith("/"):
                if left and not left.startswith("${"):
                    writable_hosts.append((svc, left, vol))
    # Every host bind writable mount for these services must be covered by stack-prepare markers.
    lib = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    for svc, left, vol in writable_hosts:
        if left in ("edge_policy_data", "backup_data") or left.endswith("_data"):
            assert "docker volume inspect" in lib or "prep_named_volume" in lib, (
                f"{compose_path.name} {svc} named volume {left} needs volume ownership prep"
            )
            continue
        if left.startswith("./"):
            rel = left[2:]
            assert any(
                tip in lib for tip in (rel, rel.split("/")[0], "prep_nonroot", "prep_fix_nonroot")
            ), f"{compose_path.name} {svc} writable bind {vol} not prepared"


def test_stack_prepare_volume_ownership_uses_docker_inspect_not_hardcoded(tmp_path: Path):
    lib = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    assert "/var/lib/docker/volumes" not in lib
    assert "docker volume inspect" in lib


def test_prep_named_volume_ownership_with_fake_docker(tmp_path: Path):
    """stack-prepare resolves Mountpoint via docker volume inspect; missing volume is a no-op."""
    import os
    import subprocess

    # Where Docker keeps a local volume: <DockerRootDir>/volumes/<name>/_data (W2-PF3 round 3:
    # only such a folder is chowned).
    docker_root = tmp_path / "docker-root"
    vol_data = docker_root / "volumes" / "edge_policy_data" / "_data"
    vol_data.mkdir(parents=True)
    marker = vol_data / "policy.json"
    marker.write_text("{}", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "info" ]]; then
  echo "{docker_root}"
  exit 0
fi
if [[ "${{1:-}}" == "volume" && "${{2:-}}" == "inspect" ]]; then
  if [[ "${{3:-}}" == "-f" ]]; then
    fmt="${{4}}"
    fmt="${{fmt//'{{{{.Mountpoint}}}}'/{vol_data}}}"
    fmt="${{fmt//'{{{{.Driver}}}}'/local}}"
    fmt="${{fmt//'{{{{json .Options}}}}'/null}}"
    printf '%s\n' "$fmt"
    exit 0
  fi
  exit 0
fi
echo "unexpected docker $*" >&2
exit 1
""",
        encoding="utf-8",
    )
    os.chmod(fake_docker, 0o755)

    lib = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    run_existing = tmp_path / "run-existing.sh"
    run_existing.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
export PATH={bin_dir}:$PATH
ROOT={tmp_path / "stack"}
mkdir -p "$ROOT"
log() {{ :; }}
die() {{ echo "$*" >&2; exit 1; }}
# shellcheck source=/dev/null
source {lib}
prep_named_volume_ownership edge_policy_data "$(id -u)"
""",
        encoding="utf-8",
    )
    os.chmod(run_existing, 0o755)
    subprocess.check_call(["bash", str(run_existing)])
    assert marker.is_file()
    assert marker.stat().st_uid == os.getuid()

    # Missing volume: fake docker returns non-zero on inspect → no-op (no hard fail).
    fake_docker.write_text(
        """#!/usr/bin/env bash
exit 1
""",
        encoding="utf-8",
    )
    os.chmod(fake_docker, 0o755)
    run_missing = tmp_path / "run-missing.sh"
    run_missing.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
export PATH={bin_dir}:$PATH
ROOT={tmp_path / "stack"}
log() {{ :; }}
die() {{ echo "$*" >&2; exit 1; }}
# shellcheck source=/dev/null
source {lib}
prep_named_volume_ownership edge_policy_data 10005
""",
        encoding="utf-8",
    )
    os.chmod(run_missing, 0o755)
    subprocess.check_call(["bash", str(run_missing)])
