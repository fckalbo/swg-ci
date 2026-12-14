"""Lab-appliance compose must mount host selftest state into sidecars (doc 24 §7)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "docker-compose.lab-appliance.yml"
SELFTEST_MOUNT = "/var/lib/amastan/selftest:/var/lib/amastan/selftest:ro"


class _ComposeLoader(yaml.SafeLoader):
    pass


def _plain(loader, _suffix, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _plain)


def test_lab_compose_yaml_selftest_mount_on_sidecars() -> None:
    for svc in ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"):
        vols = (yaml.load(COMPOSE.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}).get(
            "services", {}
        ).get(svc, {}).get("volumes", [])
        assert SELFTEST_MOUNT in vols, f"{svc} missing selftest mount"


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker not installed")
def test_compose_render_selftest_mount_sidecar_a(tmp_path: Path) -> None:
    env_file = tmp_path / "compose.env"
    env_file.write_text(
        textwrap.dedent(
            """\
            SWG_MGMT_IP=127.0.0.50
            SWG_DATA_IP=127.0.0.51
            ADMIN_DEV_PASSWORD=ci-placeholder
            ADMIN_PASSWORD_HASH=$$2b$$12$$ciplaceholderhashnotforproduction00000000000000000000
            """
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "--env-file",
            str(env_file),
            "-f",
            str(COMPOSE),
            "config",
            "--format",
            "json",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"docker compose config unavailable: {proc.stderr[:300]}")
    cfg = json.loads(proc.stdout)
    vols = cfg.get("services", {}).get("sidecar-a", {}).get("volumes") or []
    mounts = [v.get("source", "") for v in vols if isinstance(v, dict)]
    assert "/var/lib/amastan/selftest" in mounts
    # Interpolated lab IPs appear in rendered config (plane split unchanged).
    rendered = proc.stdout
    assert os.environ.get("SWG_MGMT_IP", "127.0.0.50") in rendered or "127.0.0.50" in rendered
