#!/usr/bin/env python3
"""Compose argv from deploy-appliance.sh --print-compose only (no hand-assembled -f lists)."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ENV = ROOT / "config/fixtures/compose-locks.env"


def deploy_print_compose_argv(
    *,
    layout: str,
    pack: str | None = None,
    modules: str | None = None,
) -> list[str]:
    cmd = [
        str(ROOT / "scripts/appliance/deploy-appliance.sh"),
        "--layout",
        layout,
        "--print-compose",
    ]
    if pack:
        cmd.extend(["--pack", pack])
    if modules is not None:
        cmd.extend(["--modules", modules])
    proc = subprocess.run(
        cmd,
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=os.environ.copy(),
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"deploy-appliance.sh failed: {proc.stderr or proc.stdout}"
        )
    line = ""
    for raw in proc.stdout.splitlines():
        if raw.startswith("docker compose"):
            line = raw.strip()
            break
    if not line:
        raise RuntimeError("deploy-appliance.sh --print-compose produced no docker compose line")
    return line.split()


def merge_env_file(env_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not env_path.is_file():
        return out
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        val = val.strip()
        if (val.startswith("'") and val.endswith("'")) or (
            val.startswith('"') and val.endswith('"')
        ):
            val = val[1:-1]
        out[key.strip()] = val
    return out


def render_goblin_fixture_dir(out_dir: Path | None = None) -> Path:
    """Same flow as scripts/goblin/test-compose-locks.sh (render-appliance-env --fixture)."""
    if out_dir is None:
        out_dir = Path(tempfile.mkdtemp(prefix="goblin-fixture-"))
    else:
        out_dir.mkdir(parents=True, exist_ok=True)
    script = ROOT / "scripts/goblin/render-appliance-env.sh"
    if not script.is_file():
        raise RuntimeError(f"missing {script}")
    child_env = os.environ.copy()
    child_env.pop("AMASTAN_RENDER_DEPTH", None)
    proc = subprocess.run(
        [str(script), "--fixture", "--out", str(out_dir)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=child_env,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"render-appliance-env failed:\n{proc.stderr}\n{proc.stdout}"
        )
    appliance_env = out_dir / "appliance.env"
    if not appliance_env.is_file():
        raise RuntimeError(f"missing {appliance_env}")
    return out_dir


def build_compose_test_env(
    *,
    fixture_dir: Path | None = None,
    appliance_env: Path | None = None,
) -> dict[str, str]:
    """compose-locks.env + rendered Goblin appliance.env (no hand-built GOBLIN_*)."""
    if fixture_dir is None:
        fixture_dir = render_goblin_fixture_dir()
    appliance_env = appliance_env or (fixture_dir / "appliance.env")
    env = os.environ.copy()
    env.update(merge_env_file(FIXTURE_ENV))
    env.update(merge_env_file(appliance_env))
    env.setdefault(
        "DLP_ENGINE_INTERNAL_TOKEN",
        "fixture-dummy-dlp-token-at-least-32-chars-long",
    )
    env["GOBLIN_ENV_FILE"] = str(appliance_env)
    tls_crt = fixture_dir / "tls.crt"
    tls_key = fixture_dir / "tls.key"
    turn_sec = fixture_dir / "turn.secret"
    fw_dir = fixture_dir / "fw"
    if tls_crt.is_file():
        env["GOBLIN_TLS_CERT_HOST"] = str(tls_crt)
    if tls_key.is_file():
        env["GOBLIN_TLS_KEY_HOST"] = str(tls_key)
    if turn_sec.is_file():
        env["GOBLIN_TURN_SECRET_FILE_HOST"] = str(turn_sec)
    if fw_dir.is_dir():
        env["GOBLIN_FIREWALL_HOST_DIR_HOST"] = str(fw_dir)
    return env


def compose_argv_with_env_file(argv: list[str], env_file: Path = FIXTURE_ENV) -> list[str]:
    if argv[:2] == ["docker", "compose"]:
        return ["docker", "compose", "--env-file", str(env_file), *argv[2:]]
    return argv


SECRET_STUBS_HELPER = ROOT / "scripts/ci/ensure-compose-secret-stubs.sh"
# Per-service secrets files every layout names with a required ``env_file:`` entry (W2-K2),
# with the four content workers' own files (W3-K F-131). Same list as
# scripts/ci/ensure-compose-secret-stubs.sh and the files prep_write_service_secrets writes
# (tests/scripts/test_w3_k_r6_secret_file_lists.py holds the lists together).
SERVICE_SECRET_FILES = (
    "cert-rotator.env",
    "sidecar.env",
    "mongodb.env",
    "keycloak.env",
    "keycloak-db.env",
    "dlp-engine.env",
    "dlp-worker.env",
    "saas-posture-worker.env",
    "mail-engine.env",
    "siem-exporter.env",
)
# Top-level entries a temporary project directory never links to: its own copies replace them.
_PROJECT_PRIVATE = (".env", "secrets")


def ensure_compose_secret_stubs() -> None:
    """Create missing, empty ``secrets/*.env`` so compose can render in a fresh checkout.

    Create-only (see the helper): a file that exists, such as the live secrets of a lab
    checkout, is never written. tests/scripts has a session fixture for this; callers outside
    pytest (``gateway_reserve_gen.py --write`` / ``--check`` run by hand, docs/packs.md) do not.
    """
    if SECRET_STUBS_HELPER.is_file():
        subprocess.run(["bash", str(SECRET_STUBS_HELPER)], check=True, timeout=30)


def _compose_config_json(argv: list[str], env: dict[str, str], cwd: Path) -> dict[str, Any]:
    proc = subprocess.run(
        [*argv, "config", "--format", "json"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "docker compose config failed\n"
            f"argv: {' '.join(argv)}\n"
            f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
        )
    return json.loads(proc.stdout)


def run_compose_config(argv: list[str], env: dict[str, str]) -> dict[str, Any]:
    ensure_compose_secret_stubs()
    # Several services name ``env_file: .env``; compose refuses to render without it.
    # Create an empty one only for this call and remove it again: a leftover repo
    # .env breaks the Go tests (stackenv.AssertRepoDotenvAbsent) and can leak real
    # values into later compose runs (plan D10).
    dotenv = ROOT / ".env"
    created = not dotenv.exists()
    if created:
        dotenv.write_text("", encoding="utf-8")
    try:
        return _compose_config_json(argv, env, ROOT)
    finally:
        if created:
            dotenv.unlink(missing_ok=True)


def run_compose_config_in_temp_project(
    argv: list[str],
    env: dict[str, str],
    *,
    dotenv: str = "",
    secrets: dict[str, str] | None = None,
    replace: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Render with fixture ``.env`` / ``secrets/*.env`` without touching the repository.

    For a test that needs its own values in the project ``.env`` or in the per-service
    secrets files. Writing them into the checkout is not safe: on a lab appliance the stack
    directory is a git checkout and those are the live secrets. So the render runs in a
    temporary project directory (under ``$TMPDIR``): a link to every top-level entry of the
    repository except ``.env`` and ``secrets``, plus its own ``.env`` (``dotenv``) and
    ``secrets/<name>`` (``secrets``; each file of ``SERVICE_SECRET_FILES`` defaults to empty).
    ``--project-directory`` points compose at it, so the relative paths of the compose files
    (``env_file: ./secrets/…``, bind mounts, build contexts) resolve there. Its last path
    component is the repository's, so the default project name does not change. The
    directory is removed afterwards.

    ``replace`` maps a top-level file name (``docker-compose.yml``) to a text the project
    gets in place of the link: how a test renders an edited compose file (to prove a check
    fails when an entry is removed) without editing the checkout.
    """
    if argv[:2] != ["docker", "compose"]:
        raise ValueError(f"not a docker compose argv: {argv[:2]}")
    if any(a == "--project-directory" or a.startswith("--project-directory=") for a in argv):
        raise ValueError("argv already has --project-directory")
    files = {name: "" for name in SERVICE_SECRET_FILES}
    files.update(secrets or {})
    for name in files:
        if Path(name).name != name or name in ("", ".", ".."):
            raise ValueError(f"secrets file name must be a plain file name: {name!r}")
    replace = dict(replace or {})
    for name in replace:
        if Path(name).name != name or name in _PROJECT_PRIVATE or not (ROOT / name).is_file():
            raise ValueError(f"replace: not a top-level file of the repository: {name!r}")
    base = Path(tempfile.mkdtemp(prefix="compose-project-"))
    try:
        project = base / ROOT.name
        project.mkdir()
        for entry in sorted(ROOT.iterdir()):
            if entry.name in _PROJECT_PRIVATE:
                continue
            if entry.name in replace:
                _write_private(project / entry.name, replace[entry.name])
                continue
            (project / entry.name).symlink_to(entry)
        _write_private(project / ".env", dotenv)
        (project / "secrets").mkdir(mode=0o755)
        for name, body in files.items():
            _write_private(project / "secrets" / name, body)
        isolated = ["docker", "compose", "--project-directory", str(project), *argv[2:]]
        return _compose_config_json(isolated, env, project)
    finally:
        _remove_temp_project(base)


def _write_private(path: Path, body: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(body)


def _remove_temp_project(base: Path) -> None:
    """Remove the temporary project: its own files and its links, never a link target.

    ``shutil.rmtree`` unlinks a symbolic link and does not descend into it, so the
    repository entries the project links to are not touched.
    """
    shutil.rmtree(base)


# The SKU file the appliance applies per pack: Setup passes it to lib-community-compose.sh and writes it
# into the stack .env (appliance-cli stackenv.SKUEnvRel: "community-lite" -> community-lite.env,
# "community-standard" -> community.env). The image export passes community-standard.env instead; its memory
# limits must equal community.env's (tests/productization/image/test_pack_memory_budget.sh). proof36: with
# community-standard.env here, the reserve was rendered from 2304m while the box ran 1536m.
_APPLIANCE_SKU_FILE = {"lite": "community-lite.env", "community": "community.env"}


def appliance_pack_argv(pack: str, env: dict[str, str]) -> list[str]:
    """The compose argv the appliance really runs for ``pack``.

    Setup apply (appliance-cli internal/stackenv/compose.go) and the image export
    (scripts/release/export-images.sh) both take it from
    ``scripts/release/lib-community-compose.sh``. The lab deploy script
    (``deploy_print_compose_argv``) adds lab overlays: it rendered MinIO into the
    Community pack and its sizes into gateway-reserve.json although the appliance
    runs neither. Pack tests must check the appliance argv.
    """
    if pack not in _APPLIANCE_SKU_FILE:
        raise ValueError(f"unknown pack {pack!r}")
    child = dict(env)
    child["AMASTAN_COMMUNITY_PACK"] = pack
    child["AMASTAN_COMMUNITY_SKU_FILE"] = str(ROOT / "config/sku" / _APPLIANCE_SKU_FILE[pack])
    proc = subprocess.run(
        ["bash", "-c", "source scripts/release/lib-community-compose.sh && amastan_community_compose_argv"],
        cwd=ROOT,
        env=child,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"lib-community-compose.sh failed for pack {pack}:\n{proc.stderr}")
    return shlex.split(proc.stdout)


_SKU_MEM_LIMIT_KEY = re.compile(r"SWG_[A-Z0-9_]+_MEM_LIMIT")
# The SKU file Setup writes into the stack .env, per pack (the same table as _APPLIANCE_SKU_FILE).
# tests/productization/image/test_pack_memory_budget.sh pins it to stackenv.SKUEnvRel.
SETUP_SKU_FILE = _APPLIANCE_SKU_FILE


def pack_sku_mem_limits(pack: str) -> dict[str, str]:
    """The container memory limits of the SKU file Setup applies for ``pack`` (``SETUP_SKU_FILE``).

    Setup writes that file into a new appliance's stack .env (stackenv.LoadSKUEnv, then
    MergeDotenv), and compose takes the limits the box runs with from there. A render without
    them gets the layout defaults instead (sidecar 1792m while the box ran 1536m, proof35),
    and a gateway reserve computed from it is not the box's.
    """
    if pack not in SETUP_SKU_FILE:
        raise ValueError(f"unknown pack {pack!r}")
    out: dict[str, str] = {}
    for line in (ROOT / "config/sku" / SETUP_SKU_FILE[pack]).read_text(encoding="utf-8").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and _SKU_MEM_LIMIT_KEY.fullmatch(key):
            out[key] = value.strip().strip("'\"")
    return out


def merged_pack_config(
    pack: str,
    env: dict[str, str] | None = None,
    *,
    fixture_dir: Path | None = None,
) -> dict[str, Any]:
    """Rendered compose of the appliance for ``pack`` (see ``appliance_pack_argv``), with the
    pack's SKU memory limits as the appliance has them (``pack_sku_mem_limits``)."""
    env = dict(env or build_compose_test_env(fixture_dir=fixture_dir))
    env.update(pack_sku_mem_limits(pack))
    argv = compose_argv_with_env_file(appliance_pack_argv(pack, env))
    return run_compose_config(argv, env)


def main() -> int:
    import sys

    if len(sys.argv) < 2:
        print(
            "usage: compose_config_test.py lite-pack|community-pack|ha-default",
            file=sys.stderr,
        )
        return 2
    op = sys.argv[1]
    import json

    if op == "lite-pack":
        print(json.dumps(deploy_print_compose_argv(layout="lite", pack="lite")))
    elif op == "community-pack":
        print(json.dumps(deploy_print_compose_argv(layout="lite", pack="community")))
    elif op == "ha-default":
        print(json.dumps(deploy_print_compose_argv(layout="ha")))
    else:
        print(f"unknown op: {op}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())