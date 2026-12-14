"""W-4 / pf22: content workers must boot without admin credentials (DIAG 10C).

F-131 keeps ADMIN_PASSWORD_HASH (and the five sensitive keys) off dlp-engine /
dlp-worker / saas-posture-worker / mail-engine. Those processes still imported
``app.config``, which raised the production ADMIN_PASSWORD_HASH guard at module
level and crash-looped. The guard belongs on the admin-serving sidecar startup
path only.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SIDECAR = REPO / "sidecar"
STACK_PREPARE = REPO / "scripts" / "appliance" / "stack-prepare" / "lib-stack-prepare.sh"
COMPOSE = REPO / "docker-compose.yml"

# Re-use the F-131 five-key list (W3-K / test_w3_k_secrets_compose_static.py).
FIVE_SENSITIVE = (
    "CERT_ROTATOR_API_TOKEN",
    "AUDIT_CHAIN_SIGNING_KEY",
    "AI_DRILL_KEY",
    "KEYCLOAK_ADMIN_PASSWORD",
    "MONGODB_ROOT_PASSWORD",
)

WORKER_ENTRYPOINTS = (
    ("dlp-engine", "dlp_engine_main", "dlp-engine.env"),
    ("dlp-worker", "dlp_worker_main", "dlp-worker.env"),
    ("saas-posture-worker", "posture_worker_main", "saas-posture-worker.env"),
    ("mail-engine", "mail_engine_main", "mail-engine.env"),
)


def _stack_prepare_write_spec(env_file: str) -> tuple[list[str], bool]:
    """Keys listed in ``write("<env_file>", [...])`` plus whether mongo_account is set.

    Parsed from lib-stack-prepare.sh (not hand-copied).
    """
    text = STACK_PREPARE.read_text(encoding="utf-8")
    # Embedded Python in the shell helper: write("name.env", ["K1", "K2"], ..., mongo_account=...)
    pattern = (
        rf'write\(\s*"{re.escape(env_file)}"\s*,\s*(\[[^\]]*\])'
        rf'(?P<rest>,.*?)(?=\nwrite\(|\n\#|\nprint\(|\nPY\n)'
    )
    m = re.search(pattern, text, flags=re.S)
    assert m, f"write({env_file!r}, ...) not found in {STACK_PREPARE}"
    keys = ast.literal_eval(m.group(1))
    assert isinstance(keys, list) and all(isinstance(k, str) for k in keys)
    has_mongo = "mongo_account=" in m.group("rest")
    return keys, has_mongo


def _compose_service_environment(service: str) -> dict[str, str]:
    """Resolved ``environment:`` entries for ``service`` from docker-compose.yml."""
    text = COMPOSE.read_text(encoding="utf-8")
    m = re.search(rf"(?m)^  {re.escape(service)}:\n((?:    .*\n|\n)*)", text)
    assert m, f"service {service!r} not in docker-compose.yml"
    block = m.group(0)
    if "environment:" not in block:
        return {}
    rest = block.split("environment:", 1)[1]
    stop = re.search(r"(?m)^    [a-z_]+:", rest)
    section = rest[: stop.start()] if stop else rest
    out: dict[str, str] = {}
    for line in section.splitlines():
        item = re.match(r"^\s+-\s+([A-Z0-9_]+)=(.*)$", line)
        if not item:
            continue
        key, raw = item.group(1), item.group(2).strip()
        out[key] = raw
    return out


def _resolve_compose_value(raw: str) -> str | None:
    """Resolve ``${NAME}`` / ``${NAME:-default}`` (including nested defaults).

    Returns None when the value cannot be resolved — the key is then omitted so
    ``app.config`` keeps its own default (compose would have substituted before start).
    """
    s = raw
    for _ in range(16):
        m = re.search(r"\$\{([A-Z0-9_]+)(:-([^{}]*))?\}", s)
        if not m:
            break
        if m.group(2) is not None:
            replacement = m.group(3)
        else:
            replacement = f"test-{m.group(1).lower().replace('_', '-')}"
        s = s[: m.start()] + replacement + s[m.end() :]
    if "${" in s:
        return None
    return s


def _worker_process_env(service: str, env_file: str, *, multiproc_dir: str) -> dict[str, str]:
    """Exactly stack-prepare keys for the worker (with values) plus compose environment."""
    keys, has_mongo = _stack_prepare_write_spec(env_file)
    env: dict[str, str] = {}
    for key in keys:
        env[key] = f"test-value-for-{key.lower().replace('_', '-')}-0123456789abcdef"
    if has_mongo:
        # write() emits MONGODB_URI for the worker account when the password is present.
        env["MONGODB_URI"] = (
            f"mongodb://swg_test:fixture-pass@mongo-rs-0:27017/"
            f"?replicaSet=rs0&authSource=admin"
        )
    for key, value in _compose_service_environment(service).items():
        resolved = _resolve_compose_value(value) if "${" in value else value
        if resolved is None:
            continue
        env[key] = resolved
    # Compose mounts a tmpfs at PROMETHEUS_MULTIPROC_DIR; give the import a real directory.
    env["PROMETHEUS_MULTIPROC_DIR"] = multiproc_dir
    # Never hand the five F-131 keys or the admin hash to a content worker.
    for forbidden in (*FIVE_SENSITIVE, "ADMIN_PASSWORD_HASH", "ADMIN_USERNAME", "ADMIN_DEV_PASSWORD"):
        env.pop(forbidden, None)
    return env


def _run_in_sidecar(code: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    clean = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PYTHONPATH": str(SIDECAR),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    clean.update(env)
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(SIDECAR),
        env=clean,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("service,module,env_file", WORKER_ENTRYPOINTS)
def test_content_worker_entrypoint_imports_under_production_without_admin_hash(
    service: str, module: str, env_file: str, tmp_path: Path
) -> None:
    """(a) Each worker entrypoint imports with only stack-prepare + compose keys.

    Basic auth stays unset (stack-prepare never writes ADMIN_ALLOW_BASIC_AUTH); the
    production import guard for basic auth must not fire for these workers.
    """
    multiproc = tmp_path / "prom-multiproc"
    multiproc.mkdir()
    env = _worker_process_env(service, env_file, multiproc_dir=str(multiproc))
    assert env.get("ENVIRONMENT") == "production", env.get("ENVIRONMENT")
    assert "ADMIN_PASSWORD_HASH" not in env
    assert "ADMIN_ALLOW_BASIC_AUTH" not in env, (
        f"{service} stack-prepare/compose env must leave ADMIN_ALLOW_BASIC_AUTH unset"
    )
    for key in FIVE_SENSITIVE:
        assert key not in env, f"{service} env must not carry {key}"

    result = _run_in_sidecar(f"import {module}", env)
    assert result.returncode == 0, (
        f"{service} ({module}) must import under production worker env;\n"
        f"stdout={result.stdout}\nstderr={result.stderr}"
    )


def test_classify_role_refuses_basic_auth_at_config_import_in_production() -> None:
    """Classify/jobs skip assert_admin_surface_config but still refuse basic auth at import.

    A classify-role sidecar with ADMIN_ALLOW_BASIC_AUTH=true must not import app.config
    under ENVIRONMENT=production. Mutation: moving the production basic-auth guard into
    assert_admin_surface_config makes this pass incorrectly (classify never calls it).
    """
    env = {
        "ENVIRONMENT": "production",
        "DEV_MODE": "false",
        "METRICS_REQUIRE_AUTH": "true",
        "ADMIN_PASSWORD_HASH": "$2b$12$testhashforproductionguardchecks",
        "CLASSIFY_RATE_LIMIT_RPS": "100",
        "ADMIN_ALLOW_BASIC_AUTH": "true",
        "SWG_LICENSE_AUTO_ACTIVATE": "false",
        "SWG_SIDECAR_ROLE": "classify",
    }
    result = _run_in_sidecar("from app import config; print('imported')", env)
    assert result.returncode != 0, (
        "classify-role config import must refuse ADMIN_ALLOW_BASIC_AUTH in production"
    )
    combined = result.stderr + result.stdout
    assert "ADMIN_ALLOW_BASIC_AUTH" in combined
    assert "imported" not in result.stdout


def test_admin_sidecar_startup_refuses_production_without_admin_password_hash() -> None:
    """(b) Gunicorn entry ``main:app`` refuses to start without ADMIN_PASSWORD_HASH.

    Config import alone must succeed (content workers share it); the admin app
    startup path must still raise before serving.
    """
    base = {
        "ENVIRONMENT": "production",
        "DEV_MODE": "false",
        "METRICS_REQUIRE_AUTH": "true",
        "CLASSIFY_RATE_LIMIT_RPS": "100",
        "ADMIN_ALLOW_BASIC_AUTH": "false",
        "SWG_LICENSE_AUTO_ACTIVATE": "false",
        # Control/admin role (default ``all`` also mounts control). Compose sets this
        # on sidecar-a/b; classify replicas never serve sign-in and do not get the hash.
        "SWG_SIDECAR_ROLE": "control",
    }
    # Step 1: shared config module must load without the admin hash (worker contract).
    cfg = _run_in_sidecar("from app import config; print('config-ok')", base)
    assert cfg.returncode == 0, (
        "app.config must import without ADMIN_PASSWORD_HASH so content workers can boot;\n"
        f"stderr={cfg.stderr}"
    )
    assert "config-ok" in cfg.stdout

    # Step 2: real gunicorn entry used in compose (`main:app` / sidecar/main.py).
    main = _run_in_sidecar("import main; print('served')", base)
    assert main.returncode != 0, "admin sidecar must refuse to start without ADMIN_PASSWORD_HASH"
    combined = main.stderr + main.stdout
    assert "ADMIN_PASSWORD_HASH" in combined
    assert "served" not in main.stdout


def test_admin_startup_path_calls_assert_admin_surface_config() -> None:
    """(c) The startup path must call assert_admin_surface_config (wiring).

    Removing that call is what would make (b) pass incorrectly: prove the call is
    present on the gunicorn entry module, and that the guard function itself raises.
    """
    main_src = (SIDECAR / "app" / "main.py").read_text(encoding="utf-8")
    assert "assert_admin_surface_config" in main_src, (
        "sidecar/app/main.py must call config.assert_admin_surface_config on the admin startup path"
    )
    # Prefer an executable call, not a comment.
    assert re.search(
        r"assert_admin_surface_config\s*\(",
        main_src,
    ), "assert_admin_surface_config() must be invoked from main.py"

    config_src = (SIDECAR / "app" / "config.py").read_text(encoding="utf-8")
    assert "def assert_admin_surface_config" in config_src

    # Guard function raises under production without the hash (unit of the call).
    probe = _run_in_sidecar(
        "from app import config; config.assert_admin_surface_config()",
        {
            "ENVIRONMENT": "production",
            "DEV_MODE": "false",
            "METRICS_REQUIRE_AUTH": "true",
            "CLASSIFY_RATE_LIMIT_RPS": "100",
            "ADMIN_ALLOW_BASIC_AUTH": "false",
            "SWG_LICENSE_AUTO_ACTIVATE": "false",
        },
    )
    assert probe.returncode != 0
    assert "ADMIN_PASSWORD_HASH" in (probe.stderr + probe.stdout)

    # If the call were removed from main, import would succeed — pin that contract by
    # executing a tiny stand-in that only imports config (no call) vs one that calls.
    no_call = _run_in_sidecar(
        "from app import config; print('no-call-ok')",
        {
            "ENVIRONMENT": "production",
            "DEV_MODE": "false",
            "METRICS_REQUIRE_AUTH": "true",
            "CLASSIFY_RATE_LIMIT_RPS": "100",
            "ADMIN_ALLOW_BASIC_AUTH": "false",
            "SWG_LICENSE_AUTO_ACTIVATE": "false",
        },
    )
    assert no_call.returncode == 0 and "no-call-ok" in no_call.stdout, no_call.stderr


@pytest.mark.parametrize("service,module,env_file", WORKER_ENTRYPOINTS)
def test_worker_secret_files_omit_five_f131_keys(
    service: str, module: str, env_file: str
) -> None:
    """(d) stack-prepare worker env files still list none of the five F-131 keys."""
    del service, module  # parametrize keeps the four workers aligned with (a)
    keys, _has_mongo = _stack_prepare_write_spec(env_file)
    for sensitive in FIVE_SENSITIVE:
        assert sensitive not in keys, f"{env_file} must not list {sensitive} (F-131)"
