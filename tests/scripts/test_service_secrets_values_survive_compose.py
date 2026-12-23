"""Values in secrets/<service>.env reach the container exactly as they are in the stack .env.

Compose reads those files with its own env-file rules: in a bare value `$` is interpolated and
` #` starts a comment (`fixture$dollar` arrived as `fixture`, `fixture #hash` as `fixture`).
The writers (prep_write_service_secrets in lib-stack-prepare.sh, and its Go twin, compared
byte for byte in appliance-cli/internal/stackenv/service_secrets_drift_test.go) therefore write
a value bare only when it matches [A-Za-z0-9_./:@%+=,-]* and single-quoted otherwise.

Proved end to end with real renders: a stack .env as Setup writes it -> the real bash writer ->
its three files given to `docker compose config` in a temporary project -> the environment of
the services that list them. Made-up values only; nothing is written in the checkout.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.skip("docker CLI required for compose config", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    FIXTURE_ENV,
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    render_goblin_fixture_dir,
    run_compose_config_in_temp_project,
)

LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"

# What compose would change in a bare value, one at a time and all together.
AWKWARD = {
    "dollar": "fixture$dollar${X}$$end",
    "hash": "fixture #hash #two",
    "space": "fixture space  two",
    "double quote": 'fixture"double"quote',
    "backslash": "fixture\\back\\n\\\\slash",
    "all of them": 'fixture $a #b c "d" \\e',
}
# What Setup generates (base64, hex, a path, a name): stays bare, as before.
PLAIN = "fixture+/=_-.:@%,0123456789abcdefABCDEF"

# (variable in the container, .env key it comes from, file that carries it, services that
# must receive it from that file). A variable that differs from its .env key is an alias the
# writer derives (W2-L: the names the Keycloak and PostgreSQL images read).
# `mongodb` and `sidecar` are in the "single" profile, the Keycloak services in the `sso`
# profile, the others in the Community pack.
# Keys a service also sets under `environment:` are left out (that wins over env_file).
EXPECT = [
    ("CERT_ROTATOR_API_TOKEN", "CERT_ROTATOR_API_TOKEN", "cert-rotator.env", ("cert-rotator", "sidecar-a", "sidecar")),
    ("AUDIT_CHAIN_SIGNING_KEY", "AUDIT_CHAIN_SIGNING_KEY", "sidecar.env", ("sidecar-a", "sidecar")),
    ("AI_DRILL_KEY", "AI_DRILL_KEY", "sidecar.env", ("sidecar-a", "sidecar")),
    ("MONGODB_ROOT_PASSWORD", "MONGODB_ROOT_PASSWORD", "mongodb.env", ("mongodb",)),
    ("MONGODB_ROOT_USER", "MONGODB_ROOT_USER", "mongodb.env", ("mongodb",)),
    ("KEYCLOAK_ADMIN_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD", "keycloak.env", ("keycloak", "keycloak-init")),
    ("KC_BOOTSTRAP_ADMIN_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD", "keycloak.env", ("keycloak",)),
    ("KEYCLOAK_DB_PASSWORD", "KEYCLOAK_DB_PASSWORD", "keycloak.env", ("keycloak",)),
    ("KC_DB_PASSWORD", "KEYCLOAK_DB_PASSWORD", "keycloak.env", ("keycloak",)),
    ("KEYCLOAK_DB_PASSWORD", "KEYCLOAK_DB_PASSWORD", "keycloak-db.env", ("keycloak-db",)),
    ("POSTGRES_PASSWORD", "KEYCLOAK_DB_PASSWORD", "keycloak-db.env", ("keycloak-db",)),
]
# Every file the writer produces, sorted (W3-K F-131 added the four content workers' files).
FILES = [
    "cert-rotator.env",
    "dlp-engine.env",
    "dlp-worker.env",
    "keycloak-db.env",
    "keycloak.env",
    "mail-engine.env",
    "mongodb.env",
    "saas-posture-worker.env",
    "sidecar.env",
    "siem-exporter.env",
]


def _values(awkward: str) -> dict[str, str]:
    # A different value per .env key, so one cannot stand in for another.
    return {source: f"{source.lower()}-{awkward}" for _var, source, _file, _services in EXPECT}


def _files_from_stack_prepare(tmp: Path, values: dict[str, str]) -> dict[str, str]:
    """The files as the real prep_write_service_secrets writes them for this stack .env."""
    root = tmp / "root"
    root.mkdir(parents=True)
    # As Setup writes the stack .env: every value single-quoted.
    (root / ".env").write_text("".join(f"{k}='{v}'\n" for k, v in sorted(values.items())), encoding="utf-8")
    proc = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; ROOT=$1; log() { :; }; die() { echo "die: $*" >&2; exit 1; }; source "$2"; '
         "prep_write_service_secrets", "bash", str(root), str(LIB)],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    return {p.name: p.read_text(encoding="utf-8") for p in sorted((root / "secrets").iterdir())}


@pytest.fixture(scope="module")
def layouts() -> list[tuple[str, list[str], dict[str, str]]]:
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    # Nothing under test may come from the shell or from --env-file interpolation.
    for key in ("CERT_ROTATOR_API_TOKEN", "AUDIT_CHAIN_SIGNING_KEY", "AI_DRILL_KEY", "ADMIN_UI_SCHEME"):
        env.pop(key, None)
    for key in ("KEYCLOAK_DB_PASSWORD", "KC_DB_PASSWORD", "POSTGRES_PASSWORD", "KC_BOOTSTRAP_ADMIN_PASSWORD", "SWG_SSO_ENABLED"):
        env.pop(key, None)
    community = compose_argv_with_env_file(appliance_pack_argv("community", env))
    single = ["docker", "compose", "--env-file", str(FIXTURE_ENV), "-f", "docker-compose.yml", "--profile", "single"]
    # SSO on (the product's own reader adds the profile): Keycloak, keycloak-init, keycloak-db.
    sso_env = dict(env, SWG_SSO_ENABLED="1")
    sso = compose_argv_with_env_file(appliance_pack_argv("community", sso_env))
    assert sso[-2:] == ["--profile", "sso"] or "sso" in sso, sso
    return [("community", community, env), ("single profile", single, env), ("community with SSO", sso, sso_env)]


def _in_container(rendered: str) -> str:
    # `docker compose config` prints a literal "$" as "$$" (its output is a compose file again).
    return rendered.replace("$$", "$")


def _service_env(cfg: dict, service: str) -> dict[str, str]:
    raw = cfg["services"][service].get("environment") or {}
    return {k: ("" if v is None else str(v)) for k, v in raw.items()}


def _check(layouts, files: dict[str, str], values: dict[str, str]) -> None:
    seen: set[tuple[str, str]] = set()
    for label, argv, env in layouts:
        cfg = run_compose_config_in_temp_project(argv, env, secrets=files)
        for var, source, _file, services in EXPECT:
            for service in services:
                if service not in cfg["services"]:
                    continue
                got = _in_container(_service_env(cfg, service).get(var, "<absent>"))
                assert got == values[source], (label, service, var, "arrives changed", got, values[source])
                seen.add((var, service))
    wanted = {(var, service) for var, _source, _file, services in EXPECT for service in services}
    assert seen == wanted, ("a service was not rendered by any layout", wanted - seen)


@pytest.mark.parametrize("name", sorted(AWKWARD))
def test_awkward_values_arrive_exactly_as_written(tmp_path: Path, layouts, name: str):
    values = _values(AWKWARD[name])
    files = _files_from_stack_prepare(tmp_path, values)
    assert sorted(files) == FILES
    for var, source, file, _services in EXPECT:
        assert f"{var}='{values[source]}'\n" in files[file], (file, var, "must be single-quoted")
    _check(layouts, files, values)


def test_generated_style_values_stay_bare_and_arrive_unchanged(tmp_path: Path, layouts):
    values = _values(PLAIN)
    files = _files_from_stack_prepare(tmp_path, values)
    for var, source, file, _services in EXPECT:
        assert f"{var}={values[source]}\n" in files[file], (file, var, "must stay bare (no change for existing appliances)")
    assert "'" not in "".join(files.values()) and '"' not in "".join(files.values())
    _check(layouts, files, values)


def test_the_same_values_written_bare_do_not_survive(layouts):
    """Why the rule exists (and that this module can see a changed value): the old format."""
    label, argv, env = layouts[0]
    changed = {}
    for name in ("dollar", "hash"):
        value = f"cert_rotator_api_token-{AWKWARD[name]}"
        cfg = run_compose_config_in_temp_project(
            argv, env, secrets={"cert-rotator.env": f"CERT_ROTATOR_API_TOKEN={value}\n"}
        )
        got = _in_container(_service_env(cfg, "cert-rotator").get("CERT_ROTATOR_API_TOKEN", "<absent>"))
        changed[name] = got != value
    assert changed == {"dollar": True, "hash": True}, (label, changed)
