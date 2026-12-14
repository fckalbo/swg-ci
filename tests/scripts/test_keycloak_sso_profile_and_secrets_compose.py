"""W2-L, proved with real renders (`docker compose config`).

1. Keycloak only when SSO is on: without the `sso` compose profile no `keycloak*` service is in
   the model of the appliance's packs (Lite, Community: the argv Setup and stack start use);
   with it all three are (keycloak, keycloak-init, keycloak-db). The profile comes from the
   product's own readers of `SWG_SSO_ENABLED` (exactly `1`), not from this test.
   The two lab lines (deploy-appliance.sh --layout standard, and the HA lab line) are different
   today: docker-compose.lab-appliance.yml puts the three services in the `appliance` profile
   too, so they are rendered whatever the switch says (see the test that pins it).
2. The database password and the bootstrap admin password, as the per-service files carry them
   (`secrets/keycloak.env`, `secrets/keycloak-db.env`), reach `keycloak`, `keycloak-init` and
   `keycloak-db` and no other service.

3. Neither Keycloak password reaches any other service by another channel. Up to W3-K this was a
   recorded residual: `KEYCLOAK_ADMIN_PASSWORD` was interpolated into the control sidecars (they
   managed the directory federation with it), and every key of `.env` reached the services that
   listed `env_file: .env`. W3-K closed both (F-168: the sidecars use the scoped directory
   client; F-131: no service lists the shared `.env`). The tests at the end pin that, per line.

Made-up values only, in a temporary project directory; nothing is written in the checkout.
"""

from __future__ import annotations

import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.skip("docker CLI required for compose config", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    render_goblin_fixture_dir,
    run_compose_config_in_temp_project,
)

TRIO = {"keycloak", "keycloak-init", "keycloak-db"}
CONTROL_SIDECARS = {"sidecar", "sidecar-a", "sidecar-b"}

# Made-up values, one per place a secret can come from.
FILE_DB_PW = "fixture-keycloak-db-password-from-the-secrets-files"
FILE_ADMIN_PW = "fixture-keycloak-admin-password-from-keycloak-env"
SHELL_ADMIN_PW = "fixture-keycloak-admin-password-from-the-shell"
SHELL_DB_PW = "fixture-keycloak-db-password-from-the-shell"
FILE_VALUES = (FILE_DB_PW, FILE_ADMIN_PW)

# As prep_write_service_secrets / WriteServiceSecrets write the two files (copied keys, then
# the names each image reads).
# The admin name is the appliance's KEYCLOAK_ADMIN_USER (not the default "admin" here, so that
# a name fixed somewhere in a compose file would show). There is no database user line: the
# compose files fix it (POSTGRES_USER / KC_DB_USERNAME = keycloak), it is not a setting.
FILE_ADMIN_NAME = "fixture-kc-admin"
KEYCLOAK_ENV = (
    f"KEYCLOAK_ADMIN_USER={FILE_ADMIN_NAME}\n"
    f"KEYCLOAK_ADMIN_PASSWORD={FILE_ADMIN_PW}\n"
    f"KEYCLOAK_DB_PASSWORD={FILE_DB_PW}\n"
    f"KC_DB_PASSWORD={FILE_DB_PW}\n"
    f"KC_BOOTSTRAP_ADMIN_PASSWORD={FILE_ADMIN_PW}\n"
    f"KEYCLOAK_ADMIN={FILE_ADMIN_NAME}\n"
    f"KC_BOOTSTRAP_ADMIN_USERNAME={FILE_ADMIN_NAME}\n"
)
KEYCLOAK_DB_ENV = f"KEYCLOAK_DB_PASSWORD={FILE_DB_PW}\nPOSTGRES_PASSWORD={FILE_DB_PW}\n"


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


def _lab_ha_argv_with_modules(sso: str | None) -> list[str]:
    """The lab line with what the lab deploy adds for the switch: lib-modules.sh
    (amastan_apply_modules_to_compose), the product's own reader of SWG_SSO_ENABLED."""
    import subprocess

    env = {k: v for k, v in __import__("os").environ.items() if k != "SWG_SSO_ENABLED"}
    if sso is not None:
        env["SWG_SSO_ENABLED"] = sso
    script = (
        'set -euo pipefail; ROOT=$1; HA_COMPOSE=$2; source "$ROOT/scripts/appliance/lib-modules.sh"; '
        'amastan_apply_modules_to_compose ha ""; printf "%s" "$HA_COMPOSE"'
    )
    proc = subprocess.run(
        ["bash", "-c", script, "bash", str(ROOT), shlex.join(_lab_ha_argv())],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    return shlex.split(proc.stdout)


def _base_env() -> dict[str, str]:
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.pop("ADMIN_UI_SCHEME", None)
    env.pop("SWG_SSO_ENABLED", None)
    # The shell (and with it every ${...} interpolation) carries other values than the files.
    env["KEYCLOAK_ADMIN_PASSWORD"] = SHELL_ADMIN_PW
    env["KEYCLOAK_DB_PASSWORD"] = SHELL_DB_PW
    for key in ("KC_DB_PASSWORD", "POSTGRES_PASSWORD", "KC_BOOTSTRAP_ADMIN_PASSWORD"):
        env.pop(key, None)
    return env


def _argvs(env: dict[str, str], sso: str | None, monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    """The four lines, each with the argv its own product code builds for this switch value."""
    case_env = dict(env)
    if sso is None:
        monkeypatch.delenv("SWG_SSO_ENABLED", raising=False)
    else:
        case_env["SWG_SSO_ENABLED"] = sso
        monkeypatch.setenv("SWG_SSO_ENABLED", sso)  # deploy-appliance.sh --print-compose reads the process env
    return {
        "lite": compose_argv_with_env_file(appliance_pack_argv("lite", case_env)),
        "community": compose_argv_with_env_file(appliance_pack_argv("community", case_env)),
        "standard": deploy_print_compose_argv(layout="standard"),
        "ha lab": _lab_ha_argv_with_modules(sso),
    }


def _render(argv: list[str], env: dict[str, str]) -> dict:
    return run_compose_config_in_temp_project(
        argv,
        env,
        dotenv="# compose test stub: no Keycloak secret here\n",
        secrets={"keycloak.env": KEYCLOAK_ENV, "keycloak-db.env": KEYCLOAK_DB_ENV},
    )


def _env(svc: dict) -> dict[str, str]:
    raw = svc.get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if isinstance(item, str) and "=" in item)
    return {k: ("" if v is None else str(v)) for k, v in raw.items()}


def _holders(cfg: dict, values: tuple[str, ...]) -> set[str]:
    """Services that have one of `values` anywhere in their rendered model (environment,
    command, labels ...), not only under the expected variable names."""
    import json

    return {name for name, svc in cfg["services"].items() if any(v in json.dumps(svc) for v in values)}


@pytest.fixture(scope="module")
def renders():
    """label -> rendered config, for the switch off (absent, `0`, and values that are not
    exactly `1`) and on."""
    env = _base_env()
    out: dict[str, dict[str, dict]] = {}
    with pytest.MonkeyPatch.context() as mp:
        for name, sso in (("absent", None), ("0", "0"), ("true", "true"), ("on", "1")):
            argvs = _argvs(env, sso, mp)
            case_env = dict(env) if sso is None else dict(env, SWG_SSO_ENABLED=sso)
            out[name] = {label: _render(argv, case_env) for label, argv in argvs.items()}
            out[name]["__argv__"] = argvs  # type: ignore[assignment]
    return out


PRODUCT_LINES = ("lite", "community")  # the appliance's packs
LAB_LINES = ("standard", "ha lab")  # lab deploys: they add docker-compose.lab-appliance.yml


def _profiles(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--profile"]


@pytest.mark.parametrize("switch", ["absent", "0", "true"])
def test_no_keycloak_service_without_the_sso_profile(renders, switch: str):
    for label in PRODUCT_LINES:
        assert "sso" not in _profiles(renders[switch]["__argv__"][label]), (switch, label)
        cfg = renders[switch][label]
        found = sorted(n for n in cfg["services"] if n.startswith("keycloak"))
        assert not found, (switch, label, "Keycloak services rendered with SSO off", found)
        # The rest of the line is there: this is not an empty render.
        assert "sidecar-a" in cfg["services"] and "cert-rotator" in cfg["services"], (switch, label)


@pytest.mark.parametrize("switch", ["absent", "0", "true"])
def test_lab_lines_render_keycloak_whatever_the_switch_says(renders, switch: str):
    """Pinned as it is today, not as a goal. The switch does its part on the lab lines (no
    `--profile sso` in the argv when it is off), but docker-compose.lab-appliance.yml overrides
    the three services to `profiles: ["appliance", "sso"]` ("Lab HA always enables Keycloak with
    the appliance profile"), and every lab argv has `--profile appliance`. So "Keycloak only when
    SSO is on" does not hold on a lab box. If the lab is to follow the switch, that override goes
    and these lines move to PRODUCT_LINES."""
    lab = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    for name in sorted(TRIO):
        assert re.search(rf'(?m)^  {re.escape(name)}:\n    profiles: !override \["appliance", "sso"\]$', lab), name
    for label in LAB_LINES:
        argv = renders[switch]["__argv__"][label]
        assert "docker-compose.lab-appliance.yml" in argv and "appliance" in _profiles(argv), (switch, label)
        assert "sso" not in _profiles(argv), (switch, label, "the switch is off: no sso profile in the argv")
        found = {n for n in renders[switch][label]["services"] if n.startswith("keycloak")}
        assert found == TRIO, (switch, label, found)


def test_all_three_keycloak_services_with_the_sso_profile(renders):
    for label, argv in renders["on"]["__argv__"].items():
        assert "sso" in [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--profile"], (
            label,
            "SWG_SSO_ENABLED=1 did not add --profile sso",
        )
        cfg = renders["on"][label]
        found = {n for n in cfg["services"] if n.startswith("keycloak")}
        assert found == TRIO, (label, found)
        # The switch adds the three services and removes nothing.
        off = set(renders["absent"][label]["services"])
        assert set(cfg["services"]) == off | TRIO, (label, sorted(set(cfg["services"]) ^ (off | TRIO)))


def test_keycloak_runs_in_production_mode_on_postgres(renders):
    for label in ("lite", "community", "standard", "ha lab"):
        services = renders["on"][label]["services"]
        kc = services["keycloak"]
        command = kc.get("command")
        words = command if isinstance(command, list) else shlex.split(command or "")
        assert words[:1] == ["start"] and "start-dev" not in words, (label, words)
        env = _env(kc)
        assert env.get("KC_DB") == "postgres" and "keycloak-db" in env.get("KC_DB_URL", ""), (label, "not on PostgreSQL")
        assert "keycloak-db" in (kc.get("depends_on") or {}), label
        assert services["keycloak-db"]["image"].startswith("postgres:"), label


def test_file_secrets_reach_the_trio_and_nothing_else(renders):
    """`KEYCLOAK_DB_PASSWORD`, `KC_DB_PASSWORD`, `POSTGRES_PASSWORD` and the bootstrap admin
    password of the two per-service files: in the three Keycloak services, nowhere else."""
    for label in ("lite", "community", "standard", "ha lab"):
        cfg = renders["on"][label]
        kc, init, db = (_env(cfg["services"][n]) for n in ("keycloak", "keycloak-init", "keycloak-db"))
        # Each consumer has what its image reads, from its file.
        assert kc.get("KC_DB_PASSWORD") == FILE_DB_PW and kc.get("KEYCLOAK_ADMIN_PASSWORD") == FILE_ADMIN_PW, label
        assert kc.get("KC_BOOTSTRAP_ADMIN_PASSWORD") == FILE_ADMIN_PW, label
        # The bootstrap admin name is the one of the file, for Keycloak and for the job that
        # logs in with it; the database user is fixed by the compose files on both ends.
        assert kc.get("KEYCLOAK_ADMIN") == kc.get("KC_BOOTSTRAP_ADMIN_USERNAME") == FILE_ADMIN_NAME, label
        assert init.get("KEYCLOAK_ADMIN") == FILE_ADMIN_NAME and "KEYCLOAK_MASTER_USER" not in init, label
        assert db.get("POSTGRES_USER") == kc.get("KC_DB_USERNAME") == "keycloak", label
        assert db.get("POSTGRES_PASSWORD") == FILE_DB_PW, label
        assert init.get("KEYCLOAK_ADMIN_PASSWORD") == FILE_ADMIN_PW, label
        # The database password is in no service but the database and Keycloak itself
        # (keycloak-init reads keycloak.env too: it is the same file).
        assert _holders(cfg, (FILE_DB_PW,)) == TRIO, (label, _holders(cfg, (FILE_DB_PW,)) ^ TRIO)
        assert _holders(cfg, FILE_VALUES) == TRIO, (label, "a per-service file value leaked to", _holders(cfg, FILE_VALUES) - TRIO)
        # And the trio does not take them from the shell / shared .env interpolation instead.
        for name in TRIO:
            leaked = [k for k, v in _env(cfg["services"][name]).items() if v in (SHELL_ADMIN_PW, SHELL_DB_PW)]
            assert not leaked, (label, name, "takes a Keycloak secret from the shell", leaked)


@pytest.mark.parametrize("switch", ["absent", "on"])
def test_no_service_gets_a_keycloak_password_by_interpolation(renders, switch: str):
    """`${KEYCLOAK_ADMIN_PASSWORD}` / `${KEYCLOAK_DB_PASSWORD}` (from the shared .env on an
    appliance, the shell here) are interpolated into no service. Up to W3-K the admin one went
    to the control sidecars (a pinned residual); F-168 gave them the scoped directory client."""
    for label in ("lite", "community", "standard", "ha lab"):
        cfg = renders[switch][label]
        assert CONTROL_SIDECARS & set(cfg["services"]), (switch, label, "no control sidecar rendered")
        assert not _holders(cfg, (SHELL_ADMIN_PW,)), (switch, label, "admin password interpolated into", _holders(cfg, (SHELL_ADMIN_PW,)))
        assert not _holders(cfg, (SHELL_DB_PW,)), (switch, label, "database password interpolated into", _holders(cfg, (SHELL_DB_PW,)))


# --- no password on a command line (keycloak-init) ----------------------------------------


def _words(value) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else shlex.split(str(value))


def test_keycloak_init_command_carries_no_password(renders):
    """The arguments of a process are readable by other users of the host. The rendered command
    (and entrypoint) of keycloak-init has no password, no `--master-password`, and nothing
    that expands to one; the job gets the password from its environment (secrets/keycloak.env)."""
    import json

    for label in ("lite", "community", "standard", "ha lab"):
        init = renders["on"][label]["services"]["keycloak-init"]
        words = _words(init.get("entrypoint")) + _words(init.get("command"))
        text = json.dumps(words)
        assert "keycloak_configure_ai_swg.py" in text, (label, words)
        for secret in (FILE_ADMIN_PW, SHELL_ADMIN_PW, FILE_DB_PW, SHELL_DB_PW):
            assert secret not in text, (label, "a password value is in the command of keycloak-init")
        assert "--master-password" not in text, (label, words)
        assert "PASSWORD" not in text.upper(), (label, "the command names a password variable", words)
        assert "$" not in text.replace("$$(seq 1 60)", "").replace("$(seq 1 60)", ""), (label, "an expansion in the command", words)
        # Where it does come from: the file, through the environment.
        env = _env(init)
        assert env.get("KEYCLOAK_ADMIN_PASSWORD") == FILE_ADMIN_PW, label
        assert "KEYCLOAK_MASTER_PASSWORD" not in env, label


def test_no_compose_file_passes_a_password_argument_to_the_configure_script():
    """The sources, not only the four rendered lines: every compose file of the repository."""
    offenders = []
    for path in sorted(ROOT.glob("*.yml")) + sorted((ROOT / "compose").rglob("*.yml")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split(" #", 1)[0]
            if code.lstrip().startswith("#"):
                continue
            if "--master-password" in code or ("keycloak_configure_ai_swg.py" in code and "PASSWORD" in code.upper()):
                offenders.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()}")
    assert not offenders, offenders


# --- one switch value for every sidecar ----------------------------------------------------


@pytest.mark.parametrize("switch,want", [("absent", "0"), ("0", "0"), ("true", "true"), ("on", "1")])
def test_every_sidecar_gets_the_switch_the_same_way(renders, switch: str, want: str):
    """sidecar-c and sidecar-d get SWG_SSO_ENABLED from the same `environment:` entry as
    sidecar-a and sidecar-b: whatever the line and the switch, all sidecars of a render carry
    one value (and it is the one the stack start exports, else 0)."""
    for label in ("lite", "community", "standard", "ha lab"):
        services = renders[switch][label]["services"]
        sidecars = {n: _env(svc).get("SWG_SSO_ENABLED") for n, svc in services.items() if n == "sidecar" or n.startswith("sidecar-")}
        assert sidecars, label
        assert set(sidecars.values()) == {want}, (switch, label, sidecars)
    # Every line that has them: the HA lab line runs all four.
    assert {"sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"} <= set(renders[switch]["ha lab"]["services"])


def test_the_switch_entry_is_the_same_text_for_the_four_ha_sidecars():
    import re as _re

    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for name in ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"):
        m = _re.search(rf"(?ms)^  {name}:\n(.*?)(?=^  [A-Za-z0-9_.-]+:\n)", text)
        assert m, name
        entries = [l.strip() for l in m.group(1).splitlines() if "SWG_SSO_ENABLED" in l and not l.strip().startswith("#")]
        assert entries == ["- SWG_SSO_ENABLED=${SWG_SSO_ENABLED:-0}"], (name, entries)



# --- the shared .env: no service gets the two passwords from it (W3-K) ---------------------
# Two channels. (1) Interpolation: `${KEYCLOAK_ADMIN_PASSWORD}` in an `environment:` entry, pinned
# above: none (F-168). (2) `env_file: .env`: a service that lists the shared .env gets every key
# of it, these two included. Up to W3-K that was a pinned residual (the content workers, every
# sidecar); F-131 took the shared .env off every service. Pinned per line: nobody, on any line.

DOTENV_ADMIN_PW = "fixture-keycloak-admin-password-only-in-the-shared-dotenv"
DOTENV_DB_PW = "fixture-keycloak-db-password-only-in-the-shared-dotenv"
ENV_FILE_ADMIN: dict[str, set[str]] = {"lite": set(), "community": set(), "standard": set(), "ha lab": set()}
ENV_FILE_DB: dict[str, set[str]] = {"lite": set(), "community": set(), "standard": set(), "ha lab": set()}


@pytest.fixture(scope="module")
def dotenv_renders():
    """The four lines with the two passwords in the shared .env (other values than the shell's
    and the per-service files'), switch absent and on."""
    env = _base_env()
    dotenv = f"KEYCLOAK_ADMIN_PASSWORD={DOTENV_ADMIN_PW}\nKEYCLOAK_DB_PASSWORD={DOTENV_DB_PW}\n"
    out: dict[str, dict[str, dict]] = {}
    with pytest.MonkeyPatch.context() as mp:
        for name, sso in (("absent", None), ("on", "1")):
            case_env = dict(env) if sso is None else dict(env, SWG_SSO_ENABLED=sso)
            out[name] = {
                label: run_compose_config_in_temp_project(
                    argv, case_env, dotenv=dotenv, secrets={"keycloak.env": KEYCLOAK_ENV, "keycloak-db.env": KEYCLOAK_DB_ENV}
                )
                for label, argv in _argvs(env, sso, mp).items()
            }
    return out


@pytest.mark.parametrize("switch", ["absent", "on"])
def test_services_that_get_the_keycloak_passwords_through_the_shared_dotenv_file(dotenv_renders, switch: str):
    for label in ("lite", "community", "standard", "ha lab"):
        cfg = dotenv_renders[switch][label]
        admin, db = _holders(cfg, (DOTENV_ADMIN_PW,)), _holders(cfg, (DOTENV_DB_PW,))
        assert admin == ENV_FILE_ADMIN[label], (switch, label, "admin password through env_file: .env", sorted(admin ^ ENV_FILE_ADMIN[label]))
        assert db == ENV_FILE_DB[label], (switch, label, "database password through env_file: .env", sorted(db ^ ENV_FILE_DB[label]))
        # Keycloak, its job and its database never take them from the shared .env.
        assert not (admin | db) & TRIO, (switch, label)
        # The interpolation channel stays closed whatever the .env holds.
        assert not _holders(cfg, (SHELL_ADMIN_PW,)), (switch, label)
        assert not _holders(cfg, (SHELL_DB_PW,)), (switch, label)
        # Not an empty render: the services that listed the shared .env up to W3-K are there.
        assert {"sidecar-a", "cert-rotator"} <= set(cfg["services"]), (switch, label)


def test_no_compose_file_interpolates_a_keycloak_password_and_the_sidecars_use_the_directory_client():
    """Every `${KEYCLOAK_ADMIN_PASSWORD}` / `${KEYCLOAK_DB_PASSWORD}` of the compose files: none
    (up to W3-K the admin one was in sidecar, sidecar-a and sidecar-b). The control routers that
    log in to Keycloak use the scoped directory client (F-168), not the master admin password."""
    found: dict[str, set[str]] = {}
    for path in sorted(ROOT.glob("*.yml")) + sorted((ROOT / "compose").rglob("*.yml")):
        if "archive" in path.relative_to(ROOT).parts:
            continue
        service = None
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
            if m:
                service = m.group(1)
            code = line.split(" #", 1)[0]
            if code.lstrip().startswith("#"):
                continue
            assert "${KEYCLOAK_DB_PASSWORD" not in code, (path.name, line.strip())
            if "${KEYCLOAK_ADMIN_PASSWORD" in code:
                found.setdefault(path.relative_to(ROOT).as_posix(), set()).add(service or "?")
    assert found == {}, found
    # The code paths that log in to Keycloak, both behind the control role (sidecar/app/main.py):
    # the directory client's secret, never the admin password.
    for rel in ("sidecar/app/admin_keycloak_ldap.py", "sidecar/app/access/keycloak_groups.py"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        assert 'os.getenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET")' in src, rel
        assert "KEYCLOAK_ADMIN_PASSWORD" not in src, rel
    main = (ROOT / "sidecar/app/main.py").read_text(encoding="utf-8")
    assert '("control", admin_keycloak_ldap_router)' in main
    # sidecar-c / sidecar-d are not control sidecars on the line that runs them.
    lab = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    for name, role in (("sidecar-a", "control"), ("sidecar-b", "control"), ("sidecar-c", "classify"), ("sidecar-d", "classify")):
        m = re.search(rf"(?ms)^  {name}:\n(.*?)(?=^  [A-Za-z0-9_.-]+:\n)", lab)
        assert m and f"SWG_SIDECAR_ROLE={role}" in m.group(1), (name, role)
