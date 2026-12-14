"""F-003 / F-008: cert-rotator sits on the private `certmgmt` network only (rendered compose).

Product argv: scripts/release/lib-community-compose.sh (Lite / Community).
HA lab argv: HA_COMPOSE in scripts/appliance/deploy-lab-appliance-ha.sh; standard argv:
scripts/appliance/deploy-appliance.sh --layout standard --print-compose.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import stat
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

NET = "certmgmt"
TOKEN_VAR = "CERT_ROTATOR_API_TOKEN"
# Made-up values. The token is in secrets/cert-rotator.env only (as stack-prepare and Setup
# write it: secrets/sidecar.env, which every sidecar reads, does not carry it); the shell has
# another value, so the value a service ends up with says where it came from.
FIXTURE_TOKEN = "fixture-cert-rotator-token-0123456789abcdef"  # secrets/cert-rotator.env
SHELL_TOKEN = "fixture-cert-rotator-token-from-the-shell-not-a-secrets-file"
FIXTURE_VALUES = (FIXTURE_TOKEN, SHELL_TOKEN)
# The services that call the rotator's API: the rotator itself and the control sidecars
# (`sidecar` is the single-sidecar profile; no layout below renders it).
TOKEN_HOLDERS = {"cert-rotator", "sidecar", "sidecar-a", "sidecar-b"}
# Callers found in code: certificates.py / metrics_api.py (sidecar-a, sidecar-b), the
# Prometheus cert-rotator job (prometheus_ha), the rotator's TLS probe (admin-ui, https).
ALLOWED_MEMBERS = {"cert-rotator", "sidecar-a", "sidecar-b", "prometheus_ha", "admin-ui"}
HTTPS_OVERLAY = "compose/admin-ui-https.yml"


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


def _repo_state() -> dict[str, tuple]:
    """The repository's ``.env`` and everything in ``secrets/``: kind, mode, size, mtime and a
    digest of the bytes (never the bytes: on a lab checkout these are the live secrets)."""
    state: dict[str, tuple] = {}
    secrets = ROOT / "secrets"
    paths = [ROOT / ".env", secrets]
    if secrets.is_dir() and not secrets.is_symlink():
        paths += sorted(secrets.iterdir())
    for path in paths:
        rel = str(path.relative_to(ROOT))
        try:
            st = path.lstat()
        except FileNotFoundError:
            state[rel] = ("absent",)
            continue
        if stat.S_ISREG(st.st_mode):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            state[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, st.st_ino, digest)
        elif stat.S_ISDIR(st.st_mode):
            state[rel] = ("dir", stat.S_IMODE(st.st_mode), st.st_mtime_ns)
        else:
            state[rel] = ("other", st.st_mode, st.st_mtime_ns, os.readlink(path) if path.is_symlink() else "")
    return state


class _RepoStateBefore:
    """The state before the first render. Its repr says nothing (pytest prints the arguments of
    a failing test), and a comparison gives path names only."""

    def __init__(self) -> None:
        self._before = _repo_state()

    def __repr__(self) -> str:
        return "<state of the repository .env and secrets/ before the first render>"

    def changed_paths(self) -> list[str]:
        now = _repo_state()
        return sorted(k for k in set(now) | set(self._before) if now.get(k) != self._before.get(k))


def _holds_a_fixture_value(path: Path) -> bool:
    body = path.read_bytes()
    return any(value.encode() in body for value in FIXTURE_VALUES)


@pytest.fixture(scope="module")
def repo_state_before() -> _RepoStateBefore:
    # Taken before the first render (the session fixture has already created missing stubs).
    return _RepoStateBefore()


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    e = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    # The shell (and so the shared .env interpolation) carries another value than the secrets
    # files: a service that shows it took the token from there, not from its secrets file.
    e["CERT_ROTATOR_API_TOKEN"] = SHELL_TOKEN
    e.pop("ADMIN_UI_SCHEME", None)
    return e


def _render(argv: list[str], env: dict[str, str], replace: dict[str, str] | None = None) -> dict:
    # W2-K2: token lives in per-service secrets/*.env (not the shared .env). Compose still
    # needs a project .env file for services that list env_file: .env, but the rotator token
    # must not appear there or every .env consumer would receive it.
    # The fixture files are written in a temporary project directory, never in the checkout:
    # on a lab appliance the checkout's .env and secrets/*.env are the live ones.
    return run_compose_config_in_temp_project(
        argv,
        env,
        dotenv="# compose test stub — no CERT_ROTATOR_API_TOKEN here\n",
        secrets={
            "cert-rotator.env": f"{TOKEN_VAR}={FIXTURE_TOKEN}\n",
            "sidecar.env": "# no CERT_ROTATOR_API_TOKEN here: it is in cert-rotator.env only\n",
            "mongodb.env": "",
        },
        replace=replace,
    )


def _cases(env: dict[str, str]):
    https_env = dict(env, ADMIN_UI_SCHEME="https")
    yield "community http", compose_argv_with_env_file(appliance_pack_argv("community", env)), env, False
    yield "lite http", compose_argv_with_env_file(appliance_pack_argv("lite", env)), env, False
    community_https = appliance_pack_argv("community", https_env)
    assert HTTPS_OVERLAY in community_https
    yield "community https", compose_argv_with_env_file(community_https), https_env, False
    yield "ha lab http", _lab_ha_argv(), env, True
    yield "ha lab https", [*_lab_ha_argv(), "-f", HTTPS_OVERLAY], https_env, True
    yield "standard http", deploy_print_compose_argv(layout="standard"), env, False


def _nets(svc: dict) -> set[str]:
    return set((svc.get("networks") or {}).keys())


def _env(svc: dict) -> dict[str, str]:
    raw = svc.get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if isinstance(item, str) and "=" in item)
    return {k: ("" if v is None else str(v)) for k, v in raw.items()}


@pytest.fixture(scope="module")
def rendered(env: dict[str, str], repo_state_before: _RepoStateBefore):
    # repo_state_before: the repository state is recorded before the first render.
    out = []
    for label, argv, case_env, ha in _cases(env):
        out.append((label, _render(argv, case_env), case_env.get("ADMIN_UI_SCHEME") == "https", ha))
    return out


def test_cert_rotator_is_on_certmgmt_only(rendered):
    for label, cfg, _https, _ha in rendered:
        rot = cfg["services"]["cert-rotator"]
        assert _nets(rot) == {NET}, label
        assert "swg-cert-rotator" in (rot["networks"][NET].get("aliases") or []), label
        ports = rot.get("ports") or []
        assert [(p.get("host_ip"), str(p.get("published"))) for p in ports] == [("127.0.0.1", "9099")], label


def test_certmgmt_is_a_bridge_not_internal(rendered):
    # The loopback publish 127.0.0.1:9099 (lab scripts) needs a non-internal network.
    for label, cfg, _https, _ha in rendered:
        net = cfg["networks"][NET]
        assert net.get("driver", "bridge") == "bridge", label
        assert not net.get("internal"), label


def test_only_callers_are_members(rendered):
    for label, cfg, https, ha in rendered:
        members = {n for n, s in cfg["services"].items() if NET in _nets(s)}
        assert members <= ALLOWED_MEMBERS, (label, members - ALLOWED_MEMBERS)
        assert not {m for m in members if m.startswith("envoy") or m.startswith("goblin")}, label
        assert "tls-bump" not in members and "sidecar-c" not in members and "sidecar-d" not in members, label
        assert {"cert-rotator", "sidecar-a", "prometheus_ha"} <= members, (label, members)
        if ha:
            assert "sidecar-b" in members, label
        if "sidecar-b" in cfg["services"]:
            assert "sidecar-b" in members, label
        if https:
            assert "admin-ui" in members, label
        # Every member keeps its old networks too (compose merges `networks` maps).
        for m in members - {"cert-rotator"}:
            assert "swg-network" in _nets(cfg["services"][m]), (label, m)


def _assert_token_from_secrets_files(label: str, cfg: dict) -> None:
    # The rendered config has no `env_file` list to look at: compose (v5 on the host) resolves
    # the files into `environment` and drops the key. The entry is proved by the value instead:
    # FIXTURE_TOKEN exists only in the project's secrets/cert-rotator.env, so a service has it
    # only through its own env_file entry for that file.
    rot = cfg["services"]["cert-rotator"]
    assert _env(rot).get(TOKEN_VAR) == FIXTURE_TOKEN, (
        label,
        "cert-rotator must take the token from secrets/cert-rotator.env (env_file)",
    )

    for name in ("sidecar-a", "sidecar-b"):
        if name not in cfg["services"]:
            continue
        svc = cfg["services"][name]
        assert _env(svc).get(TOKEN_VAR) == FIXTURE_TOKEN, (
            label,
            name,
            "must take the token from secrets/cert-rotator.env (env_file)",
        )


def _assert_no_other_service_has_the_token(label: str, cfg: dict) -> None:
    holders = {n for n, s in cfg["services"].items() if FIXTURE_TOKEN in _env(s).values()}
    allowed = TOKEN_HOLDERS & set(cfg["services"])
    assert holders == allowed, (label, "token leaked to", holders - allowed, "or missing from", allowed - holders)
    # Nobody takes it from the shell or the shared .env interpolation (that would hand it to
    # every service that names the variable, which is what W2-K2 removed).
    from_shell = {n for n, s in cfg["services"].items() if SHELL_TOKEN in _env(s).values()}
    assert not from_shell, (label, "token interpolated from the shell / shared .env into", from_shell)


def test_token_reaches_rotator_and_control_sidecars(rendered):
    """Rotator + control sidecars get CERT_ROTATOR_API_TOKEN from their secrets env_file;
    no other service does. Fails if the secrets file entry is removed from any of the three
    (test_token_check_fails_when_a_secrets_env_file_entry_is_removed proves that).
    """
    # Every layout is checked, and all of them are reported (not only the first that fails).
    problems = []
    for label, cfg, _https, _ha in rendered:
        for check in (_assert_token_from_secrets_files, _assert_no_other_service_has_the_token):
            try:
                check(label, cfg)
            except AssertionError as exc:
                problems.append(str(exc).splitlines()[0])
    assert not problems, problems


def _without_secrets_env_file(compose: str, service: str) -> str:
    """docker-compose.yml with the secrets env_file entry of ``service`` taken out."""
    start = compose.index(f"\n  {service}:\n")
    nxt = re.search(r"\n  [A-Za-z0-9_.-]+:\n", compose[start + 1 :])
    end = start + 1 + nxt.start() if nxt else len(compose)
    block = compose[start:end]
    if service == "cert-rotator":
        # Its only env_file entry: the key goes with it (an empty list is not valid).
        entry = "    env_file:\n      - ./secrets/cert-rotator.env\n"
    else:
        entry = "      - ./secrets/cert-rotator.env\n"
    assert block.count(entry) == 1, (service, "secrets env_file entry not found once in docker-compose.yml")
    return compose[:start] + block.replace(entry, "") + compose[end:]


TOKEN_SERVICES = ("cert-rotator", "sidecar-a", "sidecar-b")


@pytest.fixture(scope="module")
def edited_copies(env: dict[str, str], repo_state_before) -> dict[str, dict]:
    """HA lab layout (it has the rotator and both control sidecars) rendered from a copy of
    docker-compose.yml in the temporary project: once unedited, and once per service with that
    service's secrets env_file entry removed. The checkout is not edited."""
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    argv = _lab_ha_argv()
    assert argv.count("docker-compose.yml") == 1, "HA lab argv must name docker-compose.yml by its relative path"
    out = {"unedited": _render(argv, env, replace={"docker-compose.yml": compose})}
    for service in TOKEN_SERVICES:
        out[service] = _render(argv, env, replace={"docker-compose.yml": _without_secrets_env_file(compose, service)})
    return out


@pytest.mark.parametrize("service", TOKEN_SERVICES)
def test_token_check_fails_when_a_secrets_env_file_entry_is_removed(edited_copies, service):
    """The check above is only worth something if it fails when one of the three loses its
    secrets file."""
    # The copy as it is passes: a failure below is the removed entry, not the copy.
    _assert_token_from_secrets_files("ha lab http, unedited copy", edited_copies["unedited"])
    cfg = edited_copies[service]
    assert service in cfg["services"]
    with pytest.raises(AssertionError) as failure:
        _assert_token_from_secrets_files(f"ha lab http without the {service} entry", cfg)
    assert service in str(failure.value), "the failure must name the service that lost its entry"
    # The other two still have theirs: only the edited service lost the token.
    for other in TOKEN_SERVICES:
        got = _env(cfg["services"][other]).get(TOKEN_VAR)
        assert (got == FIXTURE_TOKEN) == (other != service), (service, other)


def test_only_the_rotator_and_control_sidecars_list_the_token_file():
    """Static twin of the render check, for every compose file and overlay in the repository
    (a render only sees the layouts it is given): `secrets/cert-rotator.env` is an env_file of
    cert-rotator, sidecar, sidecar-a and sidecar-b in docker-compose.yml and of nothing else."""
    listed: dict[str, set[str]] = {}
    files = sorted(
        p
        for pattern in ("docker-compose*.yml", "compose/**/*.yml", "third_party/goblin/deploy/appliance/*.yml")
        for p in ROOT.glob(pattern)
    )
    assert ROOT / "docker-compose.yml" in files
    for path in files:
        service = None
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
            if m:
                service = m.group(1)
            if "secrets/cert-rotator.env" in line and not line.lstrip().startswith("#"):
                listed.setdefault(str(path.relative_to(ROOT)), set()).add(service or "?")
    assert listed == {"docker-compose.yml": TOKEN_HOLDERS}, listed


def test_envoy_containers_match_the_layout(rendered):
    # F-008: single-Envoy layouts must not make the rotator wait on a missing envoy-b.
    for label, cfg, _https, ha in rendered:
        want = "envoy-a,envoy-b" if ha else "envoy-a"
        assert _env(cfg["services"]["cert-rotator"]).get("ENVOY_CONTAINERS") == want, label
        for name in want.split(","):
            assert name in cfg["services"], (label, name)


def test_no_repo_dotenv_left_behind(rendered, edited_copies, repo_state_before):
    # No .env is created in the checkout, and one that was there (a lab checkout) is not touched.
    assert ".env" not in repo_state_before.changed_paths(), "the repository .env was created, changed or removed"
    assert os.environ.get(TOKEN_VAR) not in FIXTURE_VALUES


def test_repository_secrets_are_untouched_by_this_module(rendered, edited_copies, repo_state_before):
    """Defect found on the host: `_render` wrote fixture values into the checkout's own
    secrets/*.env and deleted them afterwards (on a lab appliance: the live secrets, and the
    stubs the other compose tests of the run need). Every render of this module has run by
    now (`rendered`, `edited_copies`): names, modes, sizes, mtimes, inodes and content of
    secrets/ (and of .env) are what they were before the first one."""
    changed = repo_state_before.changed_paths()
    assert not changed, ("this module changed the repository", changed)
    for name in ("cert-rotator.env", "sidecar.env", "mongodb.env"):
        assert (ROOT / "secrets" / name).is_file(), (name, "the stub the other compose tests need is gone")
    # And no fixture value was ever written there.
    holders = [p.name for p in sorted((ROOT / "secrets").iterdir()) if p.is_file() and _holds_a_fixture_value(p)]
    assert not holders, ("fixture values written into the repository's secrets/", holders)
