"""The per-service secrets files exist before anything runs docker compose (W2-K2).

Every compose file names `secrets/<service>.env` as required `env_file` entries: a compose
call made before they are written fails with "env file ... not found". The first version of
stack-prepare wrote them after `prep_tls`, which runs `docker compose run`: a box without the
files (first start after an update, or a lab checkout) could not create its TLS material.

Static: the order is read from the scripts, nothing is run.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
LAB_DEPLOY = ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh"

SECRETS_STEPS = ("prep_merge_missing_secrets", "prep_write_service_secrets")
# How the library runs compose: the COMPOSE array of its caller, or the words themselves.
_LIB_COMPOSE_CALL = re.compile(r'"\$\{COMPOSE\[@\]\}"|\bdocker compose\b|"\$DOCKER" compose\b')


def _code_lines(text: str) -> list[str]:
    """Lines without comment lines (a comment may name a step or `docker compose`)."""
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def _functions(path: Path) -> dict[str, list[str]]:
    """name -> code lines of every `name() {` ... `}` function defined at column 0."""
    out: dict[str, list[str]] = {}
    for m in re.finditer(r"(?ms)^([A-Za-z_][A-Za-z0-9_]*)\(\) \{\n(.*?)^\}", path.read_text(encoding="utf-8")):
        out[m.group(1)] = _code_lines(m.group(2))
    return out


def _calls_compose(name: str, funcs: dict[str, list[str]], seen: frozenset[str] = frozenset()) -> bool:
    """True when the function runs compose itself or through a library function it calls."""
    if name in seen or name not in funcs:
        return False
    body = "\n".join(funcs[name])
    if _LIB_COMPOSE_CALL.search(body):
        return True
    called = {other for other in funcs if other != name and re.search(rf"(?<![A-Za-z0-9_]){re.escape(other)}(?![A-Za-z0-9_])", body)}
    return any(_calls_compose(other, funcs, seen | {name}) for other in called)


def _steps(lines: list[str]) -> list[str]:
    return [line.split()[0] for line in lines if line.strip()]


def test_stack_prepare_writes_service_secrets_before_its_first_compose_call():
    funcs = _functions(LIB)
    steps = _steps(funcs["amastan_stack_prepare"])
    for step in SECRETS_STEPS:
        assert steps.count(step) == 1, (step, "must be one step of amastan_stack_prepare", steps)
        assert not _calls_compose(step, funcs), (step, "must not need compose itself")
    assert steps.index("prep_merge_missing_secrets") < steps.index("prep_write_service_secrets"), (
        "the .env is completed (merge-missing) before the service files are written from it"
    )

    compose_steps = [s for s in steps if _calls_compose(s, funcs)]
    # The check is only worth something if it can see a compose call: these two run compose.
    assert "prep_tls" in compose_steps and "prep_mongo_rs" in compose_steps, compose_steps
    first = compose_steps[0]
    for step in SECRETS_STEPS:
        assert steps.index(step) < steps.index(first), (
            f"{step} must come before {first}, the first step of amastan_stack_prepare that runs docker compose",
            steps,
        )
    # Nothing in the body runs compose outside a step function either.
    assert not _LIB_COMPOSE_CALL.search("\n".join(funcs["amastan_stack_prepare"]))


def test_the_compose_detector_follows_calls_between_library_functions():
    funcs = {
        "direct": ['  "${COMPOSE[@]}" run --rm x'],
        "through": ["  helper_one"],
        "helper_one": ["  direct"],
        "none": ["  mkdir -p a", "  none_helper"],
        "none_helper": ["  chmod 600 b"],
        "loop_a": ["  loop_b"],
        "loop_b": ["  loop_a"],
    }
    assert _calls_compose("direct", funcs) and _calls_compose("through", funcs)
    assert not _calls_compose("none", funcs) and not _calls_compose("loop_a", funcs)


# --- the lab deploy scripts -------------------------------------------------------------------
# deploy-appliance.sh (lite / standard layouts; it hands --layout ha to the lab HA script) and
# deploy-lab-appliance-ha.sh (function deploy_ha_on_appliance). Both write the service files
# before their first compose call, and a helper script they start counts as a compose call
# when it runs compose: lab-teardown-legacy-stacks.sh does (`docker compose ... down`), and the
# lab deploy started it before its prepare step, so on a first deploy of this branch its
# compose calls failed (silenced) and the old stacks stayed up.

DEPLOY = ROOT / "scripts/appliance/deploy-appliance.sh"
TEARDOWN = "scripts/appliance/lab-teardown-legacy-stacks.sh"

# A compose execution: `${HA_COMPOSE} <subcommand>`, `${COMPOSE_CMD} <subcommand>`, a COMPOSE
# array, or the words `docker compose` in a command. Lines that only build, print or pass the
# argv on (`HA_COMPOSE="${HA_COMPOSE} --profile x"`, `printf '%s' 'docker compose ...'`) are not.
_SUBCOMMAND = r"(?:build|up|run|rm|config|ps|down|stop|start|restart|pull|exec|logs|kill|create)\b"
_SCRIPT_COMPOSE_CALL = re.compile(
    r"\$\{(?:HA_COMPOSE|COMPOSE_CMD)\}\s+(?:--profile\s+\S+\s+)*" + _SUBCOMMAND
    + r'|"\$\{[A-Z_]*COMPOSE[A-Z_]*\[@\]\}"'
    + r"|(?:^|[;&|(]\s*|\b(?:then|do|if)\s+|!\s+)docker compose\b"
)
_HELPER_SCRIPT = re.compile(r'(?:\./|"\$\{(?:ROOT|REMOTE_DIR)\}/)(scripts/[A-Za-z0-9_./-]+\.sh)')


def _runs_compose(line: str) -> bool:
    stripped = line.strip()
    if re.match(r"^(?:export\s+|local\s+)?[A-Za-z_][A-Za-z0-9_]*=", stripped):
        return False
    if re.match(r"^(?:echo|printf)\b", stripped):
        return False
    return bool(_SCRIPT_COMPOSE_CALL.search(stripped))


def _script_runs_compose(rel: str) -> bool:
    path = ROOT / rel
    return path.is_file() and any(_runs_compose(line) for line in _code_lines(path.read_text(encoding="utf-8")))


def _compose_events(lines: list[str]) -> list[tuple[int, str]]:
    """(index, why) for every line that runs compose, itself or through a helper script."""
    events = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if _runs_compose(line):
            events.append((i, stripped))
        elif re.match(r"^(?:export\s+|local\s+)?[A-Za-z_][A-Za-z0-9_]*=", stripped) and "$(" not in stripped and "`" not in stripped:
            continue  # a path kept in a variable starts nothing
        elif not re.match(r"^(?:chmod|source|\.)\s", stripped):
            for rel in _HELPER_SCRIPT.findall(stripped):
                if _script_runs_compose(rel):
                    events.append((i, f"{rel} (runs docker compose)"))
    return events


def _sourced_before(lines: list[str], end: int) -> list[str]:
    out = []
    for line in lines[:end]:
        if re.match(r"^(?:source|\.)\s", line.strip()):
            out += re.findall(r"scripts/[A-Za-z0-9_./-]+\.sh", line)
    return out


def _first(lines: list[str], needle: str) -> int:
    hits = [i for i, line in enumerate(lines) if line.strip() == needle]
    assert hits, (needle, "not found")
    return hits[0]


def _assert_prepared_before_compose(lines: list[str], token_steps: list[str]) -> tuple[int, str]:
    events = _compose_events(lines)
    assert events, "no compose call found: the detector is broken"
    first, why = events[0]
    secrets = _first(lines, "prep_write_service_secrets")
    assert secrets < first, (
        "secrets/<service>.env must be written before the first compose call",
        lines[secrets].strip(),
        why,
    )
    for step in token_steps:
        assert _first(lines, step) < secrets, (step, "completes the .env the service files are written from")
    # Sourcing a library runs nothing; the libraries sourced before that point must not be a
    # way to run compose unseen (the stack-prepare library is the prepare step itself).
    for rel in _sourced_before(lines, first):
        if rel.endswith("stack-prepare/lib-stack-prepare.sh"):
            continue
        assert not _script_runs_compose(rel), (rel, "is sourced before the prepare step and runs docker compose")
    return first, why


def test_the_teardown_helper_is_a_compose_caller():
    assert _script_runs_compose(TEARDOWN)
    # And the other helpers started before the prepare steps are not.
    for rel in ("scripts/appliance/rewrite-appliance-lan-ip.sh", "scripts/ops/ensure-dlp-engine-token.sh",
                "scripts/ops/ensure-cert-rotator-token.sh"):  # fmt: skip
        assert (ROOT / rel).is_file() and not _script_runs_compose(rel), rel


def test_lab_deploy_prepares_before_its_first_compose_call():
    """deploy_ha_on_appliance: the token steps, then prep_write_service_secrets, then the legacy
    teardown (the first thing that runs compose), and only later `${HA_COMPOSE} build`."""
    lines = _functions(LAB_DEPLOY)["deploy_ha_on_appliance"]
    first, why = _assert_prepared_before_compose(
        lines, ["./scripts/ops/ensure-dlp-engine-token.sh", "./scripts/ops/ensure-cert-rotator-token.sh"]
    )
    teardown = _first(lines, f"./{TEARDOWN}")
    assert first == teardown and TEARDOWN in why, ("the legacy teardown is the first compose caller of the lab deploy", why)

    own = [i for i, line in enumerate(lines) if _runs_compose(line)]
    assert own and lines[own[0]].strip().startswith("${HA_COMPOSE} build "), lines[own[0]]
    # The ownership step is where it was: after the files the deploy creates, before the build.
    dirs = _first(lines, "prep_dirs")
    assert teardown < dirs < own[0]
    assert sum(1 for line in lines if line.strip() == "prep_dirs") == 1


def test_deploy_appliance_prepares_before_its_first_compose_call():
    """deploy-appliance.sh, lite / standard path (everything after the --layout ha hand-over):
    the token steps, then prep_write_service_secrets, then `${COMPOSE_CMD} config --quiet`."""
    lines = _code_lines(DEPLOY.read_text(encoding="utf-8"))
    handover = _first(lines, 'exec bash "${ROOT}/scripts/appliance/deploy-lab-appliance-ha.sh"')
    # Nothing before the hand-over runs compose (argument parsing, --print-compose, parity check).
    before = [why for i, why in _compose_events(lines[:handover]) if "deploy-lab-appliance-ha.sh" not in why]
    assert not before, before
    rest = lines[handover + 1 :]
    first, why = _assert_prepared_before_compose(
        rest, ['"${ROOT}/scripts/ops/ensure-dlp-engine-token.sh"', '"${ROOT}/scripts/ops/ensure-cert-rotator-token.sh"']
    )
    assert why == "${COMPOSE_CMD} config --quiet", why
    assert "prep_dirs" not in [line.strip() for line in rest], "deploy-appliance.sh writes the files only (no ownership step)"


def test_the_script_compose_detector():
    assert _runs_compose("  ${HA_COMPOSE} build sidecar-a sidecar-b")
    assert _runs_compose("${COMPOSE_CMD} config --quiet")
    assert _runs_compose("  ${COMPOSE_CMD} up -d sidecar-a")
    assert _runs_compose("  if _flag_on X; then ${HA_COMPOSE} build mail-engine; fi")
    assert _runs_compose('    ${HA_COMPOSE} --profile email rm -s -f email-ingester >/dev/null 2>&1 || true')
    assert _runs_compose("docker compose -p swg-project-staging down --remove-orphans 2>/dev/null || true")
    assert _runs_compose('  "${COMPOSE[@]}" exec -T sidecar-a true')
    assert not _runs_compose('      HA_COMPOSE="${HA_COMPOSE} --profile ${_p}"')
    assert not _runs_compose('  HA_COMPOSE="${HA_COMPOSE}" STAMP="x" ./scripts/appliance/record-deploy-manifest.sh')
    assert not _runs_compose("  HA_COMPOSE='docker compose -p swg-project -f docker-compose.yml'")
    assert not _runs_compose("      printf '%s' 'docker compose -p swg-project -f docker-compose.yml'")
    assert not _runs_compose("COMPOSE=(docker compose -p swg-project \\")
    assert not _runs_compose('  AMASTAN_COMPOSE=( ${SWG_COMPOSE_CMD} )')
    lines = ["  chmod +x scripts/appliance/lab-teardown-legacy-stacks.sh", f"  ./{TEARDOWN}", "  ${HA_COMPOSE} up -d"]
    assert [i for i, _why in _compose_events(lines)] == [1, 2]


# --- W2-L: the SSO switch ---------------------------------------------------------------------
# SWG_SSO_ENABLED decides the `sso` compose profile. An appliance that pre-dates the key always
# ran Keycloak, so stack start adds `SWG_SSO_ENABLED=1` once (the upgrade default). That default,
# like the missing generated secrets, must be in the .env before the per-service files are
# written from it, and before the switch is read: read first, the first start after an update
# would come up without the sso profile and remove the Keycloak containers.

STACK_UP = ROOT / "packaging/image/files/amastan-stack-up"


def test_merge_missing_step_also_writes_the_upgrade_default():
    funcs = _functions(LIB)
    assert "prep_ensure_upgrade_defaults" in _steps(funcs["prep_merge_missing_secrets"]), (
        "prep_merge_missing_secrets must end with the upgrade default (both with and without amastan-priv)"
    )
    assert not _calls_compose("prep_ensure_upgrade_defaults", funcs)
    body = "\n".join(funcs["prep_ensure_upgrade_defaults"])
    assert "SWG_SSO_ENABLED=1" in body and ">>" in body, "the default is appended, never rewritten over a line"


def test_stack_up_writes_the_upgrade_default_before_it_reads_the_switch():
    lines = _code_lines(STACK_UP.read_text(encoding="utf-8"))
    top = [(i, line) for i, line in enumerate(lines) if line and not line[0].isspace()]

    def first(pred, what: str, among=None) -> int:
        hits = [i for i, line in (among if among is not None else list(enumerate(lines))) if pred(line)]
        assert hits, f"amastan-stack-up: {what} not found"
        return hits[0]

    default = first(lambda l: l.strip() == "prep_ensure_upgrade_defaults", "the upgrade default call")
    read = first(lambda l: l.strip() == 'amastan_sso_enabled_resolve "$ROOT/.env"', "the read of SWG_SSO_ENABLED (shared reader)")
    decide = first(lambda l: l.strip() == "COMPOSE+=(--profile sso)", "the sso profile decision")
    prepare = first(lambda l: l.strip() == "amastan_stack_prepare", "the prepare step")
    up = first(lambda l: l.startswith('"${COMPOSE[@]}" up -d'), "the final compose up", top)
    assert default < read < decide < prepare < up, (default, read, decide, prepare, up)
    # No top-level compose call before the prepare step (function bodies run when called).
    early = [line for i, line in top if i < prepare and _runs_compose(line)]
    assert not early, early
    # The leftover removal comes after the final up, and only then.
    removal = first(lambda l: l == "remove_keycloak_leftover", "the Keycloak leftover removal", top)
    assert up < removal


def test_lab_deploys_apply_the_upgrade_default_before_their_first_compose_call():
    """W2-L: a lab box from before SWG_SSO_ENABLED always ran Keycloak. Both lab deploy scripts
    add SWG_SSO_ENABLED=1 when the key is absent, with the stack-prepare function (not a copy),
    once, before the per-service files are written and before anything runs compose."""
    lab = _functions(LAB_DEPLOY)["deploy_ha_on_appliance"]
    deploy = _code_lines(DEPLOY.read_text(encoding="utf-8"))
    handover = _first(deploy, 'exec bash "${ROOT}/scripts/appliance/deploy-lab-appliance-ha.sh"')
    for name, lines in (("deploy-lab-appliance-ha.sh", lab), ("deploy-appliance.sh", deploy[handover + 1 :])):
        calls = [i for i, line in enumerate(lines) if line.strip() == "prep_ensure_upgrade_defaults"]
        assert len(calls) == 1, (name, "the upgrade default is applied once", calls)
        default = calls[0]
        assert default < _first(lines, "prep_write_service_secrets"), (name, "after the service files were written")
        events = _compose_events(lines)
        assert events and default < events[0][0], (name, "the upgrade default comes after a compose call", events[0][1])
        # In the same subshell as the service files: the stack-prepare library is sourced there.
        source = max(i for i, line in enumerate(lines[:default]) if "lib-stack-prepare.sh" in line or "STACK_PREPARE_LIB" in line)
        assert all(line.strip() != ")" for line in lines[source:default]), (name, "the library is not in scope at the call")
    for path in (LAB_DEPLOY, DEPLOY):
        text = path.read_text(encoding="utf-8")
        assert "prep_ensure_upgrade_defaults()" not in text, (path.name, "defines its own copy of the upgrade default")
        assert "SWG_SSO_ENABLED=1" not in "\n".join(_code_lines(text)), (path.name, "writes the switch itself")
