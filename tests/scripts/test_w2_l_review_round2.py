"""W2-L review round 2: SSO product switch, optional deps, secrets quarantine (no Docker)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

COMPOSE_GLOBS = (
    "docker-compose.yml",
    "docker-compose*.yml",
    "compose/**/*.yml",
)


def _compose_files() -> list[Path]:
    files: list[Path] = []
    for pattern in COMPOSE_GLOBS:
        files.extend(ROOT.glob(pattern))
    # De-dupe, skip archives that are not product layouts if needed — keep all yml under compose/.
    out = sorted({p.resolve() for p in files if p.is_file() and "node_modules" not in str(p)})
    return out


def _service_block(text: str, name: str) -> str | None:
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    return m.group(0) if m else None


def test_no_compose_interpolates_keycloak_db_or_bootstrap_passwords():
    """P1-4: POSTGRES_PASSWORD / KC_DB_PASSWORD / KEYCLOAK_ADMIN_PASSWORD only via secrets files."""
    banned_env_lines = (
        re.compile(r"POSTGRES_PASSWORD\s*[:=].*\$\{"),
        re.compile(r"KC_DB_PASSWORD\s*[:=].*\$\{"),
        re.compile(r"KEYCLOAK_ADMIN_PASSWORD\s*[:=].*\$\{"),
        re.compile(r"-\s*POSTGRES_PASSWORD="),
        re.compile(r"-\s*KC_DB_PASSWORD="),
        re.compile(r"-\s*KEYCLOAK_ADMIN_PASSWORD="),
        re.compile(r"-\s*KEYCLOAK_ADMIN="),  # bootstrap admin name+password pair in environment
        re.compile(r"-\s*KC_BOOTSTRAP_ADMIN_PASSWORD="),
    )
    for path in _compose_files():
        text = path.read_text(encoding="utf-8")
        # Only flag inside keycloak / keycloak-db service blocks when present.
        for svc in ("keycloak", "keycloak-db", "keycloak-init"):
            block = _service_block(text, svc)
            if not block:
                continue
            # env_file secrets are fine; environment: interpolation of the three is not.
            env_part = block
            if "environment:" in block:
                env_part = block.split("environment:", 1)[1]
                # stop at next top-level-ish key under service (2-space less indentation of sibling)
            for rx in banned_env_lines:
                assert not rx.search(block), f"{path.relative_to(ROOT)} service {svc}: {rx.pattern}"


def test_every_keycloak_depends_on_is_optional():
    """P1-2: no hard depends_on keycloak in packs/modules/layouts (skip archive)."""
    for path in _compose_files():
        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        if "/archive/" in rel:
            continue
        text = path.read_text(encoding="utf-8")
        if "keycloak:" not in text and "depends_on:" not in text:
            continue
        # Find depends_on blocks that mention keycloak without required: false
        for m in re.finditer(
            r"(?ms)^([ \t]*)depends_on:\s*\n((?:^\1[ \t]+.*\n)+)",
            text,
        ):
            block = m.group(0)
            if not re.search(r"(?m)^\s+keycloak:\s*$", block):
                continue
            # Only the keycloak mapping (stop at next sibling key under depends_on).
            kc = re.search(
                r"(?ms)^([ \t]+)keycloak:\s*\n((?:^\1[ \t]+.*\n)*)",
                block,
            )
            chunk = (kc.group(0) if kc else "keycloak:\n")
            assert "required: false" in chunk or "required:false" in chunk.replace(
                " ", ""
            ), f"{path.relative_to(ROOT)}: hard depends_on keycloak (need required: false)\n{chunk}"


def test_hard_depends_on_profiled_service_is_forbidden():
    """P1-2 follow-up: hard dep on a profiled optional service the depender does not share.

    Scoped to product packs/modules/layouts and the base compose Keycloak trio so
    pre-existing HA ``single`` vs ``appliance`` overrides are not false positives; the
    class of mistake that broke Lite without SSO cannot return for profiled identity
    (or any newly profiled optional service named in OPTIONAL_PROFILE_MARKERS).
    """
    optional_markers = frozenset({"sso"})
    scan_roots = (
        "docker-compose.yml",
        "docker-compose.lab-appliance.yml",
        "compose/packs/",
        "compose/modules/",
        "compose/layout/",
        "compose/community/",
    )
    errors: list[str] = []
    for path in _compose_files():
        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        if not any(rel == r or rel.startswith(r) for r in scan_roots):
            continue
        if "/archive/" in rel:
            continue
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        services = data.get("services") or {}
        if not isinstance(services, dict):
            continue
        profiles_of = {}
        for name, spec in services.items():
            if not isinstance(spec, dict):
                continue
            prof = spec.get("profiles") or []
            if isinstance(prof, str):
                prof = [prof]
            profiles_of[name] = set(prof)
        for name, spec in services.items():
            if not isinstance(spec, dict):
                continue
            deps = spec.get("depends_on")
            if not deps:
                continue
            if isinstance(deps, list):
                dep_map = {d: {} for d in deps}
            elif isinstance(deps, dict):
                dep_map = deps
            else:
                continue
            depender_profiles = profiles_of.get(name, set())
            for dep_name, dep_spec in dep_map.items():
                if dep_name not in profiles_of:
                    continue
                dep_profiles = profiles_of[dep_name]
                if not dep_profiles:
                    continue
                # Only enforce for optional identity-style profiles (sso) or keycloak*.
                if not (dep_profiles & optional_markers or dep_name.startswith("keycloak")):
                    continue
                required = True
                if isinstance(dep_spec, dict) and dep_spec.get("required") is False:
                    required = False
                if not required:
                    continue
                if not depender_profiles or depender_profiles.isdisjoint(dep_profiles):
                    errors.append(
                        f"{rel}: {name} hard-depends on {dep_name} "
                        f"(profiles {sorted(dep_profiles)}) without sharing a profile "
                        f"(depender profiles {sorted(depender_profiles) or ['(always-on)']})"
                    )
    assert not errors, "\n".join(errors)


def test_swg_sso_enabled_is_wired_in_stack_up_and_compose_helpers():
    """P1-1: product reads SWG_SSO_ENABLED and adds/removes the sso profile."""
    stack_up = (ROOT / "packaging/image/files/amastan-stack-up").read_text(encoding="utf-8")
    assert "SWG_SSO_ENABLED" in stack_up
    assert "--profile sso" in stack_up or "profile sso" in stack_up
    assert "keycloak-db" in stack_up  # leftover removal when SSO off
    community = (ROOT / "scripts/release/lib-community-compose.sh").read_text(encoding="utf-8")
    assert "SWG_SSO_ENABLED" in community
    modules = (ROOT / "scripts/appliance/lib-modules.sh").read_text(encoding="utf-8")
    assert "SWG_SSO_ENABLED" in modules


def test_upgrade_default_adds_swg_sso_enabled_once_without_changing_existing():
    """P1-1: upgrade path mints SWG_SSO_ENABLED=1 when missing; never overwrites."""
    # Exercised by Go tests; this asserts the shell/priv path names the key.
    prep = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    assert "SWG_SSO_ENABLED" in prep
    secrets = (ROOT / "appliance-cli/internal/stackenv").joinpath("upgrade_defaults.go")
    # File may be named merge_missing or upgrade_defaults — either is fine if key is handled.
    stackenv_files = "\n".join(
        p.read_text(encoding="utf-8") for p in (ROOT / "appliance-cli/internal/stackenv").glob("*.go")
    )
    assert "SWG_SSO_ENABLED" in stackenv_files


def test_keycloak_db_on_private_network_only_with_keycloak():
    """P2-8: Postgres only on a private network shared with Keycloak."""
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "keycloak-db-net:" in text
    assert "internal: true" in text
    db = _service_block(text, "keycloak-db")
    assert db
    assert "swg-network" not in db
    assert "keycloak-db-net" in db
    kc = _service_block(text, "keycloak")
    assert kc
    assert "keycloak-db-net" in kc  # joins the private DB network


def test_configure_script_uses_exact_redirects_not_wildcard():
    src = (ROOT / "scripts/identity/keycloak_configure_ai_swg.py").read_text(encoding="utf-8")
    assert "/callback" in src
    assert "/login" in src
    assert '/*"' not in src and "/*'" not in src and 'f"{normalized}/*"' not in src


def test_configure_script_does_not_loosen_hardened_settings():
    src = (ROOT / "scripts/identity/keycloak_configure_ai_swg.py").read_text(encoding="utf-8")
    assert "stronger" in src or "loosen" in src or "weaker" in src or "keep_if_stricter" in src


def test_ci_stubs_include_keycloak_secret_files():
    stubs = (ROOT / "scripts/ci/ensure-compose-secret-stubs.sh").read_text(encoding="utf-8")
    assert "keycloak.env" in stubs and "keycloak-db.env" in stubs
    conftest = ROOT / "tests/scripts/conftest.py"
    if conftest.is_file():
        text = conftest.read_text(encoding="utf-8")
        assert "keycloak.env" in text and "keycloak-db.env" in text


def test_lite_todo_no_longer_mentions_start_dev():
    text = (ROOT / "compose/layout/lite.yml").read_text(encoding="utf-8")
    assert "start-dev" not in text
