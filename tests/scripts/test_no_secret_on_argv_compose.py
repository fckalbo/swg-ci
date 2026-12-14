"""W3-K F-132 / F-188: no product secret on a command line in compose.

No ``command``, ``entrypoint``, or ``healthcheck`` string in the product compose files
may contain a secret variable (``REDIS_PASSWORD``, ``MONGODB_ROOT_PASSWORD``, …).
Redis and Mongo must take their passwords from a config file or the environment, never argv.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

COMPOSE_FILES = [
    ROOT / "docker-compose.yml",
    ROOT / "docker-compose.lab-appliance.yml",
    ROOT / "docker-compose.appliance-data.yml",
    *sorted((ROOT / "compose" / "community").glob("*.yml")),
    *sorted((ROOT / "compose" / "layout").glob("*.yml")),
]

SECRET_VARS = (
    "REDIS_PASSWORD",
    "MONGODB_ROOT_PASSWORD",
    "AI_GUARD_REDIS_PASSWORD",
    "KEYCLOAK_ADMIN_PASSWORD",
    "KEYCLOAK_DB_PASSWORD",
    "CERT_ROTATOR_API_TOKEN",
    "AUDIT_CHAIN_SIGNING_KEY",
    "AI_DRILL_KEY",
    "DLP_ENGINE_INTERNAL_TOKEN",
    "MAIL_ENGINE_TOKEN",
    "MINIO_ROOT_PASSWORD",
    "GF_SECURITY_ADMIN_PASSWORD",
)

# $$VAR (compose escape), $VAR, or ${VAR} inside a command/entrypoint/healthcheck line.
_SECRET_ON_LINE = re.compile(
    r"(?:\$\$|\$\{?)(" + "|".join(re.escape(v) for v in SECRET_VARS) + r")\b"
)


def _service_block(text: str, name: str) -> str:
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    assert m, f"service {name!r} not found in compose"
    return m.group(0)


def _argv_region(block: str) -> str:
    """Concatenate command / entrypoint / healthcheck regions of one service block."""
    parts: list[str] = []
    for key in ("command", "entrypoint", "healthcheck"):
        m = re.search(rf"(?m)^    {key}:\n((?:      .*\n)*)", block)
        if m:
            parts.append(m.group(0))
        # Inline form: command: ["…"] or command: redis-server …
        m2 = re.search(rf"(?m)^    {key}:\s+.+$", block)
        if m2:
            parts.append(m2.group(0))
    return "\n".join(parts)


@pytest.mark.parametrize("compose_path", COMPOSE_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_secret_variable_on_compose_argv(compose_path: Path) -> None:
    text = compose_path.read_text(encoding="utf-8")
    names = re.findall(r"(?m)^  ([A-Za-z0-9_.-]+):\n", text)
    # Skip top-level keys that are not services (x-*, networks, volumes appear at column 0).
    problems: list[str] = []
    for name in names:
        if name in ("networks", "volumes", "name", "secrets", "configs") or name.startswith("x-"):
            continue
        try:
            block = _service_block(text, name)
        except AssertionError:
            continue
        region = _argv_region(block)
        for m in _SECRET_ON_LINE.finditer(region):
            problems.append(f"{compose_path.name}: service {name}: argv carries ${m.group(1)}")
    assert not problems, "secret on argv:\n  " + "\n  ".join(problems)
