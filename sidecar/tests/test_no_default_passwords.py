"""S1: shipped product paths must not embed known default passwords or tokens."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCAN_ROOTS = (
    "config",
    "scripts",
    "sidecar/app",
    "ingesters",
    "host-agent",
    "docker-compose.yml",
    "docker-compose.mail-inbound.yml",
    "docker-compose.lab-appliance.yml",
    "compose",
)

# Paths may keep lab literals only under these prefixes (or tests/docs).
LAB_OR_EXEMPT_PREFIXES = (
    "scripts/appliance/lab-only/",
    "scripts/host/amastan-lab/",
    "scripts/lab/",
    "scripts/pilot/",
    "scripts/video/",
    "docs/",
    "design/",
    "admin-ui/",
    "appliance-cli/",
    "packaging/",
    "third_party/",
    "compose/archive/",
    "scripts/archive/",
    "tests/",
    "sidecar/tests/",
    "ingesters/email/tests/",
    "scripts/ci/",
    ".github/",
)

# The console's common-password blocklist (F-016): every entry is a password the product REFUSES,
# so it holds the weak defaults this scan hunts. Exempt by exact path, nothing else (W2-PF6 moved it
# into sidecar/app so the image carries it).
BLOCKLIST_FILES = ("sidecar/app/data/common_passwords.txt",)

FORBIDDEN = (
    re.compile(r"\badmin123\b"),
    re.compile(r"(?i)(?:password|passwd)\s*=\s*['\"]?CHANGE_ME_LAB_PASSWORD"),
    re.compile(r"(?i)['\"]password['\"]:\s*['\"]CHANGE_ME_LAB_PASSWORD['\"]"),
    re.compile(r"(?i)GF_SECURITY_ADMIN_PASSWORD\s*=\s*CHANGE_ME_LAB_PASSWORD"),
    re.compile(r"(?i)KEYCLOAK_(?:ADMIN|MASTER)_PASSWORD\s*=\s*CHANGE_ME_LAB_PASSWORD"),
    re.compile(r"(?i)(?:MINIO_ROOT_PASSWORD|MINIO_SECRET_ACCESS_KEY)\s*=\s*minioadmin\b"),
    re.compile(r"(?i)(?:MINIO_ROOT_USER|MINIO_ACCESS_KEY_ID)\s*=\s*minioadmin\b(?!\s*#)"),
)


def _iter_scan_files() -> list[Path]:
    out: list[Path] = []
    for item in SCAN_ROOTS:
        p = ROOT / item
        if p.is_file():
            out.append(p)
            continue
        if not p.is_dir():
            continue
        for fp in p.rglob("*"):
            if not fp.is_file():
                continue
            if fp.suffix in {".png", ".jpg", ".wasm", ".qcow2", ".zip"}:
                continue
            rel = fp.relative_to(ROOT).as_posix()
            if any(rel.startswith(ex) or f"/{ex}" in f"/{rel}/" for ex in LAB_OR_EXEMPT_PREFIXES):
                continue
            if "/test_" in rel or rel.endswith("_test.py") or rel.endswith("conftest.py"):
                continue
            if rel in BLOCKLIST_FILES:
                continue
            out.append(fp)
    return out


def test_no_known_default_passwords_in_product_paths() -> None:
    violations: list[str] = []
    for fp in _iter_scan_files():
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = fp.relative_to(ROOT).as_posix()
        for pat in FORBIDDEN:
            for match in pat.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                violations.append(f"{rel}:{line_no}: {match.group(0)[:80]}")
    assert not violations, "known default credentials in product paths:\n" + "\n".join(violations[:40])


def test_the_blocklist_exemption_is_the_password_policy_list_only() -> None:
    """The one exempt file is the list password_policy reads, i.e. passwords the console refuses."""
    from sidecar.app import password_policy

    assert BLOCKLIST_FILES == (Path(password_policy._DATA).resolve().relative_to(ROOT).as_posix(),)
    password_policy._common_passwords.cache_clear()
    assert "admin123" in password_policy._common_passwords()
