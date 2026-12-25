"""Every shell library an image-shipped script sources is itself shipped in the image.

The image holds only what packaging/image/amastan-source-paths.txt lists under /opt/amastan.
W2-L added scripts/appliance/lib-sso-enabled.sh and sourced it from amastan-stack-up (which
dies without it), from lib-community-compose.sh (Setup builds its compose argv with it) and from
lib-modules.sh, but the list did not name it: on an image the stack would not start and Setup
could not validate compose. The Go and Python tests run in a full checkout and cannot see that.

Static: the scripts are read, nothing is run.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWLIST = ROOT / "packaging/image/amastan-source-paths.txt"
STACK_UP = ROOT / "packaging/image/files/amastan-stack-up"  # installed as /usr/local/sbin/amastan-stack-up

# $ROOT / $REPO_ROOT / ${AMASTAN_STACK_ROOT:-...} all are /opt/amastan on an appliance; so is
# amastan-stack-up's $_STACK_FIXED_ROOT (W9-1; RULING (CTO) W9-SEC1 R1).
_REF = re.compile(r"(?:\$\{?(?:ROOT|REPO_ROOT|_STACK_FIXED_ROOT)\}?|/opt/amastan)/(scripts/[A-Za-z0-9_./-]+\.sh)")


def _allowlist() -> list[str]:
    out = []
    for line in ALLOWLIST.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def _shipped(rel: str, allow: list[str]) -> bool:
    return any(rel == entry or (entry.endswith("/") and rel.startswith(entry)) for entry in allow)


def _shipped_shell_files(allow: list[str]) -> list[Path]:
    files = [STACK_UP]
    for entry in allow:
        path = ROOT / entry
        if entry.endswith(".sh") and path.is_file():
            files.append(path)
        elif entry.endswith("/") and entry.startswith("scripts/appliance/"):
            files += sorted(path.rglob("*.sh"))
    return files


def _sourced(path: Path) -> set[str]:
    """scripts/... libraries the file sources: directly, or through a variable whose default
    is such a path (`LIB_X=${OVERRIDE:-$ROOT/scripts/...}` then `source "$LIB_X"`)."""
    text = path.read_text(encoding="utf-8")
    code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    found: set[str] = set()
    variables: dict[str, str] = {}
    for line in code:
        m = re.match(r"^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
        if m:
            refs = _REF.findall(m.group(2))
            if refs:
                variables[m.group(1)] = refs[0]
    for line in code:
        if not re.match(r"^\s*(?:source|\.)\s", line):
            continue
        found.update(_REF.findall(line))
        for name in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", line):
            if name in variables:
                found.add(variables[name])
    return found


def test_every_sourced_library_is_in_the_image():
    allow = _allowlist()
    files = _shipped_shell_files(allow)
    assert STACK_UP in files and ROOT / "scripts/release/lib-community-compose.sh" in files
    missing = []
    seen = set()
    for path in files:
        for rel in sorted(_sourced(path)):
            seen.add(rel)
            assert (ROOT / rel).is_file(), (str(path.relative_to(ROOT)), "sources a file that does not exist", rel)
            if not _shipped(rel, allow):
                missing.append(f"{path.relative_to(ROOT)} sources {rel}")
    assert not missing, ("not in packaging/image/amastan-source-paths.txt", missing)
    # The check sees the libraries it is about.
    assert {
        "scripts/appliance/lib-sso-enabled.sh",
        "scripts/appliance/lib-modules.sh",
        "scripts/appliance/lib-runtime-env.sh",
        "scripts/appliance/stack-prepare/lib-stack-prepare.sh",
        "scripts/release/lib-verify-preloaded-images.sh",
    } <= seen, sorted(seen)


def test_the_sso_reader_is_shipped():
    assert _shipped("scripts/appliance/lib-sso-enabled.sh", _allowlist())
