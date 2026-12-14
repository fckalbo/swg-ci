#!/usr/bin/env bash
# Syntax-check autoinstall early/late commands from packaging/image/http/user-data.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
USER_DATA="$REPO_ROOT/packaging/image/http/user-data"

die() { printf 'test_autoinstall_user_data: %s\n' "$*" >&2; exit 1; }

[[ -f $USER_DATA ]] || die "missing $USER_DATA"

if grep -qE 'sh -exc |sh -c '"'"'' "$USER_DATA"; then
  die "user-data contains forbidden nested sh -c / sh -exc quoting"
fi

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

export USER_DATA TMPDIR
python3 <<'PY'
import os, re, sys
from pathlib import Path

user_data = Path(os.environ["USER_DATA"]).read_text(encoding="utf-8")
tmpdir = Path(os.environ["TMPDIR"])

def extract_command_blocks(section: str) -> list[str]:
    lines = user_data.splitlines()
    blocks: list[str] = []
    i = 0
    while i < len(lines):
        if re.match(rf"^\s{{2}}{section}:\s*$", lines[i]):
            i += 1
            while i < len(lines):
                if re.match(r"^\s{2}\S", lines[i]) and not re.match(r"^\s{4}-", lines[i]):
                    break
                if re.match(r"^\s{4}-\s*\|\s*$", lines[i]):
                    i += 1
                    body: list[str] = []
                    while i < len(lines) and (
                        lines[i].startswith("      ") or lines[i].strip() == ""
                    ):
                        if lines[i].startswith("      "):
                            body.append(lines[i][6:])
                        i += 1
                    blocks.append("\n".join(body).rstrip() + "\n")
                    continue
                i += 1
            break
        i += 1
    return blocks

early = extract_command_blocks("early-commands")
late = extract_command_blocks("late-commands")
if not early:
    sys.exit("no early-commands blocks found")

bad = re.compile(r"sh\s+-[a-zA-Z]*c\s+['\"]")
idx = 0
for label, blocks in (("early", early), ("late", late)):
    for body in blocks:
        path = tmpdir / f"{label}-{idx}.sh"
        path.write_text(body, encoding="utf-8")
        if bad.search(body):
            sys.exit(f"{label} command {idx} uses nested sh -c wrapper")
        idx += 1

print(idx)
PY

for f in "$TMPDIR"/*.sh; do
  sh -n "$f" || die "sh -n failed: $f"
done

n=$(ls "$TMPDIR"/*.sh | wc -l)

export USER_DATA
python3 <<'PY'
import os, re, sys
from pathlib import Path

text = Path(os.environ["USER_DATA"]).read_text(encoding="utf-8")

if re.search(r"^\s{4}keys:\s*$", text, re.MULTILINE):
    sys.exit("storage.keys is not a curtin/subiquity field — use dm_crypt keyfile")

if re.search(r"^\s{6}key:\s*amastan-bootstrap", text, re.MULTILINE):
    sys.exit("dm_crypt must not use key: reference to invented storage.keys id")

dm_blocks = re.findall(
    r"- type: dm_crypt\n(.*?)(?=\n      - |\n  [a-z])",
    text,
    re.DOTALL,
)
if not dm_blocks:
    sys.exit("missing dm_crypt storage entry")

CURTIN_DM = frozenset(
    {
        "type",
        "id",
        "volume",
        "dm_name",
        "keyfile",
        "key",
        "preserve",
        "wipe",
        "options",
        "path",
        "name",
    }
)

for block in dm_blocks:
    if re.search(r"^\s{8}key:\s", block, re.MULTILINE):
        sys.exit("dm_crypt must use keyfile:, not key: (curtin storage docs)")
    if not re.search(r"^\s{8}keyfile:\s", block, re.MULTILINE):
        sys.exit("dm_crypt missing keyfile:")
    if re.search(r"^\s{8}method:\s", block, re.MULTILINE):
        sys.exit("dm_crypt method: is not a documented curtin field")
    if re.search(r"^\s{8}name:\s", block, re.MULTILINE):
        sys.exit("dm_crypt uses dm_name:, not name:")
    for line in block.splitlines():
        m = re.match(r"^\s{8}([a-z_]+):", line)
        if m and m.group(1) not in CURTIN_DM:
            sys.exit(f"dm_crypt unexpected field: {m.group(1)}")

if "grub_device: true" not in text:
    sys.exit("ESP partition must set grub_device: true for UEFI bootloader install")

if not re.search(r"^disable_root:\s*true\s*$", text, re.MULTILINE):
    sys.exit("user-data must set disable_root: true (no root authorized_keys on customer image)")

if "/target/root/.ssh/authorized_keys" not in text:
    sys.exit("late-commands must strip /target/root/.ssh/authorized_keys after autoinstall")
PY

printf 'test_autoinstall_user_data: OK (%s command blocks)\n' "$n"