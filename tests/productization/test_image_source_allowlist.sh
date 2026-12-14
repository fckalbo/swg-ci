#!/usr/bin/env bash
# The image ships only packaging/image/amastan-source-paths.txt under /opt/amastan.
# Build that tree from the working copy and prove the Goblin render helpers run
# in it: every local module an allowlisted script imports must be allowlisted,
# and the pack reserve lookup Apply runs must succeed (r1-rc6: Apply failed with
# "No module named 'pack_gateway_reserve'").
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TREE="$(mktemp -d)"
trap 'rm -rf "$TREE"' EXIT

# The child shell reads REPO_ROOT and DEFAULT_MANIFEST (SC2097/SC2098: no self-referencing prefix).
export REPO_ROOT
DEFAULT_MANIFEST="$REPO_ROOT/packaging/image/amastan-source-paths.txt" \
  bash -c 'source "$REPO_ROOT/scripts/productization/image/lib-amastan-source-archive.sh"; amastan_source_archive_paths' |
  while IFS= read -r p; do
    [[ -e "$REPO_ROOT/$p" ]] || { echo "FAIL: allowlisted path missing in repo: $p" >&2; exit 1; }
    (cd "$REPO_ROOT" && cp -a --parents "${p%/}" "$TREE/")
  done

# 1. Local imports of allowlisted Python scripts must ship too.
python3 -I - "$REPO_ROOT" "$TREE" <<'PY'
import ast, pathlib, sys
repo, tree = map(pathlib.Path, sys.argv[1:3])
missing = []
for f in sorted((tree / "scripts").rglob("*.py")):
    mod = ast.parse(f.read_text(), str(f))
    names = set()
    for node in ast.walk(mod):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    rel = f.relative_to(tree).parent
    for n in sorted(names):
        if (repo / rel / f"{n}.py").exists() and not (tree / rel / f"{n}.py").exists():
            missing.append(f"{f.relative_to(tree)} imports {n} ({rel / (n + '.py')} not allowlisted)")
if missing:
    print("FAIL: image tree is missing local modules:", *missing, sep="\n  ", file=sys.stderr)
    sys.exit(1)
PY

# 2. The reserve lookup render-appliance-env.sh runs on the appliance.
for pack in lite community; do
  got="$(cd "$TREE" && ROOT="$TREE" python3 -I - "$pack" <<'PY'
import os, sys
sys.path.insert(0, os.environ["ROOT"] + "/scripts/goblin")
from pack_memory_budget import load_gateway_reserve_mib
print(load_gateway_reserve_mib(sys.argv[1]))
PY
)"
  [[ "$got" =~ ^[0-9]+$ && "$got" -gt 0 ]] || { echo "FAIL: reserve for $pack = '$got'" >&2; exit 1; }
done

echo "OK: image source allowlist ships the Goblin render helpers"
