#!/usr/bin/env bash
# Remove duplicate scripts / stale compose / root clutter from repo root.
# Canonical scripts live under scripts/<category>/; compose overlays in compose/archive/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

COMPOSE_KEEP=(
  docker-compose.yml
  docker-compose.no-gpu.local.yml
  docker-compose.lab-appliance.yml
  docker-compose.appliance-data.yml
)

COMPOSE_ARCHIVE=(
  docker-compose.ai.yml
  docker-compose-backup.yml
  docker-compose.email.yml
  docker-compose.eval.yml
  docker-compose.ha-data.yml
  docker-compose.ha.yml
  docker-compose.host-gpu-triton.yml
  docker-compose.pilot.yml
  docker-compose.prod.yml
  docker-compose.sidecar-gunicorn8.override.yml
  docker-compose.sidecar-profiler.override.yml
  docker-compose.vmware-host-gpu.yml
  docker-compose.vmware-no-gpu.yml
  docker-compose.vmware-staging.yml
)

ROOT_SCRIPT_ORPHANS=(
  debug_heavy.sh
  final_health_check.sh
  show_scores.sh
  test_edge_improvement.sh
  test_phishing_url.sh
  test_real_urls.sh
  verify_deberta.sh
  verify_deberta_usage.sh
)

ROOT_STRAY_FILES=(
  classifier_metrics.py
  classifier_routes.py
  classify_inflight.py
  config.py
  dlp_tap_routes.py
  generate_jwt.py
  lab_benchmark_routes.py
  main.py
  lib.rs
  policy_snapshot.rs
  tap_content.rs
  verdict_cache.rs
  my_wasm_filter.wasm
  COMPOSE-STACKS.md
)

echo "==> compose/archive"
mkdir -p compose/archive archive/repo-root/{dev-scripts,stale-config,stray-source}

for f in "${COMPOSE_ARCHIVE[@]}"; do
  [[ -f "$ROOT/$f" ]] || continue
  mv -f "$ROOT/$f" "$ROOT/compose/archive/$f"
  echo "archived compose: $f"
done

for f in envoy-a.yaml envoy-b.yaml envoy.yaml; do
  [[ -f "$ROOT/$f" ]] || continue
  mv -f "$ROOT/$f" "$ROOT/archive/repo-root/stale-config/$f"
  echo "archived stale config: $f"
done

echo "==> remove root script duplicates (canonical copy under scripts/)"
shopt -s nullglob
for f in "$ROOT"/*.sh; do
  base="$(basename "$f")"
  canonical="$(find "$ROOT/scripts" -name "$base" -type f 2>/dev/null | head -1)"
  if [[ -n "$canonical" ]]; then
    rm -f "$f"
    echo "removed dupe: $base (kept $canonical)"
  fi
done

echo "==> move orphan root scripts"
for f in "${ROOT_SCRIPT_ORPHANS[@]}"; do
  [[ -f "$ROOT/$f" ]] || continue
  mv -f "$ROOT/$f" "$ROOT/archive/repo-root/dev-scripts/$f"
  echo "archived orphan script: $f"
done

echo "==> move stray root source / docs dupes"
for f in "${ROOT_STRAY_FILES[@]}"; do
  [[ -f "$ROOT/$f" ]] || continue
  mv -f "$ROOT/$f" "$ROOT/archive/repo-root/stray-source/$f"
  echo "archived stray: $f"
done

# tmp-* build scratch at root
for d in tmp-p4 tmp-p5 tmp-phase3 tmp-sync; do
  [[ -d "$ROOT/$d" ]] || continue
  mv -f "$ROOT/$d" "$ROOT/archive/repo-root/$d"
  echo "archived dir: $d"
done

echo "==> patch compose path references"
export ROOT
python3 <<'PY'
import os
root = os.environ["ROOT"]
replacements = {
    "docker-compose.ai.yml": "compose/archive/docker-compose.ai.yml",
    "docker-compose-backup.yml": "compose/archive/docker-compose-backup.yml",
    "docker-compose.email.yml": "compose/archive/docker-compose.email.yml",
    "docker-compose.eval.yml": "compose/archive/docker-compose.eval.yml",
    "docker-compose.ha-data.yml": "compose/archive/docker-compose.ha-data.yml",
    "docker-compose.ha.yml": "compose/archive/docker-compose.ha.yml",
    "docker-compose.host-gpu-triton.yml": "compose/archive/docker-compose.host-gpu-triton.yml",
    "docker-compose.pilot.yml": "compose/archive/docker-compose.pilot.yml",
    "docker-compose.prod.yml": "compose/archive/docker-compose.prod.yml",
    "docker-compose.sidecar-gunicorn8.override.yml": "compose/archive/docker-compose.sidecar-gunicorn8.override.yml",
    "docker-compose.sidecar-profiler.override.yml": "compose/archive/docker-compose.sidecar-profiler.override.yml",
    "docker-compose.vmware-host-gpu.yml": "compose/archive/docker-compose.vmware-host-gpu.yml",
    "docker-compose.vmware-no-gpu.yml": "compose/archive/docker-compose.vmware-no-gpu.yml",
    "docker-compose.vmware-staging.yml": "compose/archive/docker-compose.vmware-staging.yml",
}
skip = {".git", "node_modules", ".venv-test", "sidecar-cache", "__pycache__", "archive", "compose/archive"}
exts = {".md", ".sh", ".py", ".yml", ".yaml", "Makefile"}

def patch(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return
    orig = text
    for old, new in replacements.items():
        text = text.replace(old, new)
    if text != orig:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip and not dirpath.endswith("compose/archive")]
    for name in filenames:
        if name == "cleanup-repo-root.sh":
            continue
        path = os.path.join(dirpath, name)
        if name == "Makefile" or name.startswith("Dockerfile") or os.path.splitext(name)[1] in exts:
            patch(path)

print("compose path references patched")
PY

echo "==> done — root should only have 4 compose files + README/Makefile/LICENSE"
echo "    scripts: scripts/<category>/   archive: compose/archive/"
