#!/usr/bin/env bash
# Flush L2 shared verdict cache keys for a host (lab). Usage: ./flush-verdict-cache-host.sh chatgpt.com
set -euo pipefail
HOST="${1:-chatgpt.com}"
PASS="$(grep -E '^REDIS_PASSWORD=' /home/swg/swg-project/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"' || true)"
AUTH=()
[[ -n "$PASS" ]] && AUTH=(-a "$PASS")
echo "==> keys matching *$HOST*"
mapfile -t keys < <(docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning --scan --pattern "*${HOST}*" || true)
# Also explicit verdict pattern used by Wasm L2
mapfile -t keys2 < <(docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning --scan --pattern "swg:verdict:${HOST}:*" || true)
all=()
for k in "${keys[@]:-}" "${keys2[@]:-}"; do
  [[ -n "${k:-}" ]] && all+=("$k")
done
# unique
if ((${#all[@]})); then
  printf '%s\n' "${all[@]}" | sort -u
  while IFS= read -r k; do
    [[ -z "$k" ]] && continue
    docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning DEL "$k" >/dev/null
    echo "DEL $k"
  done < <(printf '%s\n' "${all[@]}" | sort -u)
else
  echo "(none)"
fi
echo "FLUSH_VERDICT_CACHE_HOST_DONE host=$HOST"
