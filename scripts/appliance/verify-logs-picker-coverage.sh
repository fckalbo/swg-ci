#!/usr/bin/env bash
# QA (plan F6): every running container ships logs to Loki and appears in the Admin UI Logs picker.
#  - each running container has the compose label ai.swg.logs (Promtail only ships labelled containers)
#  - each label value is in the sidecar LOG_SERVICE_ALLOWLIST (the picker / query allowlist)
# Read-only. Exit 0 = covered, 1 = gaps listed.
set -euo pipefail
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"

allow="$(docker exec "${SIDECAR}" python -c 'from app import config; print("\n".join(sorted(config.LOG_SERVICE_ALLOWLIST)))')"
gaps=0
while IFS='|' read -r name label; do
  [[ -z "${name}" ]] && continue
  if [[ -z "${label}" ]]; then
    echo "NO LABEL      ${name}  (logs never reach Loki; add ai.swg.logs in compose)"
    gaps=$((gaps + 1))
  elif ! grep -qxF -- "${label}" <<<"${allow}"; then
    echo "NOT ALLOWED   ${name}  label=${label}  (add to LOG_SERVICE_ALLOWLIST)"
    gaps=$((gaps + 1))
  else
    echo "ok            ${name}  label=${label}"
  fi
done < <(docker ps --format '{{.Names}}|{{.Label "ai.swg.logs"}}' | sort)

if [[ "${gaps}" -gt 0 ]]; then
  echo "FAIL: ${gaps} container(s) not covered by the Logs picker"
  exit 1
fi
echo "PASS: every running container is in the Logs picker"
