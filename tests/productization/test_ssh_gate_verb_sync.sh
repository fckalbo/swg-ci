#!/usr/bin/env bash
# Ensure amastan-ssh-gate verb list matches appliance-cli/internal/priv/verbs.go, except the
# console-only verbs (reached as root by the appliance console, never over SSH), which the gate
# must not list.
set -euo pipefail

# host-firewall-apply, grub-password-install: only Setup on tty1 runs them (W1-D).
# change-*-address: support menu only (F-110 / W3-N); stack-dotenv-merge-missing: stack prepare
# only, as root (W3-K). metrics-push: W9-2: host agent / Go agent only. own-monitoring: W9-6: Go
# agent only. keycloak-broker-apply/test: the host agent only (W9-4).
# Same list as appliance-cli/internal/priv/verbs_gate_test.go.
CONSOLE_ONLY=(stack-restart host-firewall-apply grub-password-install change-mgmt-address change-data-address stack-dotenv-merge-missing grow-root data-disk-enrol update-stage update-apply update-rollback update-boot-recover metrics-push own-monitoring keycloak-broker-apply keycloak-broker-test)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERBS_GO="$REPO_ROOT/appliance-cli/internal/priv/verbs.go"
GATE="$REPO_ROOT/packaging/host/bin/amastan-ssh-gate"

mapfile -t from_go < <(grep -E '^\s*Verb[A-Za-z]+\s*=\s*"' "$VERBS_GO" \
  | sed -E 's/.*"([^"]+)".*/\1/' | grep -vxF -f <(printf '%s\n' "${CONSOLE_ONLY[@]}") | sort)

mapfile -t from_gate < <(awk '
  /AMASTAN_PRIV_VERBS=\(/ { inlist=1; next }
  inlist && /\)/ { inlist=0 }
  inlist && /^[[:space:]]*[a-z]/ { gsub(/[[:space:]]/, ""); print }
' "$GATE" | sort)

for v in "${CONSOLE_ONLY[@]}"; do
  if printf '%s\n' "${from_gate[@]}" | grep -qxF "$v"; then
    echo "FAIL: ssh-gate allows the console-only verb $v" >&2
    exit 1
  fi
done

if [[ "${#from_go[@]}" -eq 0 ]]; then
  echo "FAIL: no verbs parsed from $VERBS_GO" >&2
  exit 1
fi

if ((${#from_go[@]} != ${#from_gate[@]})); then
  echo "FAIL: verb count go=${#from_go[@]} gate=${#from_gate[@]}" >&2
  printf '  go:   %s\n' "${from_go[*]}"
  printf '  gate: %s\n' "${from_gate[*]}"
  exit 1
fi

i=0
while [[ $i -lt ${#from_go[@]} ]]; do
  if [[ "${from_go[$i]}" != "${from_gate[$i]}" ]]; then
    echo "FAIL: verb mismatch at $i: go=${from_go[$i]} gate=${from_gate[$i]}" >&2
    exit 1
  fi
  i=$((i + 1))
done

echo "OK: ssh-gate verbs match priv/verbs.go (${#from_go[@]} verbs)"