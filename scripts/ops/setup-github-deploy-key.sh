#!/usr/bin/env bash
# Configure SSH deploy-key push for this repo (rotate off HTTPS PAT on the appliance).
#
# Usage:
#   GITHUB_TOKEN=ghp_... ./scripts/ops/setup-github-deploy-key.sh
#   # or token file:
#   GITHUB_TOKEN=$(tr -d '[:space:]' < /path/to/github.txt) ./scripts/ops/setup-github-deploy-key.sh
#
# After success, revoke the old PAT in GitHub → Settings → Developer settings.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OWNER="${GITHUB_OWNER:-Kabdi-Kalboddine}"
REPO="${GITHUB_REPO:-swg-project}"
KEY_PATH="${DEPLOY_KEY_PATH:-$HOME/.ssh/swg_github_deploy}"
TITLE="${DEPLOY_KEY_TITLE:-swg-appliance-deploy-$(hostname -s 2>/dev/null || echo lab)}"

if [[ -z "${GITHUB_TOKEN:-}" ]]; then
  echo "ERROR: set GITHUB_TOKEN (existing PAT with repo scope, used once to register deploy key)" >&2
  exit 1
fi

mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"

if [[ ! -f "${KEY_PATH}" ]]; then
  ssh-keygen -t ed25519 -f "${KEY_PATH}" -N "" -C "${TITLE}"
fi
chmod 600 "${KEY_PATH}"
pub="$(cat "${KEY_PATH}.pub")"

# Register deploy key (idempotent: skip if title exists)
_gh_hdr="$(amastan_bearer_hdr "${GITHUB_TOKEN}" token)"
existing="$(curl -sf -H @"${_gh_hdr}" \
  "https://api.github.com/repos/${OWNER}/${REPO}/keys" \
  | python3 -c "import json,sys; keys=json.load(sys.stdin); print(next((str(k['id']) for k in keys if k.get('title')=='${TITLE}'), ''))" 2>/dev/null || true)"
if [[ -z "$existing" ]]; then
  payload="$(python3 -c "import json; print(json.dumps({'title': '''${TITLE}''', 'key': '''${pub}''', 'read_only': False}))")"
  code="$(curl -s -o /tmp/gh-deploy-key.json -w '%{http_code}' \
    -H @"${_gh_hdr}" \
    -H 'Accept: application/vnd.github+json' \
    -X POST "https://api.github.com/repos/${OWNER}/${REPO}/keys" \
    -d "$payload")"
  if [[ "$code" != "201" && "$code" != "200" ]]; then
    echo "ERROR: deploy key registration HTTP ${code}" >&2
    cat /tmp/gh-deploy-key.json >&2
    exit 1
  fi
  echo "OK: registered deploy key (${TITLE})"
else
  echo "OK: deploy key already registered (${TITLE}, id=${existing})"
fi

ssh-keyscan -t ed25519 github.com >> "$HOME/.ssh/known_hosts" 2>/dev/null || true
chmod 600 "$HOME/.ssh/known_hosts" 2>/dev/null || true

cfg="$HOME/.ssh/config"
block="Host github.com
  HostName github.com
  User git
  IdentityFile ${KEY_PATH}
  IdentitiesOnly yes"
if ! grep -q "IdentityFile ${KEY_PATH}" "$cfg" 2>/dev/null; then
  printf '\n%s\n' "$block" >> "$cfg"
  chmod 600 "$cfg"
fi

git remote set-url origin "git@github.com:${OWNER}/${REPO}.git"
echo "OK: origin -> git@github.com:${OWNER}/${REPO}.git"

if ssh -o BatchMode=yes -T git@github.com 2>&1 | grep -qi 'successfully authenticated'; then
  echo "OK: SSH auth to GitHub"
else
  echo "WARN: SSH auth check inconclusive (may still work for git push)" >&2
fi

echo ""
echo "Next: revoke the old PAT in GitHub settings (no longer needed for appliance push)."
