#!/usr/bin/env bash
# Bootstrap dev + test tooling on the lab appliance (run ON swg@192.168.122.78).
# No sudo required — uses nvm + Python venv in user home.
set -euo pipefail

ROOT="${SWG_HOME:-$HOME/swg-project}"
cd "$ROOT"

section() { printf '\n==> %s\n' "$1"; }

section "Git"
git --version
if [[ -d .git ]]; then
  git config --global --add safe.directory "$ROOT"
  command -v git-lfs >/dev/null 2>&1 && git lfs pull 2>/dev/null || echo "NOTE: git-lfs not installed — skip LFS pull"
fi

section "Node.js 20 via nvm (user install)"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
if [[ ! -s "$NVM_DIR/nvm.sh" ]]; then
  curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
fi
# shellcheck disable=SC1091
source "$NVM_DIR/nvm.sh"
if ! nvm ls 20 >/dev/null 2>&1; then
  nvm install 20
fi
nvm use 20
node -v
npm -v

section "Python venv (sidecar tests / scripts)"
rm -rf sidecar/.venv
UV_PIP=""
if ! python3 -m venv sidecar/.venv 2>/dev/null; then
  echo "python3-venv missing — using uv (user install)"
  rm -rf sidecar/.venv
  if ! command -v uv >/dev/null 2>&1; then
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
  fi
  uv venv sidecar/.venv
  UV_PIP="uv pip install --python sidecar/.venv/bin/python"
fi
if [[ -n "${UV_PIP}" ]]; then
  $UV_PIP -q -U pip wheel
  $UV_PIP -q fastapi uvicorn httpx pytest pytest-asyncio pytest-mock pytest-cov PyJWT cryptography
else
  sidecar/.venv/bin/pip install -q -U pip wheel
  sidecar/.venv/bin/pip install -q fastapi uvicorn httpx pytest pytest-asyncio pytest-mock pytest-cov PyJWT cryptography
fi

section "Admin UI dependencies"
if [[ -f admin-ui/package.json ]]; then
  (cd admin-ui && npm ci --no-audit --no-fund)
fi

section "Pilot ops bootstrap (.env / Loki perms if writable)"
if [[ -f scripts/ops/pilot-ops-bootstrap.sh ]]; then
  bash scripts/ops/pilot-ops-bootstrap.sh 2>/dev/null || true
fi

section "Shell profile"
PROFILE_BLOCK="# AI-SWG lab appliance (Phase 9 HA — dev + test)
export SWG_HOME=\"$ROOT\"
export NVM_DIR=\"\$HOME/.nvm\"
[ -s \"\$NVM_DIR/nvm.sh\" ] && . \"\$NVM_DIR/nvm.sh\"
export PATH=\"\$SWG_HOME/bin:\$SWG_HOME/sidecar/.venv/bin:\$HOME/.local/bin:\$PATH\"
export SIDECAR_URL=http://127.0.0.1:8010
export ENVOY_PROXY_URL=http://127.0.0.1:80
export ENVOY_LAN_PROXY_URL=http://192.168.122.79:80
alias swg-cd='cd \"\$SWG_HOME\"'
alias swg-health='cd \"\$SWG_HOME\" && ./scripts/appliance/verify-appliance-health.sh'
alias swg-dev-up='cd \"\$SWG_HOME\" && ./scripts/appliance/deploy-lab-appliance-ha.sh'
alias swg-load-test='cd \"\$SWG_HOME\" && ./scripts/load-test/lab-load-test-timed.sh'
alias swg-gate='cd \"\$SWG_HOME\" && SKIP_ENGINEERING_GATE=1 ./scripts/archive/eval-staging/e2e-phase2-gate.sh'
"
if ! grep -q 'AI-SWG lab appliance' "$HOME/.bashrc" 2>/dev/null; then
  printf '%s\n' "$PROFILE_BLOCK" >> "$HOME/.bashrc"
fi

section "Done"
echo "SWG_HOME=$ROOT"
echo "Single HA stack: ./scripts/appliance/deploy-lab-appliance-ha.sh  (proxy :80, sidecar :8010)"
echo "Load tests:      ./scripts/load-test/lab-load-test-timed.sh"
echo "Admin UI:        cd admin-ui && npm run dev -- --host 0.0.0.0"
