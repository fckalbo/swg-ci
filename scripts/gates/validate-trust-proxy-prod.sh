#!/usr/bin/env bash
# B-008: fail deploy prep when production profile lacks trusted-proxy settings.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="${1:-$ROOT/.env}"

fail() { echo "FAIL: $1" >&2; exit 1; }

[[ -f "$ENV_FILE" ]] || fail "env file not found: $ENV_FILE"

environment="$(grep -E '^ENVIRONMENT=' "$ENV_FILE" | tail -1 | cut -d= -f2- | tr -d '"' || true)"
environment="${environment:-production}"

if [[ "$environment" != "production" && "$environment" != "prod" ]]; then
  echo "PASS: validate-trust-proxy-prod skipped (ENVIRONMENT=${environment})"
  exit 0
fi

trust="$(grep -E '^TRUST_PROXY_CLIENT_IP=' "$ENV_FILE" | tail -1 | cut -d= -f2- | tr -d '"' || true)"
proxies="$(grep -E '^TRUSTED_PROXY_IPS=' "$ENV_FILE" | tail -1 | cut -d= -f2- | tr -d '"' || true)"

[[ "$trust" == "true" ]] || fail "TRUST_PROXY_CLIENT_IP must be true in production"
[[ -n "$proxies" ]] || fail "TRUSTED_PROXY_IPS must be set in production"

echo "PASS: validate-trust-proxy-prod (TRUST_PROXY_CLIENT_IP=true, TRUSTED_PROXY_IPS set)"
exit 0
