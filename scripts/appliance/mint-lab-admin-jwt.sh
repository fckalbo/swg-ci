#!/usr/bin/env bash
# ForceCommand-safe: print one admin JWT (token only) on the appliance.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub lab-admin --tenant_id global --roles admin --audience swg-admin-api \
  --private_key_path "$ROOT/config/jwt/private.pem" 2>/dev/null | tail -1
