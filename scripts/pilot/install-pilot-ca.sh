#!/usr/bin/env bash
# Install AI-SWG pilot CA into the user (and optionally system) trust store. Run once per pilot machine.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CA="${ROOT}/certs/ca.crt"
CLIENT_CA="${PILOT_CLIENT_DIR:-$HOME/.config/ai-swg}/ca.crt"

if [[ ! -f "$CA" ]]; then
  echo "ERROR: missing ${CA} — start the stack (cert-rotator) or run scripts/runtime/cert_generator.py first" >&2
  exit 1
fi

echo "==> Pilot CA: ${CA}"
echo "    PAC file: ${ROOT}/config/pilot-proxy.pac"
echo "    Gateway:  http://127.0.0.1 (HAProxy :80/:443)"

installed=0

# User-level trust (no sudo) — Chrome/Epiphany on many distros also honor system store when available.
mkdir -p "$HOME/.local/share/ca-certificates"
cp "$CA" "$HOME/.local/share/ca-certificates/ai-swg-pilot-ca.crt"
echo "OK: user CA copy → ~/.local/share/ca-certificates/ai-swg-pilot-ca.crt"

if command -v trust >/dev/null 2>&1; then
  if trust anchor "$CA" 2>/dev/null; then
    echo "OK: CA registered via trust(1) (user p11-kit store)"
    installed=1
  fi
fi

# System-wide (preferred for Chrome / curl / most GTK apps).
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  if sudo cp "$CA" /usr/local/share/ca-certificates/ai-swg-pilot.crt \
    && sudo update-ca-certificates 2>/dev/null; then
    echo "OK: CA installed system-wide via update-ca-certificates"
    installed=1
  fi
else
  echo "NOTE: sudo unavailable — import ${CLIENT_CA} manually or run:"
  echo "  sudo cp ${CLIENT_CA} /usr/local/share/ca-certificates/ai-swg-pilot.crt && sudo update-ca-certificates"
fi

if [[ "$installed" -eq 0 ]]; then
  echo "NOTE: Firefox uses its own store → Settings → Privacy → Certificates → Import ${CLIENT_CA}"
fi
