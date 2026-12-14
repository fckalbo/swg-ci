#!/usr/bin/env bash
# Quick check: is this PC using the AI-SWG pilot proxy + CA?
set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

ok() { echo -e "${GREEN}✓${NC} $1"; }
fail() { echo -e "${RED}✗${NC} $1"; }
warn() { echo -e "${YELLOW}!${NC} $1"; }

echo "=== AI-SWG proxy status on $(hostname) ==="
echo

# GNOME proxy (PAC or manual host:port — both valid for production)
if command -v gsettings >/dev/null 2>&1; then
  mode=$(gsettings get org.gnome.system.proxy mode 2>/dev/null || echo "unknown")
  pac=$(gsettings get org.gnome.system.proxy autoconfig-url 2>/dev/null || echo "")
  http_host=$(gsettings get org.gnome.system.proxy.http host 2>/dev/null || echo "")
  http_port=$(gsettings get org.gnome.system.proxy.http port 2>/dev/null || echo "")
  if [[ "$mode" == "'auto'" ]] && [[ "$pac" == *ai-swg* ]]; then
    ok "System proxy: Automatic (PAC) → $pac"
  elif [[ "$mode" == "'manual'" ]] && [[ "$http_host" == "'127.0.0.1'" || "$http_host" == "'localhost'" ]]; then
    ok "System proxy: Manual → ${http_host}:${http_port} (production-style address + port)"
  elif [[ "$mode" == "'none'" ]]; then
    fail "System proxy is OFF (mode=none). Run: ./scripts/pilot/setup-pilot-client.sh"
  else
    warn "System proxy mode=$mode pac=$pac manual=${http_host}:${http_port}"
  fi
else
  warn "gsettings not found — set proxy manually in Network settings"
fi

# PAC file
if [[ -f "$HOME/.config/ai-swg/proxy.pac" ]]; then
  ok "PAC file exists: ~/.config/ai-swg/proxy.pac"
else
  fail "PAC file missing. Run: ./scripts/pilot/setup-pilot-client.sh"
fi

# CA cert
if [[ -f "$HOME/.config/ai-swg/ca.crt" ]]; then
  ok "Pilot CA copy: ~/.config/ai-swg/ca.crt"
else
  fail "CA cert missing. Run: ./scripts/pilot/setup-pilot-client.sh"
fi

if [[ -f /usr/local/share/ca-certificates/ai-swg-pilot.crt ]]; then
  ok "System trust store: ai-swg-pilot.crt installed"
else
  warn "CA not in system store. Run: sudo cp ~/.config/ai-swg/ca.crt /usr/local/share/ca-certificates/ai-swg-pilot.crt && sudo update-ca-certificates"
fi

# Gateway
if curl -fsS -o /dev/null --connect-timeout 3 -x http://127.0.0.1:80 http://example.com 2>/dev/null; then
  ok "Gateway reachable via proxy (127.0.0.1:80 → example.com)"
else
  fail "Gateway not reachable. Start stack: docker compose --profile ha up -d haproxy"
fi

# Block test
code=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:80 http://888casino.com 2>/dev/null || echo "000")
if [[ "$code" == "403" ]]; then
  ok "Gambling block works (888casino.com → 403)"
else
  warn "888casino.com returned HTTP $code (expected 403 after category sync)"
fi

echo
echo "Browsers: Chrome/Brave/Opera/Edge → inherit system proxy (Blink — npm run e2e:user-proxy:family)"
echo "          Firefox → 'Use system proxy settings' + import ~/.config/ai-swg/ca.crt if HTTPS warns"
echo "          Safari/macOS → MDM proxy 127.0.0.1:80 + pilot CA (WebKit E2E on Linux)"
echo "Ubuntu PAC:     Settings → Network → Proxy → Automatic → file:///home/$USER/.config/ai-swg/proxy.pac"
echo "Ubuntu manual:  Settings → Network → Proxy → Manual → HTTP/HTTPS 127.0.0.1 port 80"
echo "                Or: PILOT_PROXY_MODE=manual ./scripts/pilot/setup-pilot-client.sh"
echo "Turn off: gsettings set org.gnome.system.proxy mode 'none'"
