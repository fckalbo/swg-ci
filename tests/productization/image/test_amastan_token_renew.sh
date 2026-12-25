#!/usr/bin/env bash
# amastan-token-renew (D5): restart the stack only when the Envoy classify token has
# fewer than 30 days left; never before Setup is done.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
die() { printf 'test_amastan_token_renew: %s\n' "$*" >&2; exit 1; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/renew.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/config/generated"
printf '#!/bin/sh\necho "$@" >>%s/calls\n' "$tmp" >"$tmp/systemctl"; chmod +x "$tmp/systemctl"
jwt() { # jwt DAYS -> token whose exp is DAYS from now
  python3 -c "import base64,json,time,sys;b=lambda d:base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip('=');print(b({'alg':'none'})+'.'+b({'exp':int(time.time())+int(sys.argv[1])*86400+600})+'.x')" "$1"
}
run() { # run DAYS SETUP_DONE(0|1)
  : >"$tmp/calls"; rm -f "$tmp/setup.done"; [[ $2 == 1 ]] && : >"$tmp/setup.done"
  printf '{"classify_jwt": "%s"}\n' "$(jwt "$1")" >"$tmp/config/generated/wasm_plugin_config.json"
  # W9-SEC1: the root, library and systemctl are test-gated (honoured only under the disposable-VM
  # marker): the job runs under it.
  AMASTAN_ROOT="$tmp" AMASTAN_SETUP_DONE="$tmp/setup.done" AMASTAN_SYSTEMCTL="$tmp/systemctl" \
    AMASTAN_STACK_PREPARE_LIB="$REPO_ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh" \
    "$REPO_ROOT/tests/productization/with_disposable_marker.sh" bash "$REPO_ROOT/packaging/image/files/amastan-token-renew" >/dev/null
}
run 200 1; [[ ! -s $tmp/calls ]] || die "restarted with 200 days left"
run 10 1; grep -qx "reset-failed amastan-stack.service docker.service" "$tmp/calls" || die "no reset-failed before restart"
grep -qx "restart amastan-stack.service" "$tmp/calls" || die "did not restart with 10 days left"
run 10 0; [[ ! -s $tmp/calls ]] || die "restarted before Setup was done"
grep -q 'amastan-token-renew.timer' "$REPO_ROOT/packaging/image/scripts/01-install-amastan-host.sh" || die "timer not installed by the image"
echo "test_amastan_token_renew: OK"
