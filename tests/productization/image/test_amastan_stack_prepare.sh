#!/usr/bin/env bash
# amastan-stack-up prepare step (scripts/appliance/stack-prepare/) with a stubbed docker:
#   - creates config/mongo/keyfile (mode 400) and keeps it on rerun
#   - staged start: compose up sidecar-a -> Envoy render from the policy snapshot -> compose up
#   - rerun with everything present skips the staged start
#   - fails with one clear line when the snapshot never appears, or a required file is missing
#   - R47: the render follows the ai_guard module state; envoy-a gets the rendered config's hash;
#     with the module off a leftover ai-guard container of the project is removed
#   - F-001: a rendered config with Docker DNS (127.0.0.11) or without the proxy guard, a changed
#     resolver list, appliance address or host address, or a listeners.yaml with 127.0.0.11 or from an
#     earlier guard (digest in its marker) is not fresh; a guard error stops Envoy only (review P2-1/2, P3-3)
#   - the appeal address: the sidecars get the data address when APPEAL_BASE_URL is not set or is not usable
#     (one log line that says why), a usable gateway is kept, a config rendered for another appeal host is
#     not fresh, and no class of value renders Envoy at every start
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
STACK_SRC="$REPO_ROOT/packaging/image/files/amastan-stack-up"
PREP_SRC="$REPO_ROOT/scripts/appliance/stack-prepare"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

bash -n "$STACK_SRC"
bash -n "$PREP_SRC/lib-stack-prepare.sh"
python3 -I -c 'import ast, sys
for f in sys.argv[1:]: ast.parse(open(f).read(), f)' "$PREP_SRC"/*.py

fail() { echo "FAIL: $*" >&2; exit 1; }

jwt() { # jwt DAYS -> unsigned-looking JWT with exp now+DAYS
  python3 -I -c 'import base64, json, sys, time
b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
print(b({"alg": "RS256"}) + "." + b({"exp": int(time.time()) + int(sys.argv[1]) * 86400}) + ".c2ln")' "$1"
}

new_root() { # fresh /opt/amastan-like tree under $W/$1
  local R=$W/$1
  mkdir -p "$R/opt/amastan/config/jwt" "$R/opt/amastan/config/haproxy" "$R/opt/amastan/config/dynamic" \
    "$R/opt/amastan/scripts/runtime" "$R/opt/amastan/scripts/appliance" "$R/etc/amastan" "$R/bin"
  local O=$R/opt/amastan
  : >"$O/docker-compose.yml"
  # Setup writes the plane addresses to .env and runtime.env; this fixture keeps them in runtime.env
  # only, so the render must get them from the stack-up environment.
  printf 'REDIS_PASSWORD=x\nSWG_PROXY_DNS_RESOLVERS=10.9.8.7\n' >"$O/.env"
  echo 'PRIVATE' >"$O/config/jwt/private.pem"
  echo 'PUBLIC' >"$O/config/jwt/public.pem"
  echo 'wasm' >"$O/config/my_wasm_filter.wasm"
  echo 'global' >"$O/config/haproxy/haproxy-standard.cfg"
  cp "$REPO_ROOT"/config/envoy*.yaml.tmpl "$O/config/"
  cp "$REPO_ROOT/scripts/runtime/render-envoy-configs.py" "$O/scripts/runtime/"
  cp -a "$REPO_ROOT/scripts/runtime/certmgmt" "$O/scripts/runtime/"
  mkdir -p "$O/sidecar/app"
  cp "$REPO_ROOT/sidecar/app/proxy_dest_guard.py" "$O/sidecar/app/"
  # W6F LABA-05: the renderer reads the "site cannot be reached" page from the stack (sidecar/ ships whole).
  mkdir -p "$O/sidecar/app/templates"
  cp "$REPO_ROOT/sidecar/app/templates/upstream_unreachable_reply.yaml" "$O/sidecar/app/templates/"
  mkdir -p "$O/config/envoy/lua"
  cp "$REPO_ROOT/config/envoy/lua/pr15_response_scan.lua" "$O/config/envoy/lua/"
  cp -a "$PREP_SRC" "$O/scripts/appliance/stack-prepare"
  # W2-L: stack-up reads the SSO switch with the shared reader the image ships beside it.
  cp "$REPO_ROOT/scripts/appliance/lib-sso-enabled.sh" "$O/scripts/appliance/"
  make_docker_stub "$R"
  # The host's IPv4 addresses the renderer denies too (review P3-3): `ip -4 -o addr show` from $R/host-addrs.
  printf '127.0.0.1/8\n' >"$R/host-addrs"
  # W9-1e: every start makes /run/amastan/egress, a fixed path (AMASTAN_MGMT_EGRESS_DIR is
  # test-gated: ignored without the disposable-VM marker), and runs the fixed host firewall verify
  # (absent here: egress off). A non-root test cannot write /run: this stand-in makes that one
  # directory inside the test tree and records the call; every other install is the real one.
  cat >"$R/bin/install" <<EOF
#!/usr/bin/env bash
if [[ "\$*" == "-d -m 0755 /run/amastan/egress" ]]; then
  mkdir -p "$R/run/amastan/egress"; echo "\$*" >>"$R/install.log"; exit 0
fi
exec /usr/bin/install "\$@"
EOF
  chmod +x "$R/bin/install"
  cat >"$R/bin/ip" <<EOF
#!/usr/bin/env bash
[[ "\$*" == "-4 -o addr show" ]] || exit 9
n=1; while read -r a; do echo "\$n: eth0    inet \$a scope global eth0"; n=\$((n+1)); done <"$R/host-addrs"
EOF
  chmod +x "$R/bin/ip"
  cat >"$R/etc/amastan/runtime.env" <<EOF
SWG_DATA_IP='10.0.3.15'
SWG_MGMT_IP='10.0.2.15'
SWG_COMPOSE_CMD='$R/bin/docker compose -p amastan-community -f docker-compose.yml --profile appliance'
EOF
}

make_docker_stub() {
  local R=$1
  cat >"$R/bin/docker" <<EOF
#!/usr/bin/env bash
R='$R'
O="\$R/opt/amastan"
echo "\$*" >>"\$R/calls.log"
EOF
  cat >>"$R/bin/docker" <<'EOF'
jwt() { # like a real token, every one differs (jti); $2: its audience, when it has one
  python3 -I -c 'import base64, json, os, sys, time
b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
aud = {"aud": sys.argv[2]} if len(sys.argv) > 2 else {}
print(b({"alg": "RS256"}) + "." + b({"exp": int(time.time()) + int(sys.argv[1]) * 86400, "jti": os.urandom(8).hex(), **aud}) + ".c2ln")' "$@"
}
case "$1" in
  image) # `docker image inspect REF`: loaded, unless the case says the product image is missing
    if [[ ${2:-} == inspect && -f $R/product-image-missing && ${3:-} == amastan/* ]]; then exit 1; fi
    exit 0 ;;
  compose)
    shift
    while [[ $# -gt 0 ]]; do
      case "$1" in
        up)
          shift
          if [[ " $* " == *" sidecar-a "* ]]; then echo SIDECAR_UP >>"$R/events.log"; exit 0; fi
          echo COMPOSE_UP >>"$R/events.log"; echo "${AMASTAN_ENVOY_CONFIG_SHA-unset}" >"$R/envoy-sha"
          echo "${APPEAL_BASE_URL-unset}" >"$R/appeal-base"; echo COMPOSE_UP; exit 0 ;;
        ps) # W1-G: the final-start report reads service states (--format); a healthy stack here
          if [[ " $* " == *" --format "* ]]; then printf 'haproxy|running|healthy|0\nenvoy-a|running|healthy|0\n'; exit 0; fi
          echo cid0123456789abc; exit 0 ;;
        config) # sidecar-a's environment in the compose model: $R/sidecar-env.json (default none);
                # an ai-guard service when $R/guard-in-model exists (module on)
          # $R/config-needs-secrets: like compose, refuse to render while a per-service secrets
          # file the compose files list as env_file is missing; $R/config-broken: never render.
          if [[ -f $R/config-broken ]]; then echo "yaml: line 7: did not find expected key" >&2; exit 15; fi
          if [[ -f $R/config-needs-secrets ]]; then
            for f in cert-rotator.env sidecar.env mongodb.env keycloak.env keycloak-db.env dlp-engine.env dlp-worker.env saas-posture-worker.env mail-engine.env; do
              [[ -f $O/secrets/$f ]] || { echo "env file $O/secrets/$f not found: stat $O/secrets/$f: no such file or directory" >&2; exit 1; }
            done
            echo CONFIG_WITH_SECRETS >>"$R/events.log"
          fi
          guard_svc=""; [[ -f $R/guard-in-model ]] && guard_svc=',"ai-guard":{"volumes":[]}'
          printf '{"name":"amastan-community","services":{"sidecar-a":{"image":"amastan/sidecar:fixture","volumes":[],"environment":%s}%s}}' \
            "$(cat "$R/sidecar-env.json" 2>/dev/null || echo '{}')" "$guard_svc"
          exit 0 ;;
        run)
          if [[ " $* " == *" mongo-rs-init"* ]]; then
            echo MONGO_RS_INIT >>"$R/events.log"
            [[ -f $R/rs-fail ]] && { echo "MongoServerError: not authorized" >&2; exit 1; }
            exit 0
          fi
          echo TLS_RUN >>"$R/events.log"
          mkdir -p "$O/certs"
          for f in ca.crt ca.key server.crt server.key; do echo "$f" >"$O/certs/$f"; done
          openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=10.0.3.15 \
            -keyout "$O/certs/k.pem" -out "$O/certs/c.pem" 2>/dev/null
          cat "$O/certs/k.pem" "$O/certs/c.pem" >"$O/certs/sidecar-8443.pem"
          # The :8443 leaf must verify against the live CA (W2-PF11): here the self-signed one is both.
          cp "$O/certs/c.pem" "$O/certs/ca.crt"
          # certs/public gets certificates only (W5): the real tls-bootstrap writes a PEM leaf here.
          cp "$O/certs/c.pem" "$O/certs/server.crt"; rm -f "$O/certs/"[kc].pem
          echo "created certs/sidecar-8443.pem"; exit 0 ;;
        -p|-f|--profile) shift 2 ;;
        *) shift ;;
      esac
    done
    exit 2 ;;
  inspect) echo running; exit 0 ;;
  ps) # containers of project amastan-community, service ai-guard: $R/guard-containers
    if [[ " $* " == *" --filter label=com.docker.compose.project=amastan-community "* &&
          " $* " == *" --filter label=com.docker.compose.service=ai-guard "* ]]; then
      cat "$R/guard-containers" 2>/dev/null
    fi
    exit 0 ;;
  rm) shift; echo "RM $*" >>"$R/events.log"; exit 0 ;;
  exec)
    [[ " $* " == *" - "* ]] || exit 0   # W1-G: HAProxy :8443 listener probe (no helper on stdin)
    cat >/dev/null   # helper script arrives on stdin
    shift; while [[ $1 != - ]]; do shift; done; shift
    case "$1" in
      wasm)
        [[ -f $R/snapshot-ready ]] || { echo "sidecar-helper: policy snapshot not written yet: /etc/envoy/policy/wasm_plugin_config.json" >&2; exit 1; }
        bundle='{\"version\":1,\"suffix_b64\":\"c3VmZml4\"}'
        # Like the real helper (R47): ai_guard from sidecar-a's environment now, not the snapshot.
        guard='{"enabled":false,"workers":2,"apps":[]}'
        if [[ -f $R/catalogue-broken ]]; then   # R51: warn, guard off, the render goes on
          echo "sidecar-helper: WARN: ai_guard left off: the AI catalogue is unavailable (CatalogueError: catalogue '/config/ai-guard/catalogue.yaml' is not valid YAML)" >&2
        elif [[ -f $R/guard-in-model ]] && python3 -I -c 'import json, sys
e = json.load(open(sys.argv[1]))
sys.exit(0 if e.get("SWG_PACK") == "community" else 1)' "$R/sidecar-env.json" 2>/dev/null; then
          guard='{"enabled":true,"workers":2,"apps":[{"id":"chatgpt","hosts":["chatgpt.com"],"fail_mode":"open"}]}'
          # the drill key rides along like the real helper: AI_DRILL_KEY from .env when 64 hex
          dk=$(sed -n 's/^AI_DRILL_KEY=//p' "$O/.env" | tr -d "'\"")
          [[ $dk =~ ^[0-9a-fA-F]{64}$ ]] && guard=${guard%\}},\"drill_key\":\"$dk\"\}
        fi
        # Like the real helper: the exemption host of this sidecar now, i.e. the host of the appeal
        # address compose gave it (this start's environment, else the stack .env, else the loopback default).
        appeal_host=$(python3 -I -c 'import sys
from urllib.parse import urlparse
print((urlparse(sys.argv[1]).hostname or "127.0.0.1").lower())' \
          "${APPEAL_BASE_URL:-$(sed -n 's/^APPEAL_BASE_URL=//p' "$O/.env" | tail -n1 | tr -d "'\"")}")
        printf '{"classify_jwt":"%s","policy_bundle":"%s","policy_dir":"/etc/envoy/policy","appeal_bypass_host":"%s","ai_guard":%s}\n' "$(jwt "$2")" "$bundle" "$appeal_host" "$guard" ;;
      listeners) # like the real helper: keeps an existing file, else renders one from proxy-dns.json
        if [[ ! -s $O/config/dynamic/listeners.yaml ]]; then
          marker=$(python3 -I "$O/sidecar/app/proxy_dest_guard.py" --marker "$O/config/dynamic/proxy-dns.json") ||
            { echo "sidecar-helper: proxy-dns.json is missing" >&2; exit 1; }
          echo LISTENERS_WRITE >>"$R/events.log"
          printf '%s\nresources: []\n' "$marker" >"$O/config/dynamic/listeners.yaml"
        fi
        echo ok ;;
      token) # like the real helper: each kind has its own audience
        case "$2" in metrics) jwt "$3" swg-metrics ;; email) jwt "$3" swg-classify ;; *) exit 1 ;; esac ;;
      snapshot) [[ -f $R/snapshot-buildable ]] && touch "$R/snapshot-ready"; echo '{}' ;;
      *) exit 1 ;;
    esac
    exit 0 ;;
esac
exit 0
EOF
  chmod +x "$R/bin/docker"
}

run_stack() { # run_stack NAME [env...]
  local R=$W/$1; shift
  # Ruling W9-1 GATE-ROOT: AMASTAN_STACK_ROOT is honoured only under the disposable-VM marker, and
  # this harness needs a non-root caller (no namespace). So the tree is the fixed root of a copy,
  # as test_amastan_stack_up_preload_stamp.sh does it. Ruling W9-1 GATE-BEFORE-SOURCE: the same for
  # the runtime and docker (the verify library is the fixed root's).
  # W9-SEC1: the preload's state directory (manifest, stamp, bundles) too: $R/state, empty unless
  # the case puts a manifest there (run_checked).
  sed -e "s|^_STACK_FIXED_ROOT=/opt/amastan\$|_STACK_FIXED_ROOT=$R/opt/amastan|" \
    -e "s|^_STACK_FIXED_RUNTIME=/etc/amastan/runtime.env\$|_STACK_FIXED_RUNTIME=$R/etc/amastan/runtime.env|" \
    -e "s|^_STACK_FIXED_DOCKER=/usr/bin/docker\$|_STACK_FIXED_DOCKER=$R/bin/docker|" \
    -e "s|^_STACK_FIXED_STATE=/var/lib/amastan\$|_STACK_FIXED_STATE=$R/state|" "$STACK_SRC" >"$R/stack-up"
  local want
  for want in "_STACK_FIXED_ROOT=$R/opt/amastan" "_STACK_FIXED_RUNTIME=$R/etc/amastan/runtime.env" "_STACK_FIXED_DOCKER=$R/bin/docker" \
    "_STACK_FIXED_STATE=$R/state"; do
    grep -qxF "$want" "$R/stack-up" || fail "the stack-up copy was not rewritten to $want"
  done
  # W9-SEC1: the library's waits are test-gated as well; the copy's fixed values are the case's
  # (AMASTAN_STACK_WASM_TIMEOUT=N / AMASTAN_STACK_POLL_SECONDS=N in the arguments), else the shipped ones.
  local wasm=600 poll=5 a lib=$R/opt/amastan/scripts/appliance/stack-prepare/lib-stack-prepare.sh
  for a in "$@"; do
    case $a in
      AMASTAN_STACK_WASM_TIMEOUT=*) wasm=${a#*=} ;;
      AMASTAN_STACK_POLL_SECONDS=*) poll=${a#*=} ;;
    esac
  done
  sed -i -E -e "s/^(STACK_PREP_WASM_TIMEOUT=.*AMASTAN_STACK_WASM_TIMEOUT )[0-9]+\)\$/\1$wasm)/" \
    -e "s/^(STACK_PREP_POLL=.*AMASTAN_STACK_POLL_SECONDS )[0-9]+\)\$/\1$poll)/" "$lib"
  grep -qxF "STACK_PREP_WASM_TIMEOUT=\$(prep_test_gated_path AMASTAN_STACK_WASM_TIMEOUT $wasm)" "$lib" &&
    grep -qxF "STACK_PREP_POLL=\$(prep_test_gated_path AMASTAN_STACK_POLL_SECONDS $poll)" "$lib" ||
    fail "the library copy was not rewritten to the case's waits ($wasm s, poll $poll s)"
  env PATH="$R/bin:$PATH" AMASTAN_STACK_ROOT="$R/opt/amastan" AMASTAN_STACK_RUNTIME="$R/etc/amastan/runtime.env" \
    AMASTAN_STACK_LIB_VERIFY="$R/none.sh" AMASTAN_STACK_DOCKER="$R/bin/docker" "$@" bash "$R/stack-up"
}

# 1. Fresh tree, snapshot available: everything produced, staged order respected.
new_root a
A=$W/a/opt/amastan
touch "$W/a/snapshot-ready"
out=$(run_stack a 2>&1) || fail "fresh run failed: $out"
[[ -s $A/config/mongo/keyfile ]] || fail "keyfile not created"
[[ $(stat -c %a "$A/config/mongo/keyfile") == 400 ]] || fail "keyfile mode $(stat -c %a "$A/config/mongo/keyfile") != 400"
len=$(tr -d '\n' <"$A/config/mongo/keyfile" | wc -c)
((len >= 6 && len <= 1024)) || fail "keyfile length $len outside mongod 6..1024"
[[ -s $A/config/generated/envoy-standard.yaml ]] || fail "envoy-standard.yaml not rendered"
grep -q '__AMASTAN_WASM_PLUGIN_CONFIG__' "$A/config/generated/envoy-standard.yaml" && fail "placeholder left in envoy-standard.yaml"
grep -q 'c3VmZml4' "$A/config/generated/envoy-standard.yaml" || fail "policy bundle not embedded in envoy-standard.yaml"
grep -q '127\.0\.0\.11' "$A/config/generated/envoy-standard.yaml" && fail "Docker DNS in envoy-standard.yaml"
grep -q '10\.0\.2\.15' "$A/config/generated/envoy-standard.yaml" || fail "management address not denied in envoy-standard.yaml"
grep -q '"10.9.8.7"' "$A/config/dynamic/proxy-dns.json" || fail "proxy-dns.json not written with the .env resolver"
[[ $(stat -c %a "$A/config/generated/wasm_plugin_config.json") == 600 ]] || fail "wasm json not mode 600"
[[ -s $A/config/dynamic/listeners.yaml ]] || fail "listeners.yaml not written"
for t in sidecar_metrics_bearer_token email_classify_bearer_token; do
  grep -q '^eyJ' "$A/monitoring/prometheus/secrets/$t" || fail "token $t not written"
done
for f in ca.crt ca.key server.crt server.key sidecar-8443.pem; do [[ -s $A/certs/$f ]] || fail "certs/$f missing"; done
[[ -d $A/certs/admin-ui && -d $A/models && -d $A/sidecar-cache && -d $A/var/ai-lite-weights ]] || fail "bind dirs not created"
[[ $out == *"ai-lite weights missing"* ]] || fail "no ai-lite weights warning"
[[ $(paste -sd, "$W/a/events.log") == "TLS_RUN,MONGO_RS_INIT,SIDECAR_UP,LISTENERS_WRITE,COMPOSE_UP" ]] || fail "order: $(paste -sd, "$W/a/events.log")"
envoy_sha() { sha256sum "$1/config/generated/envoy-standard.yaml" | cut -d' ' -f1; }
[[ $(cat "$W/a/envoy-sha") == "$(envoy_sha "$A")" ]] || fail "compose up got AMASTAN_ENVOY_CONFIG_SHA '$(cat "$W/a/envoy-sha")', not the rendered file's hash"
echo "PASS: fresh prepare (keyfile 400, TLS, staged sidecar-a, Envoy render, tokens)"
# The appeal address: nothing sets APPEAL_BASE_URL on a new appliance, so every compose call of the
# start gets the data address, and the filter's exemption host in the rendered config is that address.
appeal_host() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("appeal_bypass_host"))' "$1/config/generated/wasm_plugin_config.json"; }
[[ $(cat "$W/a/appeal-base") == "http://10.0.3.15" ]] || fail "compose up got APPEAL_BASE_URL '$(cat "$W/a/appeal-base")', not the data address"
[[ $(appeal_host "$A") == 10.0.3.15 ]] || fail "rendered appeal_bypass_host is '$(appeal_host "$A")', not the data address"
grep -q 'appeal_bypass_host\\*":\\*"10\.0\.3\.15' "$A/config/generated/envoy-standard.yaml" || fail "envoy-standard.yaml does not exempt the data address for appeals"
[[ $(grep -c 'block page appeals post to http://10.0.3.15 (the data address' <<<"$out") == 1 ]] || fail "no (or more than one) appeal address line: $out"
echo "PASS: a new appliance posts appeals to the data address (compose environment and filter exemption)"

# 2. Rerun: keyfile kept, no staged start, no TLS run.
sum=$(sha256sum "$A/config/mongo/keyfile")
: >"$W/a/events.log"
out=$(run_stack a 2>&1) || fail "rerun failed: $out"
[[ $(sha256sum "$A/config/mongo/keyfile") == "$sum" ]] || fail "keyfile regenerated on rerun"
[[ $(paste -sd, "$W/a/events.log") == "MONGO_RS_INIT,COMPOSE_UP" ]] || fail "rerun order: $(paste -sd, "$W/a/events.log")"
[[ $out == *"skipping staged sidecar-a start"* ]] || fail "rerun did not report skip"
echo "PASS: rerun is idempotent"

[[ $(cat "$W/a/envoy-sha") == "$(envoy_sha "$A")" ]] || fail "rerun: compose up got '$(cat "$W/a/envoy-sha")', not the kept file's hash"
sha_before_renew=$(envoy_sha "$A")

# 3. Expiring classify JWT in the rendered config triggers a re-render.
python3 -I - "$A/config/generated/wasm_plugin_config.json" "$(jwt 3)" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["classify_jwt"] = sys.argv[2]; json.dump(d, open(p, "w"))
PY
: >"$W/a/events.log"
run_stack a >/dev/null 2>&1 || fail "renew run failed"
[[ $(paste -sd, "$W/a/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "renew order: $(paste -sd, "$W/a/events.log")"
echo "PASS: classify JWT near expiry re-renders Envoy"
# R47b: the re-rendered file has a new hash, and compose up gets it (envoy-a is recreated).
[[ $(cat "$W/a/envoy-sha") == "$(envoy_sha "$A")" && $(envoy_sha "$A") != "$sha_before_renew" ]] ||
  fail "after re-render compose up got '$(cat "$W/a/envoy-sha")' (file $(envoy_sha "$A"), before $sha_before_renew)"
echo "PASS: a re-render hands compose up the new envoy-standard.yaml hash"

# 4. Empty directory left by Docker at the keyfile path is replaced.
new_root b
B=$W/b/opt/amastan
mkdir -p "$B/config/mongo/keyfile"
touch "$W/b/snapshot-ready"
run_stack b >/dev/null 2>&1 || fail "run with keyfile dir failed"
[[ -f $B/config/mongo/keyfile && $(stat -c %a "$B/config/mongo/keyfile") == 400 ]] || fail "keyfile dir not replaced"
echo "PASS: empty keyfile directory replaced"

# 4b. The Prometheus scrape token. Appliances from before the W2 proof fix carry one with the
#     console audience (swg-admin-api), which the sidecar now answers 401 ("Account no longer
#     exists": it is no console account). A stack start replaces it although it is far from
#     expiry; the email token and the Envoy render are left alone; the next start skips again.
aud_of() { python3 -I -c 'import base64, json, sys
seg = open(sys.argv[1]).read().strip().split(".")[1]
print(json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))).get("aud"))' "$1"; }
SCRAPE=$B/monitoring/prometheus/secrets/sidecar_metrics_bearer_token
EMAILTOK=$B/monitoring/prometheus/secrets/email_classify_bearer_token
[[ $(aud_of "$SCRAPE") == swg-metrics ]] || fail "scrape token: a new appliance got audience '$(aud_of "$SCRAPE")', not swg-metrics"
python3 -I -c 'import base64, json, sys, time
b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
print(b({"alg": "RS256"}) + "." + b({"sub": "prometheus-scrape", "aud": "swg-admin-api", "roles": ["auditor"], "exp": int(time.time()) + 300 * 86400}) + ".c2ln", end="")' >"$SCRAPE"
email_before=$(sha256sum "$EMAILTOK"); sha_before=$(sha256sum "$B/config/generated/envoy-standard.yaml")
: >"$W/b/events.log"
out=$(run_stack b 2>&1) || fail "scrape token: start with an old-audience token failed: $out"
[[ $(aud_of "$SCRAPE") == swg-metrics ]] || fail "scrape token: the console-audience token (300 days left) was kept: audience '$(aud_of "$SCRAPE")'"
[[ $(stat -c %a "$SCRAPE") == 644 ]] || fail "scrape token: mode $(stat -c %a "$SCRAPE"), Prometheus (nobody) needs 644"
[[ $(paste -sd, "$W/b/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "scrape token: order $(paste -sd, "$W/b/events.log")"
[[ $(sha256sum "$EMAILTOK") == "$email_before" ]] || fail "scrape token: the email token was minted again"
[[ $(sha256sum "$B/config/generated/envoy-standard.yaml") == "$sha_before" ]] || fail "scrape token: Envoy was rendered again"
: >"$W/b/events.log"
out=$(run_stack b 2>&1) || fail "scrape token: start after the replacement failed: $out"
[[ $out == *"skipping staged sidecar-a start"* ]] || fail "scrape token: a current token was minted again: $out"
echo "PASS: a scrape token with the console audience is replaced at stack start, once"

# 5. Snapshot never appears: bounded wait, one clear line, no final compose up.
new_root c
set +e
out=$(run_stack c AMASTAN_STACK_WASM_TIMEOUT=2 AMASTAN_STACK_POLL_SECONDS=1 2>&1)
rc=$?
set -e
((rc != 0)) || fail "expected failure without snapshot"
last=$(printf '%s\n' "$out" | tail -n1)
[[ $last == "amastan-stack-up: Envoy config not ready after 2s: sidecar-helper: policy snapshot not written yet"* ]] ||
  fail "unclear timeout message: $last"
grep -q COMPOSE_UP "$W/c/events.log" && fail "final compose up ran without Envoy config"
[[ ! -e $W/c/opt/amastan/config/generated/envoy-standard.yaml ]] || fail "envoy yaml exists after timeout"
echo "PASS: missing snapshot fails clearly: $last"

# 5b. Snapshot only appears when prepare builds it (the sidecar loop lost its first
#     try and waits EDGE_POLICY_SNAPSHOT_SECONDS): the helper's snapshot mode gets it.
new_root s
touch "$W/s/snapshot-buildable"
out=$(run_stack s AMASTAN_STACK_WASM_TIMEOUT=5 AMASTAN_STACK_POLL_SECONDS=1 2>&1) || fail "snapshot build path failed: $out"
[[ -s $W/s/opt/amastan/config/generated/envoy-standard.yaml ]] || fail "envoy not rendered after helper snapshot build"
echo "PASS: prepare builds the policy snapshot itself"

# 5c. mongo-rs-init failure stops before sidecar-a with one clear line.
new_root m
touch "$W/m/snapshot-ready" "$W/m/rs-fail"
set +e
out=$(run_stack m 2>&1)
rc=$?
set -e
((rc != 0)) || fail "expected failure when mongo-rs-init fails"
[[ $(printf '%s\n' "$out" | tail -n1) == "amastan-stack-up: mongo-rs-init failed"* ]] || fail "unclear rs-init message: $(printf '%s\n' "$out" | tail -n1)"
grep -q SIDECAR_UP "$W/m/events.log" && fail "sidecar-a started without a replica set"
echo "PASS: mongo-rs-init failure is reported before sidecar-a starts"

# 6. A required bind-mount file missing fails with its name.
rm -f "$A/config/my_wasm_filter.wasm"
set +e
out=$(run_stack a 2>&1)
rc=$?
set -e
((rc != 0)) || fail "expected failure without my_wasm_filter.wasm"
[[ $(printf '%s\n' "$out" | tail -n1) == *"required file missing or empty: /opt/amastan/config/my_wasm_filter.wasm" ]] ||
  fail "unclear missing-file message: $(printf '%s\n' "$out" | tail -n1)"
echo "PASS: missing bind file named"

# 8. R47: the module state changes on an installed box (Setup rewrites runtime.env, then
#    amastan-stack restarts). A render whose ai_guard differs from the module state is not fresh,
#    even with a fresh classify JWT; the new render has the guard on Envoy's path (or off it).
new_root g
G=$W/g/opt/amastan
touch "$W/g/snapshot-ready"
guard_rendered() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["ai_guard"]["enabled"])' "$G/config/generated/wasm_plugin_config.json"; }
printf '{"SWG_PACK":"community","SWG_MODULES_ENABLED":"core,ai-edge"}' >"$W/g/sidecar-env.json"
run_stack g >/dev/null 2>&1 || fail "ai_guard off: first run failed"
[[ $(guard_rendered) == False ]] || fail "ai_guard off: rendered $(guard_rendered)"
grep -q ai_guard_cluster "$G/config/generated/envoy-standard.yaml" && fail "ai_guard off: guard cluster rendered"
# the module is on when the compose model holds the ai-guard service, with SWG_MODULES_ENABLED empty
touch "$W/g/guard-in-model"
: >"$W/g/events.log"
out=$(run_stack g 2>&1) || fail "ai_guard on: run failed: $out"
[[ $(paste -sd, "$W/g/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "ai_guard on: no re-render: $(paste -sd, "$W/g/events.log")"
[[ $(guard_rendered) == True ]] || fail "ai_guard on: rendered $(guard_rendered)"
grep -q ai_guard_cluster "$G/config/generated/envoy-standard.yaml" || fail "ai_guard on: guard cluster not in envoy-standard.yaml"
[[ $(grep -c 'ai_guard is on but the rendered Envoy config has it off' <<<"$out") == 1 ]] || fail "ai_guard on: no single reason line: $out"
echo "PASS: ai_guard switched on re-renders Envoy with the guard"
: >"$W/g/events.log"
out=$(run_stack g 2>&1) || fail "ai_guard on: rerun failed: $out"
[[ $(paste -sd, "$W/g/events.log") == "MONGO_RS_INIT,COMPOSE_UP" ]] || fail "ai_guard on: rerun re-rendered: $(paste -sd, "$W/g/events.log")"
echo "PASS: ai_guard on and rendered on is fresh"
rm -f "$W/g/guard-in-model"
: >"$W/g/events.log"
out=$(run_stack g 2>&1) || fail "ai_guard off again: run failed: $out"
[[ $(paste -sd, "$W/g/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "ai_guard off again: no re-render: $(paste -sd, "$W/g/events.log")"
[[ $(guard_rendered) == False ]] || fail "ai_guard off again: rendered $(guard_rendered)"
grep -q ai_guard_cluster "$G/config/generated/envoy-standard.yaml" && fail "ai_guard off again: guard cluster still rendered"
[[ $out == *"ai_guard is off but the rendered Envoy config has it on"* ]] || fail "ai_guard off again: no reason line"
echo "PASS: ai_guard switched off re-renders Envoy without the guard"
printf '{"SWG_PACK":"lite","SWG_MODULES_ENABLED":"core,ai_guard"}' >"$W/g/sidecar-env.json"
touch "$W/g/guard-in-model"
: >"$W/g/events.log"
run_stack g >/dev/null 2>&1 || fail "lite: run failed"
[[ $(paste -sd, "$W/g/events.log") == "MONGO_RS_INIT,COMPOSE_UP" ]] || fail "lite with ai_guard listed re-rendered: $(paste -sd, "$W/g/events.log")"
echo "PASS: Lite never counts ai_guard as on"

# 8a. The overlay, not SWG_MODULES_ENABLED, decides: an ai-guard service in the compose model and an
#     EMPTY SWG_MODULES_ENABLED (module on by the pack's resolved set) means the guard is wanted.
new_root w
touch "$W/w/snapshot-ready" "$W/w/guard-in-model"
printf '{"SWG_PACK":"community","SWG_MODULES_ENABLED":""}' >"$W/w/sidecar-env.json"
out=$(run_stack w 2>&1) || fail "resolved set: run failed: $out"
[[ $(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["ai_guard"]["enabled"])' "$W/w/opt/amastan/config/generated/wasm_plugin_config.json") == True ]] ||
  fail "ai-guard service in the model with empty SWG_MODULES_ENABLED: PREP_AI_GUARD_WANTED not true"
echo "PASS: ai-guard in the compose model with empty SWG_MODULES_ENABLED: guard wanted"

# 8c. The leak-drill key (Plan 5 Task 9): guard already on and rendered, then AI_DRILL_KEY appears in
#     .env (upgraded box) or changes: not fresh, re-render; the same key: fresh. The key is never
#     logged; the render carries it, and only its digest is compared.
new_root d
D=$W/d/opt/amastan
touch "$W/d/snapshot-ready" "$W/d/guard-in-model"
printf '{"SWG_PACK":"community","SWG_MODULES_ENABLED":""}' >"$W/d/sidecar-env.json"
run_stack d >/dev/null 2>&1 || fail "drill: first run failed"
KEY1=$(printf '1a%.0s' $(seq 32)); KEY2=$(printf '2b%.0s' $(seq 32))
drill_rendered() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["ai_guard"].get("drill_key", "none"))' "$D/config/generated/wasm_plugin_config.json"; }
[[ $(drill_rendered) == none ]] || fail "drill: key rendered without a key in .env"
echo "AI_DRILL_KEY=$KEY1" >>"$D/.env"
: >"$W/d/events.log"
out=$(run_stack d 2>&1) || fail "drill: key appears: run failed: $out"
[[ $(paste -sd, "$W/d/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "drill: key appeared, no re-render: $(paste -sd, "$W/d/events.log")"
[[ $(drill_rendered) == "$KEY1" ]] || fail "drill: rendered key is not the .env key"
[[ $out == *"AI drill key"* ]] || fail "drill: no reason line: $out"
echo "PASS: a drill key appearing while the guard is on is not fresh"
: >"$W/d/events.log"
out=$(run_stack d 2>&1) || fail "drill: same key: run failed: $out"
[[ $(paste -sd, "$W/d/events.log") == "MONGO_RS_INIT,COMPOSE_UP" ]] || fail "drill: same key re-rendered: $(paste -sd, "$W/d/events.log")"
echo "PASS: the same drill key is fresh"
sed -i "s/^AI_DRILL_KEY=.*/AI_DRILL_KEY=$KEY2/" "$D/.env"
: >"$W/d/events.log"
out=$(run_stack d 2>&1) || fail "drill: key changes: run failed: $out"
[[ $(paste -sd, "$W/d/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "drill: key changed, no re-render"
[[ $(drill_rendered) == "$KEY2" ]] || fail "drill: rendered key not updated"
for k in "$KEY1" "$KEY2"; do
  [[ $out != *"$k"* ]] || fail "drill: the key reached the stack-up log"
done
echo "PASS: a changed drill key re-renders; the key is never logged"

# 8b. R51: module on and the AI catalogue broken: the render still succeeds (guard off) and the
#     helper's warning reaches the stack-up log once; browsing never waits on the catalogue.
new_root k
K=$W/k/opt/amastan
touch "$W/k/snapshot-ready" "$W/k/catalogue-broken"
printf '{"SWG_PACK":"community","SWG_MODULES_ENABLED":"core,ai_guard"}' >"$W/k/sidecar-env.json"
touch "$W/k/guard-in-model"
out=$(run_stack k AMASTAN_STACK_WASM_TIMEOUT=5 AMASTAN_STACK_POLL_SECONDS=1 2>&1) || fail "broken catalogue: run failed: $out"
[[ $(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["ai_guard"]["enabled"])' "$K/config/generated/wasm_plugin_config.json") == False ]] ||
  fail "broken catalogue: guard not off in the render"
grep -q ai_guard_cluster "$K/config/generated/envoy-standard.yaml" && fail "broken catalogue: guard cluster rendered"
[[ $(grep -c 'amastan-stack-up: WARN: ai_guard left off: the AI catalogue is unavailable' <<<"$out") == 1 ]] ||
  fail "broken catalogue: warning not logged once: $out"
grep -q COMPOSE_UP "$W/k/events.log" || fail "broken catalogue: final compose up did not run"
echo "PASS: module on with a broken AI catalogue: render goes on, guard off, one warning"

# 9. R47c: module off -> a leftover ai-guard container of this project is removed (after compose
#    up, so Envoy no longer routes to it); module on, or no leftover -> nothing is removed.
new_root o
touch "$W/o/snapshot-ready"
printf 'f00dfeedcafe0123\n' >"$W/o/guard-containers"
out=$(run_stack o 2>&1) || fail "leftover guard: run failed: $out"
[[ $(paste -sd, "$W/o/events.log") == *"COMPOSE_UP,RM -f f00dfeedcafe0123" ]] || fail "leftover guard not removed after compose up: $(paste -sd, "$W/o/events.log")"
[[ $(grep -c 'removed the leftover ai-guard container' <<<"$out") == 1 ]] || fail "no single line about the removal: $out"
echo "PASS: module off removes the leftover ai-guard container"
touch "$W/o/guard-in-model"
: >"$W/o/events.log"
out=$(run_stack o 2>&1) || fail "guard in model: run failed: $out"
grep -q '^RM' "$W/o/events.log" && fail "guard removed while the module is on: $(paste -sd, "$W/o/events.log")"
[[ $out != *"ai-guard container"* ]] || fail "removal line while the module is on: $out"
rm -f "$W/o/guard-in-model" "$W/o/guard-containers"
: >"$W/o/events.log"
out=$(run_stack o 2>&1) || fail "no leftover: run failed: $out"
grep -q '^RM' "$W/o/events.log" && fail "rm called without a leftover: $(paste -sd, "$W/o/events.log")"
[[ $out != *"ai-guard container"* ]] || fail "removal line without a leftover: $out"
echo "PASS: module on, or no leftover: nothing removed"

# 10. F-001 (A4): upgrades never keep Docker DNS or an unguarded config.
new_root p
P=$W/p/opt/amastan
touch "$W/p/snapshot-ready"
run_stack p >/dev/null 2>&1 || fail "guard: first run failed"
rerun_p() { : >"$W/p/events.log"; out=$(run_stack p 2>&1) || fail "guard: $1: run failed: $out"; }
# 10a. A rendered config that still uses Docker's resolver (pre-F-001 render) is not fresh.
sed -i 's/"10\.9\.8\.7"/"127.0.0.11"/' "$P/config/generated/envoy-standard.yaml"
rerun_p "docker dns"
[[ $(paste -sd, "$W/p/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "guard: 127.0.0.11 in the config kept: $(paste -sd, "$W/p/events.log")"
grep -q '127\.0\.0\.11' "$P/config/generated/envoy-standard.yaml" && fail "guard: re-render kept 127.0.0.11"
[[ $out == *"Docker DNS (127.0.0.11)"* ]] || fail "guard: no reason line for 127.0.0.11: $out"
echo "PASS: a rendered config with 127.0.0.11 is not fresh"
# 10b. A rendered config without the guard marker (an old template) is not fresh.
sed -i '/amastan-proxy-dest-guard v1/d' "$P/config/generated/envoy-standard.yaml"
rerun_p "no marker"
[[ $(paste -sd, "$W/p/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "guard: unguarded config kept"
grep -q 'amastan-proxy-dest-guard v1' "$P/config/generated/envoy-standard.yaml" || fail "guard: marker not back"
echo "PASS: a rendered config without the proxy guard is not fresh"
# 10c. The resolver list changed (.env): not fresh, proxy-dns.json follows, and the sidecar's
#      listeners.yaml from the earlier guard is rewritten too (review P2-1: it was kept, and Envoy then
#      rejected it for a cache config that differs from the static one).
guard_stamp() { grep -o 'amastan-proxy-dest-guard v1 sha256=[0-9a-f]*' "$1" | sort -u | paste -sd' '; }
want_stamp() { echo "amastan-proxy-dest-guard v1 sha256=$(python3 -I "$P/scripts/runtime/render-envoy-configs.py" --root "$P" --guard-digest)"; }
stamp_before=$(guard_stamp "$P/config/dynamic/listeners.yaml")
sed -i 's/^SWG_PROXY_DNS_RESOLVERS=.*/SWG_PROXY_DNS_RESOLVERS=10.9.8.9/' "$P/.env"
rerun_p "resolver change"
[[ $(paste -sd, "$W/p/events.log") == "MONGO_RS_INIT,SIDECAR_UP,LISTENERS_WRITE,COMPOSE_UP" ]] || fail "guard: changed resolver, listeners.yaml kept: $(paste -sd, "$W/p/events.log")"
[[ $(guard_stamp "$P/config/dynamic/listeners.yaml") == "$(want_stamp)" && $(want_stamp) != "$stamp_before" ]] ||
  fail "guard: listeners.yaml stamp $(guard_stamp "$P/config/dynamic/listeners.yaml"), want $(want_stamp) (before $stamp_before)"
[[ $(guard_stamp "$P/config/generated/envoy-standard.yaml") == "$(want_stamp)" ]] || fail "guard: envoy-standard.yaml stamp differs"
grep -q '"10.9.8.9"' "$P/config/dynamic/proxy-dns.json" || fail "guard: proxy-dns.json not updated"
grep -q '"10.9.8.9"' "$P/config/generated/envoy-standard.yaml" || fail "guard: envoy-standard.yaml not re-rendered with the new resolver"
rerun_p "same resolvers"
[[ $(paste -sd, "$W/p/events.log") == "MONGO_RS_INIT,COMPOSE_UP" ]] || fail "guard: unchanged guard re-rendered: $(paste -sd, "$W/p/events.log")"
echo "PASS: a changed resolver list re-renders Envoy and listeners.yaml; the same list is fresh"
# 10f. An appliance address changed (Setup / DHCP, runtime.env): both re-rendered, the old address is not
#      denied any more, the new one is (review P2-1: listeners.yaml loaded with the old address).
sed -i "s/^SWG_MGMT_IP=.*/SWG_MGMT_IP='10.0.2.16'/" "$W/p/etc/amastan/runtime.env"
rerun_p "address change"
[[ $(paste -sd, "$W/p/events.log") == "MONGO_RS_INIT,SIDECAR_UP,LISTENERS_WRITE,COMPOSE_UP" ]] || fail "guard: changed address, listeners.yaml kept: $(paste -sd, "$W/p/events.log")"
grep -q '10\\\.0\\\.2\\\.16' "$P/config/generated/envoy-standard.yaml" || fail "guard: new management address not denied"
grep -q '10\.0\.2\.15' "$P/config/generated/envoy-standard.yaml" && fail "guard: old management address still in the render"
[[ $(guard_stamp "$P/config/dynamic/listeners.yaml") == "$(want_stamp)" ]] || fail "guard: listeners.yaml not from the new guard"
echo "PASS: a changed appliance address re-renders Envoy and listeners.yaml"
# 10g. An IPv4 address added to the host (a third NIC, a VIP) is denied from the next start (review P3-3).
printf '127.0.0.1/8\n192.168.50.7/24\n' >"$W/p/host-addrs"
rerun_p "host address added"
[[ $(paste -sd, "$W/p/events.log") == "MONGO_RS_INIT,SIDECAR_UP,LISTENERS_WRITE,COMPOSE_UP" ]] || fail "guard: added host address not picked up: $(paste -sd, "$W/p/events.log")"
grep -q '"192.168.50.7"' "$P/config/dynamic/proxy-dns.json" || fail "guard: host address not in proxy-dns.json"
grep -q 'address_prefix: "192.168.50.7", prefix_len: 32' "$P/config/generated/envoy-standard.yaml" || fail "guard: host address not denied"
echo "PASS: a host IPv4 address added later is denied from the next start"
# 10d. A listeners.yaml with 127.0.0.11 forces stage 1 and is rewritten.
printf '# amastan-proxy-dest-guard v1\nresources: []\n# address: "127.0.0.11"\n' >"$P/config/dynamic/listeners.yaml"
rerun_p "stale listeners"
[[ $(paste -sd, "$W/p/events.log") == "MONGO_RS_INIT,SIDECAR_UP,LISTENERS_WRITE,COMPOSE_UP" ]] || fail "guard: stale listeners.yaml kept: $(paste -sd, "$W/p/events.log")"
grep -q '127\.0\.0\.11' "$P/config/dynamic/listeners.yaml" && fail "guard: listeners.yaml still has 127.0.0.11"
echo "PASS: a listeners.yaml with 127.0.0.11 forces stage 1 and is rewritten"
# 10e. A guard error (Docker DNS set as the resolver) stops only Envoy (review P2-2): the start goes on to
#      compose up (Admin UI and the rest), the reason is logged once, and the rendered config is a refusal
#      the entrypoint rejects with the reason; proxy-dns.json goes, so no sidecar renders from an old guard.
sed -i 's/^SWG_PROXY_DNS_RESOLVERS=.*/SWG_PROXY_DNS_RESOLVERS=127.0.0.11/' "$P/.env"
rerun_p "refused resolver"
grep -q COMPOSE_UP "$W/p/events.log" || fail "guard: compose up did not run with a refused resolver: $(paste -sd, "$W/p/events.log")"
[[ $(grep -c 'Envoy (the data-plane proxy) will not start' <<<"$out") == 1 && $out == *"127.0.0.11 is not allowed"* ]] ||
  fail "guard: no single reason line: $out"
grep -q '__AMASTAN_PROXY_GUARD_REFUSED__' "$P/config/generated/envoy-standard.yaml" || fail "guard: no refusal config"
[[ -e $P/config/dynamic/proxy-dns.json ]] && fail "guard: proxy-dns.json kept after a refusal"
set +e
ep=$(bash "$REPO_ROOT/scripts/runtime/envoy-entrypoint.sh" --check-only "$P/config/generated/envoy-standard.yaml" 2>&1)
rc=$?
set -e
((rc == 1)) && [[ $ep == *"proxy guard refused"*"127.0.0.11 is not allowed"* ]] || fail "guard: entrypoint did not refuse with the reason: $ep"
echo "PASS: a refused resolver stops only Envoy, with its reason (stack-up log and Envoy log)"
# 10h. Fixed: the next start renders a guarded config and a listeners.yaml from the new guard.
sed -i 's/^SWG_PROXY_DNS_RESOLVERS=.*/SWG_PROXY_DNS_RESOLVERS=10.9.8.7/' "$P/.env"
rerun_p "resolver fixed"
grep -q '__AMASTAN_PROXY_GUARD_REFUSED__' "$P/config/generated/envoy-standard.yaml" && fail "guard: refusal kept after the fix"
[[ $(guard_stamp "$P/config/dynamic/listeners.yaml") == "$(want_stamp)" ]] || fail "guard: listeners.yaml not rewritten after the fix"
echo "PASS: after the fix the next start renders the guard again"

# 11. W2-L: the SSO switch (SWG_SSO_ENABLED, on only when exactly 1) decides the sso profile
#     for every compose call of the start, the staged ones of the prepare step included.
compose_calls() { grep -E '^compose ' "$W/$1/calls.log"; }
sso_calls() { compose_calls "$1" | grep -c -- ' --profile sso ' || true; }
no_sso_calls() { compose_calls "$1" | grep -vc -- ' --profile sso ' || true; }
# 11a. An appliance that pre-dates the switch (the key is in neither runtime.env nor .env)
#      always ran Keycloak: the upgrade default (=1, written once) is in the .env before the
#      switch is read, so this very start has the sso profile and removes nothing. Read the other
#      way round, the first start after the update came up without Keycloak and removed it.
new_root ssoa
touch "$W/ssoa/snapshot-ready"
grep -q 'SWG_SSO_ENABLED' "$W/ssoa/opt/amastan/.env" "$W/ssoa/etc/amastan/runtime.env" && fail "sso: the fixture already has the switch"
out=$(run_stack ssoa 2>&1) || fail "sso upgrade: run failed: $out"
[[ $(grep -c '^SWG_SSO_ENABLED=1$' "$W/ssoa/opt/amastan/.env") == 1 ]] || fail "sso upgrade: SWG_SSO_ENABLED=1 not added once to .env"
[[ $out == *"enabling compose profile sso"* ]] || fail "sso upgrade: the first start after the update did not enable the sso profile: $out"
(($(sso_calls ssoa) > 0 && $(no_sso_calls ssoa) == 0)) ||
  fail "sso upgrade: a compose call ran without --profile sso: $(compose_calls ssoa | grep -v -- ' --profile sso ' | head -3)"
compose_calls ssoa | grep -q ' up -d ' || fail "sso upgrade: no compose up recorded"
grep -qE ' rm -s -f keycloak' "$W/ssoa/calls.log" && fail "sso upgrade: the first start after the update removed Keycloak"
# The default is written once: a second start adds no line.
out=$(run_stack ssoa 2>&1) || fail "sso upgrade rerun failed: $out"
[[ $(grep -c 'SWG_SSO_ENABLED' "$W/ssoa/opt/amastan/.env") == 1 ]] || fail "sso upgrade: a second start added another SWG_SSO_ENABLED line"
echo "PASS: SSO: the upgrade default is in place before the switch is read (first start has the sso profile)"
# 11b. Switched off: no compose call has the profile, the three leftover services are removed
#      (the stub cannot remove: a warning, never a failed start), the line is not touched.
for v in 0 '' true; do
  new_root ssob
  touch "$W/ssob/snapshot-ready"
  printf 'SWG_SSO_ENABLED=%s\n' "$v" >>"$W/ssob/opt/amastan/.env"
  out=$(run_stack ssob 2>&1) || fail "sso '$v': run failed: $out"
  (($(sso_calls ssob) == 0)) || fail "sso '$v': a compose call has --profile sso"
  for svc in keycloak-init keycloak keycloak-db; do
    grep -qE " rm -s -f $svc\$" "$W/ssob/calls.log" || fail "sso '$v': leftover $svc not removed"
  done
  [[ $(grep -c 'SWG_SSO_ENABLED' "$W/ssob/opt/amastan/.env") == 1 && $(grep '^SWG_SSO_ENABLED=' "$W/ssob/opt/amastan/.env") == "SWG_SSO_ENABLED=$v" ]] ||
    fail "sso '$v': the line was changed: $(grep SWG_SSO_ENABLED "$W/ssob/opt/amastan/.env")"
  if [[ $v == true ]]; then
    [[ $out == *"SWG_SSO_ENABLED has an unknown value and is treated as off"* ]] || fail "sso 'true': no unknown-value warning"
  fi
  rm -rf "${W:?}/ssob"
done
echo "PASS: SSO: 0, an emptied line and a value that is not exactly 1 are off; the line is never rewritten"
# 11c. Switched on in .env: the profile, and nothing removed.
new_root ssoc
touch "$W/ssoc/snapshot-ready"
printf 'SWG_SSO_ENABLED=1\n' >>"$W/ssoc/opt/amastan/.env"
out=$(run_stack ssoc 2>&1) || fail "sso on: run failed: $out"
(($(sso_calls ssoc) > 0 && $(no_sso_calls ssoc) == 0)) || fail "sso on: a compose call ran without --profile sso"
grep -qE ' rm -s -f keycloak' "$W/ssoc/calls.log" && fail "sso on: Keycloak removed"
echo "PASS: SSO: on means the sso profile in every compose call of the start"

# 12. The product-image check of stack start (amastan/*, goblin-control|runner) renders the compose
#     files, so it runs after the prepare step has written secrets/<service>.env, and a render
#     that fails is an error. Real check: the shipped library, a manifest, the preload stamp.
VERIFY_LIB="$REPO_ROOT/scripts/release/lib-verify-preloaded-images.sh"
run_checked() { # run_checked NAME: like run_stack, with the image checks on
  local R=$W/$1
  # W9-SEC1: the manifest, stamp and bundles are at the copy's fixed state directory ($R/state).
  mkdir -p "$R/state/images"
  [[ -f $R/state/preloaded-images-manifest.json ]] || echo '{"images":[]}' >"$R/state/preloaded-images-manifest.json"
  date -u +%Y-%m-%dT%H:%M:%SZ >"$R/state/images/.preload-done"
  # Ruling W9-1 GATE-BEFORE-SOURCE: the verify library is the fixed root's (test-gated), with the
  # bundle library it sources from its own directory.
  install -D -m 0644 "$VERIFY_LIB" "$R/opt/amastan/scripts/release/lib-verify-preloaded-images.sh"
  install -m 0644 "$REPO_ROOT/scripts/release/lib-docker-image-bundle.sh" "$R/opt/amastan/scripts/release/"
  run_stack "$1"
}
line_of() { grep -n -m1 -E -- "$2" "$W/$1/calls.log" | cut -d: -f1; }
# 12a. The upgrade: a box set up before the per-service files existed (setup.done, runtime.env,
#      a stack .env, no secrets/). The start writes the files first, then the check renders and
#      inspects the product image, and only then a container is started.
new_root up
touch "$W/up/snapshot-ready" "$W/up/config-needs-secrets" "$W/up/etc/amastan/setup.done"
[[ ! -e $W/up/opt/amastan/secrets ]] || fail "upgrade: the fixture already has secrets/"
out=$(run_checked up 2>&1) || fail "upgrade: a box without secrets files did not start: $out"
for f in cert-rotator.env sidecar.env mongodb.env keycloak.env keycloak-db.env dlp-engine.env dlp-worker.env saas-posture-worker.env mail-engine.env; do
  [[ -f $W/up/opt/amastan/secrets/$f && $(stat -c %a "$W/up/opt/amastan/secrets/$f") == 600 ]] || fail "upgrade: secrets/$f not written 0600"
done
cfg=$(line_of up '^compose .* config --format json$')
insp=$(line_of up '^image inspect amastan/sidecar:fixture$')
start=$(line_of up '^compose .* (up|run) ')
[[ -n $cfg && -n $insp && -n $start ]] || fail "upgrade: the check did not run for real (config=$cfg inspect=$insp first start=$start)"
((cfg < insp && insp < start)) || fail "upgrade: order: first render at $cfg, product image inspected at $insp, first container at $start"
grep -q CONFIG_WITH_SECRETS "$W/up/events.log" || fail "upgrade: no render happened with the secrets files in place"
[[ $out != *"not found"* && $out != *"cannot check the product images"* ]] || fail "upgrade: a render failed on the way: $out"
echo "PASS: upgrade without secrets files: files written, then the product-image check, then the first container"
# 12b. The check is real: a product image that is not loaded stops the start before any container.
new_root upm
touch "$W/upm/snapshot-ready" "$W/upm/config-needs-secrets" "$W/upm/product-image-missing"
if out=$(run_checked upm 2>&1); then fail "missing product image: the start went on: $out"; fi
[[ $out == *"missing local product image: sidecar-a"*"amastan/sidecar:fixture"* ]] || fail "missing product image: not named: $out"
[[ $out == *"not loaded locally"* ]] || fail "missing product image: no clear last line: $out"
grep -qE '^compose .* (up|run) ' "$W/upm/calls.log" && fail "missing product image: a container was started before the check"
echo "PASS: a product image that is not loaded stops the start before any container: $(printf '%s\n' "$out" | tail -n1)"
# 12c. A render that fails is an error with compose's message (it used to mean "nothing to check").
new_root upb
touch "$W/upb/snapshot-ready" "$W/upb/config-broken"
if out=$(run_checked upb 2>&1); then fail "failed render: the start went on without a product-image check: $out"; fi
[[ $out == *"docker compose config failed (exit 15)"* && $out == *"did not find expected key"* ]] || fail "failed render: compose's message is not shown: $out"
[[ $out == *"cannot check the product images: the compose files do not render"* ]] || fail "failed render: no clear last line: $out"
grep -qE '^compose .* (up|run) ' "$W/upb/calls.log" && fail "failed render: a container was started"
echo "PASS: a failed render stops the start: $(printf '%s\n' "$out" | tail -n1)"
# 12d. The same for the prepare steps that read the model (no image manifest on this box, so the
#      product-image check has nothing to check: a dev image). ai_guard state and the bind-source
#      warning no longer take a failed render for "no model".
new_root upd
touch "$W/upd/snapshot-ready" "$W/upd/config-broken"
if out=$(run_stack upd 2>&1); then fail "failed render (no manifest): the start went on: $out"; fi
[[ $out == *"docker compose config failed (exit 15) for "* && $out == *"did not find expected key"* ]] || fail "failed render (no manifest): not reported by the prepare step: $out"
grep -q COMPOSE_UP "$W/upd/events.log" 2>/dev/null && fail "failed render (no manifest): the final compose up ran"
echo "PASS: a prepare step that reads the compose model stops on a failed render: $(printf '%s\n' "$out" | grep -m1 'docker compose config failed')"
# 12f. On a box that already has a current Envoy render, the first reader of the model is the
#      named-volume ownership step (W2-PF3; before it, the ai_guard state): the same rule there.
new_root upg
touch "$W/upg/snapshot-ready"
out=$(run_stack upg 2>&1) || fail "failed render (rerun): the first start failed: $out"
touch "$W/upg/config-broken"
: >"$W/upg/events.log"
if out=$(run_stack upg 2>&1); then fail "failed render (rerun): the start went on: $out"; fi
[[ $out == *"docker compose config failed (exit 15) for the named-volume ownership step"* && $out == *"did not find expected key"* ]] ||
  fail "failed render (rerun): not reported by the first step that reads the model: $out"
grep -q COMPOSE_UP "$W/upg/events.log" 2>/dev/null && fail "failed render (rerun): the final compose up ran"
echo "PASS: on a rerun the first step that reads the model stops on a failed render: $(printf '%s\n' "$out" | grep -m1 'docker compose config failed')"
# 12e. Nothing to check is still nothing to check: no preloaded-image manifest (dev image) starts
#      without an image inspect, and says nothing about product images.
new_root upn
touch "$W/upn/snapshot-ready" "$W/upn/product-image-missing"
out=$(run_stack upn 2>&1) || fail "no manifest: run failed: $out"
grep -q '^image inspect' "$W/upn/calls.log" && fail "no manifest: an image was inspected"
echo "PASS: no preloaded-image manifest: no product-image check"

# 13. The appeal address after the first start.
# 13a. Upgrade: a config rendered while the appeal host was the old loopback default is not fresh, even
#      with everything else current; the new render exempts the data address and envoy-a gets a new hash.
new_root ap
AP=$W/ap/opt/amastan
touch "$W/ap/snapshot-ready"
run_stack ap >/dev/null 2>&1 || fail "appeal: first start failed"
python3 -I - "$AP/config/generated/wasm_plugin_config.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["appeal_bypass_host"] = "127.0.0.1"; json.dump(d, open(p, "w"))
PY
sha_old=$(envoy_sha "$AP")
: >"$W/ap/events.log"
out=$(run_stack ap 2>&1) || fail "appeal: upgrade start failed: $out"
[[ $out == *"the rendered Envoy config passes appeals for 127.0.0.1, not 10.0.3.15: re-rendering Envoy"* ]] || fail "appeal: stale exemption host not reported: $out"
[[ $(paste -sd, "$W/ap/events.log") == "MONGO_RS_INIT,SIDECAR_UP,COMPOSE_UP" ]] || fail "appeal: upgrade order: $(paste -sd, "$W/ap/events.log")"
[[ $(appeal_host "$AP") == 10.0.3.15 && $(envoy_sha "$AP") != "$sha_old" && $(cat "$W/ap/envoy-sha") == "$(envoy_sha "$AP")" ]] ||
  fail "appeal: upgrade did not re-render for the data address (host $(appeal_host "$AP"))"
: >"$W/ap/events.log"
out=$(run_stack ap 2>&1) || fail "appeal: start after the upgrade failed: $out"
[[ $out == *"skipping staged sidecar-a start"* ]] || fail "appeal: a current render was rendered again: $out"
echo "PASS: a config rendered for the loopback appeal host is re-rendered for the data address, once"
# 13b. A loopback APPEAL_BASE_URL in the stack .env (an old env example) is replaced, with one log line;
#      nothing is written to the .env.
printf "APPEAL_BASE_URL='http://127.0.0.1'\n" >>"$AP/.env"
env_before=$(sha256sum "$AP/.env")
: >"$W/ap/events.log"
out=$(run_stack ap 2>&1) || fail "appeal: loopback start failed: $out"
[[ $(grep -c 'APPEAL_BASE_URL is a loopback address, which no staff browser sends to the proxy: using http://10.0.3.15 (the data address)' <<<"$out") == 1 ]] ||
  fail "appeal: loopback value not replaced with one line: $out"
[[ $(cat "$W/ap/appeal-base") == "http://10.0.3.15" && $(appeal_host "$AP") == 10.0.3.15 ]] || fail "appeal: loopback value reached compose ($(cat "$W/ap/appeal-base"))"
[[ $(sha256sum "$AP/.env") == "$env_before" ]] || fail "appeal: the stack .env was rewritten"
[[ $out == *"skipping staged sidecar-a start"* ]] || fail "appeal: the loopback line caused a re-render: $out"
echo "PASS: a loopback APPEAL_BASE_URL is replaced by the data address, the .env untouched"
# 13c. The data address changes (runtime-set SWG_DATA_IP, then a restart): the appeal address follows.
sed -i "s/^SWG_DATA_IP=.*/SWG_DATA_IP='10.0.3.99'/" "$W/ap/etc/amastan/runtime.env"
out=$(run_stack ap 2>&1) || fail "appeal: start after a data address change failed: $out"
[[ $(cat "$W/ap/appeal-base") == "http://10.0.3.99" && $(appeal_host "$AP") == 10.0.3.99 ]] ||
  fail "appeal: the appeal address did not follow the data address ($(cat "$W/ap/appeal-base"), host $(appeal_host "$AP"))"
echo "PASS: the appeal address follows a changed data address"
# 13d. An explicit gateway is kept: nothing exported (compose reads the admin's line), no appeal line in
#      the log, and the filter exempts the gateway's host.
sed -i "/^APPEAL_BASE_URL=/d" "$AP/.env"
printf "APPEAL_BASE_URL='https://swg-gw.corp.example.com'\n" >>"$AP/.env"
out=$(run_stack ap 2>&1) || fail "appeal: explicit gateway start failed: $out"
[[ $(cat "$W/ap/appeal-base") == unset ]] || fail "appeal: an explicit gateway was overridden with '$(cat "$W/ap/appeal-base")'"
[[ $(appeal_host "$AP") == swg-gw.corp.example.com ]] || fail "appeal: the filter exempts '$(appeal_host "$AP")', not the explicit gateway"
[[ $out != *"block page appeals"* && $out != *"APPEAL_BASE_URL is a loopback"* ]] || fail "appeal: an explicit gateway was reported as replaced: $out"
echo "PASS: an explicit APPEAL_BASE_URL is kept"
# 13e. Every class of value the rule refuses (stack-prepare/appeal-base.py REASONS) is replaced by the
#      data address with one line that says why, never the value; and no class makes the stack start
#      render Envoy again at every start: two starts each, none of them renders.
sed -i "/^APPEAL_BASE_URL=/d" "$AP/.env"
run_stack ap >/dev/null 2>&1 || fail "appeal: start without an appeal line failed"   # back to the data address: one render
appeal_two_starts() { # appeal_two_starts LABEL WORDS: two starts with the value in place
  local label=$1 words=$2 n
  for n in 1 2; do
    : >"$W/ap/events.log"
    out=$(run_stack ap 2>&1) || fail "appeal ($label): start $n failed: $out"
    [[ $(grep -cF "$words: using http://10.0.3.99 (the data address) for block page appeals" <<<"$out") == 1 ]] ||
      fail "appeal ($label): start $n does not say once why the value is replaced: $out"
    [[ $(cat "$W/ap/appeal-base") == "http://10.0.3.99" && $(appeal_host "$AP") == 10.0.3.99 ]] ||
      fail "appeal ($label): start $n: compose got '$(cat "$W/ap/appeal-base")', the filter exempts '$(appeal_host "$AP")'"
    [[ $out == *"skipping staged sidecar-a start"* && $out != *"re-rendering Envoy"* ]] ||
      fail "appeal ($label): start $n rendered Envoy again: $out"
    [[ $out != *EVIL* && $out != *not-a-secret* ]] || fail "appeal ($label): start $n repeats the value: $out"
  done
}
while IFS='|' read -r -u 3 label words value; do
  sed -i "/^APPEAL_BASE_URL=/d" "$AP/.env"
  printf "APPEAL_BASE_URL='%s'\n" "$value" >>"$AP/.env"
  appeal_two_starts "$label" "$words"
done 3<<'EOF'
loopback, two parts|APPEAL_BASE_URL is a loopback address, which no staff browser sends to the proxy|http://127.1
loopback, one number|APPEAL_BASE_URL is a loopback address, which no staff browser sends to the proxy|http://2130706433
loopback, hex|APPEAL_BASE_URL is a loopback address, which no staff browser sends to the proxy|http://0x7f.0.0.1
unspecified|APPEAL_BASE_URL is a loopback address, which no staff browser sends to the proxy|http://0
management|APPEAL_BASE_URL is the management address, and appeals come in through the proxy on the data address|http://10.0.2.15
management, one number|APPEAL_BASE_URL is the management address, and appeals come in through the proxy on the data address|http://167772687
spelling|APPEAL_BASE_URL writes its address in a form a browser rewrites before it sends it (a leading zero, hex, one number, a final dot)|http://10.0.3.99.
path|APPEAL_BASE_URL has a path after the host (the block page adds /appeal itself)|http://10.0.3.99/path
query|APPEAL_BASE_URL has a query (the part from ?) after the host|https://swg-gw.corp.example.com?next=1
fragment|APPEAL_BASE_URL has a fragment (the part from #) after the host|https://swg-gw.corp.example.com#top
ipv6|APPEAL_BASE_URL is an IPv6 address, which the proxy cannot pass appeals for yet|http://[2001:db8::1]
ipv6, with a port|APPEAL_BASE_URL is an IPv6 address, which the proxy cannot pass appeals for yet|https://[2001:db8::1]:8443
port|the port in APPEAL_BASE_URL is not a number from 1 to 65535|https://swg-gw.corp.example.com:0
userinfo|APPEAL_BASE_URL holds a user name or a password (the part in front of @)|https://admin:not-a-secret@swg-gw.corp.example.com
scheme|APPEAL_BASE_URL does not start with http:// or https://|swg-gw.corp.example.com
host|APPEAL_BASE_URL has no host a browser accepts (a name written with letters, digits, dots and hyphens, or a plain IPv4 address)|http://swg gw.corp.example.com
EOF
# A line break cannot be in the stack .env: it comes from runtime.env, as the shell reads it. Handed over
# on three lines it made the exemption host wanted "export EVIL=1", and Envoy was rendered at every start.
sed -i "/^APPEAL_BASE_URL=/d" "$AP/.env"
cat >>"$W/ap/etc/amastan/runtime.env" <<'EOF'
APPEAL_BASE_URL=$'http://swg-gw.corp.example.com\nexport EVIL=1'
EOF
appeal_two_starts "a line break, from runtime.env" "APPEAL_BASE_URL holds a control character (a line break, a tab)"
sed -i "/^APPEAL_BASE_URL=/d" "$W/ap/etc/amastan/runtime.env"
echo "PASS: every class of unusable APPEAL_BASE_URL is replaced with its own line, and none renders Envoy at every start"
# 13f. The exemption host of the stack .env: the management address is passed over (the filter never exempts
#      it), and a value that is no host name is not compared; neither renders Envoy at every start.
for bypass in "10.0.2.15" "swg gw \$(reboot)"; do
  sed -i "/^APPEAL_BYPASS_HOST=/d" "$AP/.env"
  printf "APPEAL_BYPASS_HOST='%s'\n" "$bypass" >>"$AP/.env"
  for n in 1 2; do
    out=$(run_stack ap 2>&1) || fail "appeal: start $n with APPEAL_BYPASS_HOST='$bypass' failed: $out"
    [[ $out == *"skipping staged sidecar-a start"* && $out != *"re-rendering Envoy"* && $out != *reboot* ]] ||
      fail "appeal: start $n with APPEAL_BYPASS_HOST='$bypass' rendered Envoy again: $out"
    [[ $(cat "$W/ap/appeal-base") == "http://10.0.3.99" && $(appeal_host "$AP") == 10.0.3.99 ]] ||
      fail "appeal: APPEAL_BYPASS_HOST='$bypass' changed the appeal address or the exemption host ($(appeal_host "$AP"))"
  done
done
sed -i "/^APPEAL_BYPASS_HOST=/d" "$AP/.env"
echo "PASS: a management or broken APPEAL_BYPASS_HOST is never the exemption host wanted"
# 13g. A usable value that only runtime.env holds (sourced, not exported): compose gets the value that was
#      judged, so the exemption host wanted is the one rendered; one render, then none.
cat >>"$W/ap/etc/amastan/runtime.env" <<'EOF'
APPEAL_BASE_URL='https://swg-gw.corp.example.com'
EOF
out=$(run_stack ap 2>&1) || fail "appeal: start with a gateway in runtime.env failed: $out"
[[ $(cat "$W/ap/appeal-base") == "https://swg-gw.corp.example.com" && $(appeal_host "$AP") == swg-gw.corp.example.com ]] ||
  fail "appeal: a gateway in runtime.env did not reach compose ($(cat "$W/ap/appeal-base"), host $(appeal_host "$AP"))"
out=$(run_stack ap 2>&1) || fail "appeal: second start with a gateway in runtime.env failed: $out"
[[ $out == *"skipping staged sidecar-a start"* && $out != *"re-rendering Envoy"* ]] ||
  fail "appeal: a gateway in runtime.env renders Envoy at every start: $out"
sed -i "/^APPEAL_BASE_URL=/d" "$W/ap/etc/amastan/runtime.env"
echo "PASS: a gateway set in runtime.env reaches compose and is rendered once"
# Not here: a byte that is not UTF-8 in the stack .env. The appeal step goes on with it (the step run
# alone, with the real helper: tests/scripts/test_appeal_base_url.py). A whole start does not: the
# step before it, prep_write_service_secrets, reads the .env as strict UTF-8 and stops the start
# ("failed to write secrets/<service>.env"); that step copies secrets and is not the appeal fix's.

# 7. The image ships the prepare step.
grep -qx 'scripts/appliance/stack-prepare/' "$REPO_ROOT/packaging/image/amastan-source-paths.txt" ||
  fail "scripts/appliance/stack-prepare/ not in amastan-source-paths.txt"
echo "OK: amastan-stack-up prepare tests"
