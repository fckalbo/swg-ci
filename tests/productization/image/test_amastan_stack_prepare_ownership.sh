#!/usr/bin/env bash
# W2-PF3: after ONE stack start every path a non-root product process writes has the owner that
# process needs: on the first start after Setup, on a normal restart and on the first start after
# an upgrade from a box set up before Wave 2 (everything root-owned, named volumes already there).
#
# The walk below is the ownership table of W2-K2 (reports/w2-k2.md, "Ownership table") plus the
# paths found since: certs/envoy (the leaf rotation writes it), the TLS bump's CA copy (the CA
# activation writes it, W2-PF3 round 2) and the
# Community mail and SaaS-posture volumes (sidecar image, uid 10005).
#
# amastan-stack-up runs as root on an appliance. This test does not, so `chown` is a stand-in that
# keeps the owner in an extended attribute (fixtures/fake-owner.py: a rename keeps it, a file
# written new starts as root's, like a real owner); `id -u` answers 0 so the root-only steps run.
# Docker is a stub: `compose config` gives a model with the project name of the compose command,
# so the volume names carry the prefix compose gives them (never a hard-coded project); `compose
# up` creates the missing volumes, each mount point owned the way the image owns it (read from
# sidecar/Dockerfile), as Docker does for a new volume.
set -euo pipefail
umask 022   # as on an appliance (root); a 775 certs/envoy is refused by the prepare step

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
STACK_SRC="$REPO_ROOT/packaging/image/files/amastan-stack-up"
PREP_SRC="$REPO_ROOT/scripts/appliance/stack-prepare"
OWNER="$REPO_ROOT/tests/productization/image/fixtures/fake-owner.py"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
SIDE=10005 ROT=10004 BUMP=10003
# A project name that is neither Lite/Community's nor the HA lab's: the step must read it.
PROJECT="pf3-$RANDOM$RANDOM"

python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], "user.amastan.test.owner", b"1")' "$W" 2>/dev/null ||
  fail "this file system has no user extended attributes: the ownership walk cannot be checked here"

new_root() { # fresh /opt/amastan-like tree under $W/$1
  local R=$W/$1
  local O=$R/opt/amastan
  mkdir -p "$O/config/jwt" "$O/config/haproxy" "$O/config/dynamic" "$O/config/goblin" "$O/scripts/runtime" \
    "$O/scripts/appliance" "$O/sidecar/app" "$O/config/envoy/lua" "$R/etc/amastan" "$R/bin" "$R/volumes"
  : >"$O/docker-compose.yml"
  printf 'REDIS_PASSWORD=x\nSWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_SSO_ENABLED=0\n' >"$O/.env"
  echo PRIVATE >"$O/config/jwt/private.pem"
  echo PUBLIC >"$O/config/jwt/public.pem"
  echo hop >"$O/config/goblin/hop-token"
  echo wasm >"$O/config/my_wasm_filter.wasm"
  echo global >"$O/config/haproxy/haproxy-standard.cfg"
  cp "$REPO_ROOT"/config/envoy*.yaml.tmpl "$O/config/"
  cp "$REPO_ROOT/scripts/runtime/render-envoy-configs.py" "$O/scripts/runtime/"
  cp -a "$REPO_ROOT/scripts/runtime/certmgmt" "$O/scripts/runtime/"
  cp "$REPO_ROOT/sidecar/app/proxy_dest_guard.py" "$O/sidecar/app/"
  # W6F LABA-05: the renderer reads the "site cannot be reached" page from the stack (sidecar/ ships whole).
  mkdir -p "$O/sidecar/app/templates"
  cp "$REPO_ROOT/sidecar/app/templates/upstream_unreachable_reply.yaml" "$O/sidecar/app/templates/"
  cp "$REPO_ROOT/config/envoy/lua/pr15_response_scan.lua" "$O/config/envoy/lua/"
  cp -a "$PREP_SRC" "$O/scripts/appliance/stack-prepare"
  cp "$REPO_ROOT/scripts/appliance/lib-sso-enabled.sh" "$O/scripts/appliance/"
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
  # Ownership stand-ins: chown keeps the owner in an xattr; the prepare step runs as root.
  printf '#!/usr/bin/env bash\nexec python3 -I %q chown "$@"\n' "$OWNER" >"$R/bin/chown"
  printf '#!/usr/bin/env bash\nif [[ ${1:-} == -u && $# -eq 1 ]]; then echo 0; exit 0; fi\nexec /usr/bin/id "$@"\n' >"$R/bin/id"
  printf '#!/usr/bin/env bash\nexit 1\n' >"$R/bin/systemctl"
  make_docker_stub "$R"
  chmod +x "$R/bin/"*
  cat >"$R/etc/amastan/runtime.env" <<EOF
SWG_DATA_IP='10.0.3.15'
SWG_MGMT_IP='10.0.2.15'
SWG_COMPOSE_CMD='$R/bin/docker compose -p $PROJECT -f docker-compose.yml --profile appliance'
EOF
}

make_docker_stub() {
  local R=$1
  # The directories the sidecar image creates and gives to 10005 (a new volume mounted there
  # starts with that owner); any other mount point of a new volume is root's.
  python3 -I - "$REPO_ROOT/sidecar/Dockerfile" >"$R/image-owned-dirs" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read().replace("\\\n", " ")
for m in re.finditer(r"chown\s+-R\s+10005:10005\s+([^&\n]+)", text):
    for p in m.group(1).split():
        print(p)
PY
  cat >"$R/bin/docker" <<EOF
#!/usr/bin/env bash
R='$R'
OWNER='$OWNER'
EOF
  cat >>"$R/bin/docker" <<'EOF'
O="$R/opt/amastan"
echo "$*" >>"$R/calls.log"
model() { # the compose model of project $1 (services and volumes as the Community layout has them)
  python3 -I - "$1" <<'PY'
import json, sys
p = sys.argv[1]
def vol(src, tgt, ro=False):
    return {"type": "volume", "source": src, "target": tgt, "read_only": ro}
services = {
    "sidecar-a": {"image": "amastan/sidecar:fixture", "user": "10005:10005", "environment": {},
                  "volumes": [vol("edge_policy_data", "/etc/envoy/policy"), vol("backup_data", "/var/lib/swg-backups")]},
    "envoy-a": {"image": "amastan/envoy:fixture", "volumes": [vol("edge_policy_data", "/etc/envoy/policy", True)]},
    "cert-rotator": {"image": "amastan/cert-rotator:fixture", "user": "10004:10004", "volumes": []},
    # sidecar image without a `user:` line: the image's USER 10005 runs it
    "email-ingester": {"image": "amastan/sidecar:fixture",
                       "volumes": [vol("email-eml-inbox", "/data/eml-inbox"), vol("email-quarantine", "/var/lib/ai-swg/quarantine")]},
    "saas-posture-worker": {"image": "amastan/sidecar:fixture", "volumes": [vol("saas-posture-vault", "/var/lib/swg/saas-posture-vault")]},
    # not ours: never touched
    "mongo-rs-0": {"image": "mongo:8", "volumes": [vol("mongo_rs_0_data", "/data/db")]},
    "goblin-control": {"image": "goblin-control:local", "user": "10001:10001", "volumes": [vol("goblin-state", "/data")]},
}
keys = sorted({v["source"] for s in services.values() for v in s["volumes"]})
print(json.dumps({"name": p, "services": services, "volumes": {k: {"name": f"{p}_{k}"} for k in keys}}))
PY
}
create_volumes() { # create_volumes PROJECT [SERVICE]: what `compose up` does for a volume that is not there
  local json
  json=$(model "$1")
  python3 -I -c '
import json, os, subprocess, sys
R, owner, only = sys.argv[1], sys.argv[2], sys.argv[3]
model = json.loads(sys.stdin.read())
image_dirs = set(open(os.path.join(R, "image-owned-dirs")).read().split())
for name, svc in model["services"].items():
    if only and name != only:
        continue
    for v in svc["volumes"]:
        real = model["volumes"][v["source"]]["name"]
        data = os.path.join(R, "volumes", real, "_data")
        if os.path.isdir(data):
            continue
        os.makedirs(data)
        if svc["image"].startswith("amastan/sidecar:") and v["target"] in image_dirs:
            subprocess.run(["python3", "-I", owner, "set", "10005", data], check=True)
' "$R" "$OWNER" "${2:-}" <<<"$json"
}
case "$1" in
  image) exit 0 ;;
  volume)
    [[ ${2:-} == inspect ]] || exit 1
    shift 2; fmt=""
    if [[ ${1:-} == -f ]]; then fmt=$2; shift 2; fi
    d="$R/volumes/$1/_data"
    [[ -d $d ]] || { echo "Error response from daemon: get $1: no such volume" >&2; exit 1; }
    # What Docker reports: a volume of the local driver under the daemon's root ($R stands in for
    # it, see `info`), unless the case makes it a bind of a host folder (driver_opts o=bind).
    mp=$d opts=null
    [[ -f $R/vol-badmount-$1 ]] && mp="$R/volumes/$1/gone"
    [[ -f $R/vol-bind-$1 ]] && { mp=$(cat "$R/vol-bind-$1"); opts="{\"device\":\"$mp\",\"o\":\"bind\",\"type\":\"none\"}"; }
    if [[ -n $fmt ]]; then
      fmt=${fmt//'{{.Mountpoint}}'/$mp}; fmt=${fmt//'{{.Driver}}'/local}; fmt=${fmt//'{{json .Options}}'/$opts}
      printf '%s\n' "$fmt"
    else
      echo "[{\"Name\": \"$1\"}]"
    fi
    exit 0 ;;
  info)
    [[ ${2:-} == -f && ${3:-} == '{{.DockerRootDir}}' ]] || exit 1
    echo "$R"; exit 0 ;;
  compose)
    shift; project=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        -p) project=$2; shift 2 ;;
        -f|--profile) shift 2 ;;
        config) model "$project"; exit 0 ;;
        up)
          shift
          if [[ " $* " == *" sidecar-a "* ]]; then create_volumes "$project" sidecar-a; echo SIDECAR_UP >>"$R/events.log"; exit 0; fi
          create_volumes "$project"; echo COMPOSE_UP >>"$R/events.log"; exit 0 ;;
        ps)
          if [[ " $* " == *" --format "* ]]; then printf 'haproxy|running|healthy|0\nenvoy-a|running|healthy|0\n'; exit 0; fi
          echo cid0123456789abc; exit 0 ;;
        run)
          if [[ " $* " == *" mongo-rs-init"* ]]; then exit 0; fi
          # tls-bootstrap in the cert-rotator image: runs as 10004, so what it writes is 10004's
          mkdir -p "$O/certs/admin-ui"
          for f in ca.crt ca.key server.crt server.key admin-ui/admin-ui.crt admin-ui/admin-ui.key; do echo "$f" >"$O/certs/$f"; done
          openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=10.0.3.15 \
            -keyout "$O/certs/k.pem" -out "$O/certs/c.pem" 2>/dev/null
          cat "$O/certs/k.pem" "$O/certs/c.pem" >"$O/certs/sidecar-8443.pem"
          # The :8443 leaf must verify against the live CA (W2-PF11): here the self-signed one is both.
          cp "$O/certs/c.pem" "$O/certs/ca.crt"
          # certs/public gets certificates only (W5): the real tls-bootstrap writes a PEM leaf here.
          cp "$O/certs/c.pem" "$O/certs/server.crt"; rm -f "$O/certs/"[kc].pem
          python3 -I "$OWNER" set 10004 "$O/certs/"{ca.crt,ca.key,server.crt,server.key,sidecar-8443.pem} "$O/certs/admin-ui/"admin-ui.{crt,key}
          echo "created certs/sidecar-8443.pem"; exit 0 ;;
        *) shift ;;
      esac
    done
    exit 2 ;;
  inspect) echo running; exit 0 ;;
  ps|rm) exit 0 ;;
  exec)
    [[ " $* " == *" - "* ]] || exit 0
    cat >/dev/null
    shift; while [[ $1 != - ]]; do shift; done; shift
    case "$1" in
      wasm)
        printf '{"classify_jwt":"%s","policy_bundle":"{\\"version\\":1,\\"suffix_b64\\":\\"c3VmZml4\\"}","policy_dir":"/etc/envoy/policy","ai_guard":{"enabled":false,"workers":2,"apps":[]}}\n' \
          "$(python3 -I -c 'import base64, json, time
b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
print(b({"alg": "RS256"}) + "." + b({"exp": int(time.time()) + 400 * 86400}) + ".c2ln")')" ;;
      listeners) # sidecar-a (10005) writes it
        if [[ ! -s $O/config/dynamic/listeners.yaml ]]; then
          python3 -I "$O/sidecar/app/proxy_dest_guard.py" --marker "$O/config/dynamic/proxy-dns.json" >"$O/config/dynamic/listeners.yaml"
          echo 'resources: []' >>"$O/config/dynamic/listeners.yaml"
          python3 -I "$OWNER" set 10005 "$O/config/dynamic/listeners.yaml"
        fi
        echo ok ;;
      token)
        python3 -I -c 'import base64, json, os, time
b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
print(b({"alg": "RS256"}) + "." + b({"exp": int(time.time()) + 400 * 86400, "jti": os.urandom(8).hex()}) + ".c2ln")' ;;
      snapshot) echo '{}' ;;
      *) exit 1 ;;
    esac
    exit 0 ;;
esac
exit 0
EOF
}

run_stack() { # run_stack NAME [env...]
  local R=$W/$1; shift
  # Ruling W9-1 GATE-ROOT: AMASTAN_STACK_ROOT is honoured only under the disposable-VM marker, and
  # this harness needs a non-root caller (no namespace). So the tree is the fixed root of a copy,
  # as test_amastan_stack_up_preload_stamp.sh does it. Ruling W9-1 GATE-BEFORE-SOURCE: the same for
  # the runtime and docker (the verify library is the fixed root's).
  # W9-SEC1: the preload's state directory too ($R/state: no manifest, no preload).
  sed -e "s|^_STACK_FIXED_ROOT=/opt/amastan\$|_STACK_FIXED_ROOT=$R/opt/amastan|" \
    -e "s|^_STACK_FIXED_RUNTIME=/etc/amastan/runtime.env\$|_STACK_FIXED_RUNTIME=$R/etc/amastan/runtime.env|" \
    -e "s|^_STACK_FIXED_DOCKER=/usr/bin/docker\$|_STACK_FIXED_DOCKER=$R/bin/docker|" \
    -e "s|^_STACK_FIXED_STATE=/var/lib/amastan\$|_STACK_FIXED_STATE=$R/state|" "$STACK_SRC" >"$R/stack-up"
  local want
  for want in "_STACK_FIXED_ROOT=$R/opt/amastan" "_STACK_FIXED_RUNTIME=$R/etc/amastan/runtime.env" "_STACK_FIXED_DOCKER=$R/bin/docker" \
    "_STACK_FIXED_STATE=$R/state"; do
    grep -qxF "$want" "$R/stack-up" || fail "the stack-up copy was not rewritten to $want"
  done
  # W9-SEC1: the library's waits are test-gated too: the copy waits 20 s for the snapshot, polling every 1 s.
  local lib=$R/opt/amastan/scripts/appliance/stack-prepare/lib-stack-prepare.sh
  sed -i -E -e "s/^(STACK_PREP_WASM_TIMEOUT=.*AMASTAN_STACK_WASM_TIMEOUT )[0-9]+\)\$/\120)/" \
    -e "s/^(STACK_PREP_POLL=.*AMASTAN_STACK_POLL_SECONDS )[0-9]+\)\$/\11)/" "$lib"
  grep -qxF 'STACK_PREP_WASM_TIMEOUT=$(prep_test_gated_path AMASTAN_STACK_WASM_TIMEOUT 20)' "$lib" &&
    grep -qxF 'STACK_PREP_POLL=$(prep_test_gated_path AMASTAN_STACK_POLL_SECONDS 1)' "$lib" ||
    fail "the library copy was not rewritten to the test's waits"
  env PATH="$R/bin:$PATH" AMASTAN_STACK_ROOT="$R/opt/amastan" AMASTAN_STACK_RUNTIME="$R/etc/amastan/runtime.env" \
    AMASTAN_STACK_LIB_VERIFY="$R/none.sh" AMASTAN_STACK_DOCKER="$R/bin/docker" GOBLIN_PROD_DIR="$R/etc/amastan/goblin" \
    "$@" bash "$R/stack-up"
}

owner_of() { python3 -I "$OWNER" get "$1"; }        # UID:GID
uid_of() { local o; o=$(owner_of "$1"); echo "${o%%:*}"; }
mode_of() { stat -c %a "$1"; }

# The walk: every entry of the table, recursively where the consumer writes or reads the whole tree.
# Prints one line per path with another owner than its consumer needs (empty = all right).
walk_table() {
  local R=$W/$1 O=$W/$1/opt/amastan v
  {
    # path                         uid    what (recursive unless "dir")
    python3 -I "$OWNER" tree "$SIDE" "$O/sidecar-cache"
    python3 -I "$OWNER" tree "$SIDE" "$O/models"
    python3 -I "$OWNER" tree "$SIDE" "$O/config/jwt"
    python3 -I "$OWNER" tree "$SIDE" "$O/config/goblin"
    # config/dynamic: the sidecar writes listeners.yaml (rename in the folder); the files the
    # host render writes there (proxy-dns.json, ...) are read-only for it, root's is fine.
    [[ $(uid_of "$O/config/dynamic") == "$SIDE" ]] || echo "$(owner_of "$O/config/dynamic") $O/config/dynamic"
    # certs/: the certificate manager writes it (leaf rotation into certs/ and certs/envoy, the
    # Admin UI pair, .rotate/.ca-rotate), and certs/public, the sidecar's copy, which a CA
    # activation refreshes (W2-PF11).
    python3 -I "$OWNER" tree "$ROT" "$O/certs"
    [[ -d $O/certs/envoy ]] || echo "missing $O/certs/envoy"
    # certs/tls-bump: the certificate manager writes the new CA there on a CA activation, the
    # TLS bump (group) reads it: folder 10004:10003 setgid 2750 (files made there are the
    # bump's group), key 10004:10003 0440 (no other uid), certificate 0444.
    local want
    for v in "tls-bump 2750" "tls-bump/ca.key 440" "tls-bump/ca.crt 444"; do
      want="$O/certs/${v% *}"
      [[ -e $want ]] || { echo "missing $want"; continue; }
      [[ $(owner_of "$want") == "$ROT:$BUMP" && $(mode_of "$want") == "${v#* }" ]] ||
        echo "$(owner_of "$want") mode $(mode_of "$want") $want (want $ROT:$BUMP mode ${v#* })"
    done
    # Named volumes a sidecar-image process writes (their real names carry the project prefix).
    for v in edge_policy_data backup_data email-eml-inbox email-quarantine saas-posture-vault; do
      if [[ -d $R/volumes/${PROJECT}_$v/_data ]]; then
        python3 -I "$OWNER" tree "$SIDE" "$R/volumes/${PROJECT}_$v/_data"
      else
        echo "missing volume ${PROJECT}_$v"
      fi
    done
  } | sed "s|$W/||"
}
# Volumes of other services are left as they are.
not_touched() {
  local R=$W/$1 v
  for v in mongo_rs_0_data goblin-state; do
    [[ $(uid_of "$R/volumes/${PROJECT}_$v/_data") == "${2:-0}" ]] || echo "${PROJECT}_$v changed owner to $(owner_of "$R/volumes/${PROJECT}_$v/_data")"
  done
}

# 1. First start after Setup: nothing exists yet but what Setup writes.
new_root fresh
out=$(run_stack fresh 2>&1) || fail "first start failed: $out"
bad=$(walk_table fresh)
[[ -z $bad ]] || fail "first start: these paths do not have the owner their consumer needs:
$bad"
bad=$(not_touched fresh) && [[ -z $bad ]] || fail "first start: $bad"
echo "PASS: first start after Setup: every path of the ownership table has its consumer's owner"

# 2. Normal restart.
out=$(run_stack fresh 2>&1) || fail "restart failed: $out"
bad=$(walk_table fresh)
[[ -z $bad ]] || fail "restart: these paths do not have the owner their consumer needs:
$bad"
echo "PASS: restart: the table still holds"

# 3. Upgrade from a box set up before Wave 2: the TLS files, certs/envoy and the named volumes are
#    there and root's (everything ran as root), the volumes hold data, no secrets/ folder yet.
new_root up
U=$W/up/opt/amastan
mkdir -p "$U/certs/envoy" "$U/certs/admin-ui" "$U/models/edge_ai" "$U/sidecar-cache/hub"
for f in ca.crt ca.key server.crt server.key admin-ui/admin-ui.crt admin-ui/admin-ui.key; do echo "$f" >"$U/certs/$f"; done
cp "$U/certs/"{ca.crt,server.crt,server.key} "$U/certs/envoy/"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=10.0.3.15 -keyout "$W/k.pem" -out "$W/c.pem" 2>/dev/null
cat "$W/k.pem" "$W/c.pem" >"$U/certs/sidecar-8443.pem"; cp "$W/c.pem" "$U/certs/ca.crt"; cp "$W/c.pem" "$U/certs/server.crt"
echo weights >"$U/models/edge_ai/model.onnx"
for v in edge_policy_data backup_data email-eml-inbox email-quarantine saas-posture-vault mongo_rs_0_data goblin-state; do
  mkdir -p "$W/up/volumes/${PROJECT}_$v/_data/sub"
  echo data >"$W/up/volumes/${PROJECT}_$v/_data/sub/file"
done
out=$(run_stack up 2>&1) || fail "first start after the upgrade failed: $out"
bad=$(walk_table up)
[[ -z $bad ]] || fail "upgrade: these paths do not have the owner their consumer needs after one start:
$bad"
bad=$(not_touched up) && [[ -z $bad ]] || fail "upgrade: $bad"
[[ $out == *"${PROJECT}_backup_data"* ]] || fail "upgrade: the start does not name the volume it took over: $out"
echo "PASS: upgrade: one start takes over certs/, certs/envoy and the prefixed named volumes (${PROJECT}_*)"

# 4. A volume that cannot be fixed is an error in the log that names it, not silence; the start
#    goes on (the rest of the appliance must come up).
new_root refuse
mkdir -p "$W/refuse/volumes/${PROJECT}_backup_data/_data"
mkdir -p "$W/refuse/volumes/${PROJECT}_email-quarantine/_data"
touch "$W/refuse/vol-badmount-${PROJECT}_email-quarantine"
out=$(run_stack refuse FAKE_CHOWN_REFUSE="${PROJECT}_backup_data" 2>&1) || fail "refused chown stopped the start: $out"
grep -q "ERROR.*${PROJECT}_backup_data" <<<"$out" || fail "a volume that cannot be given to its consumer is not named in an error: $out"
grep -q "ERROR.*${PROJECT}_email-quarantine" <<<"$out" || fail "a volume without a usable mount point is not named in an error: $out"
echo "PASS: a volume that cannot be taken over is named in an ERROR line: $(grep -m1 "ERROR.*${PROJECT}_backup_data" <<<"$out")"

# 4b. A volume Docker reports as a bind of a host folder (local driver, driver_opts o=bind) is
#     never chowned: its "Mountpoint" is that host folder, not a volume under the daemon's root.
new_root bindvol
mkdir -p "$W/bindvol/volumes/${PROJECT}_backup_data/_data" "$W/bindvol/hostdir/etc"
echo secret >"$W/bindvol/hostdir/etc/passwd"
echo "$W/bindvol/hostdir" >"$W/bindvol/vol-bind-${PROJECT}_backup_data"
out=$(run_stack bindvol 2>&1) || fail "bind volume stopped the start: $out"
[[ $(owner_of "$W/bindvol/hostdir") == 0:0 && $(owner_of "$W/bindvol/hostdir/etc/passwd") == 0:0 ]] ||
  fail "a bind volume's host folder was chowned: $(owner_of "$W/bindvol/hostdir/etc/passwd")"
grep -q "ERROR.*${PROJECT}_backup_data" <<<"$out" || fail "a bind volume is not named in an ERROR line: $out"
echo "PASS: a volume that is a bind of a host folder is not chowned: $(grep -m1 "ERROR.*${PROJECT}_backup_data" <<<"$out")"

# 4c. Links a container can plant where root's stack start sets owners or modes (certs/ is the
#     certificate manager's, uid 10004, and it may be running during the start). Never the
#     referent: a link found is one ERROR naming the path, and the start stops (fail closed).
victim_ok() { # victim_ok CASE: the host file and folder outside the tree are as they were
  local V=$W/$1/victim
  [[ $(owner_of "$V") == 0:0 && $(owner_of "$V/shadow") == 0:0 && $(mode_of "$V/shadow") == 600 &&
     $(mode_of "$V") == 700 && $(cat "$V/shadow") == "root-only" && $(ls -A "$V") == shadow ]]
}
plant_case() { # plant_case NAME WHAT LINK_REL TARGET: one good start, plant the link, start again
  local name=$1 what=$2 rel=$3 target=$4 O
  new_root "$name"; O=$W/$name/opt/amastan
  mkdir -p "$W/$name/victim"; echo root-only >"$W/$name/victim/shadow"
  chmod 600 "$W/$name/victim/shadow"; chmod 700 "$W/$name/victim"
  run_stack "$name" >/dev/null 2>&1 || fail "$what: the first start failed"
  rm -rf "${O:?}/$rel"; ln -s "$target" "$O/$rel"
  set +e; out=$(run_stack "$name" 2>&1); rc=$?; set -e
  victim_ok "$name" || fail "$what: root's start changed the link's referent: $(ls -la "$W/$name/victim")"
  ((rc != 0)) || fail "$what: the start went on over a planted link: $out"
  grep -q "ERROR.*$rel" <<<"$out" || fail "$what: no ERROR line naming certs/${rel#certs/}: $out"
  echo "PASS: $what: refused, referent untouched: $(grep -m1 "ERROR.*$rel" <<<"$out")"
}
plant_case plantbump "certs/tls-bump is a link to a host folder" certs/tls-bump "$W/plantbump/victim"
plant_case plantpub "certs/public is a link to a host folder" certs/public "$W/plantpub/victim"
plant_case plantkey "certs/server.key is a link to a host file" certs/server.key "$W/plantkey/victim/shadow"
plant_case plantca "certs/ca.key is a link to a host file" certs/ca.key "$W/plantca/victim/shadow"
# The race: the file is swapped for a link just before root changes its owner (the stand-in
# plants it at that moment). The owner change must reach the file root checked, never the link's
# referent.
new_root race; O=$W/race/opt/amastan
mkdir -p "$W/race/victim"; echo root-only >"$W/race/victim/shadow"; chmod 600 "$W/race/victim/shadow"; chmod 700 "$W/race/victim"
run_stack race >/dev/null 2>&1 || fail "race: the first start failed"
set +e; out=$(run_stack race FAKE_CHOWN_PLANT="$W/race/victim/shadow=$O/certs/envoy/server.key" 2>&1); set -e
[[ -e $O/certs/envoy/server.key.planted ]] || fail "race: the stand-in never saw root's chown of certs/envoy/server.key: $out"
victim_ok race || fail "race: root's chown followed the link planted in certs/envoy to $(ls -la "$W/race/victim")"
echo "PASS: a link swapped in just before root's chown of certs/envoy/server.key: the referent is untouched"

# 5. The HA lab deploy takes over its volumes the same way (its own compose command, project
#    swg-project), after its ownership step and before its first `up`.
lab="$REPO_ROOT/scripts/appliance/deploy-lab-appliance-ha.sh"
python3 -I - "$lab" <<'PY' || fail "the HA lab deploy does not run the named-volume step with its compose command"
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
i_dirs = text.find("\n  prep_dirs\n")
i_arr = text.find('read -r -a COMPOSE <<<"${HA_COMPOSE}"', i_dirs)
i_vol = text.find("prep_nonroot_volume_ownership", i_dirs)
i_up = text.find(" up -d", i_dirs)
sys.exit(0 if 0 < i_dirs < i_arr < i_vol < i_up else 1)
PY
echo "PASS: HA lab deploy runs the named-volume step with its own compose command"

echo "OK: stack-prepare ownership tests"
