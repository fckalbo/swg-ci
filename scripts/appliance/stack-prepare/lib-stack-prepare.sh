# shellcheck shell=bash
# Runtime files the Community stack needs before/while `compose up` — sourced by
# /usr/local/sbin/amastan-stack-up (packaging/image/files/amastan-stack-up).
#
# Production counterpart of the lab steps in scripts/appliance/deploy-lab-appliance-ha.sh
# (mongo keyfile, TLS, sidecar :8443 PEM, Envoy render, Prometheus/email tokens), but:
#   - offline and idempotent: reruns keep what exists; nothing is downloaded;
#   - only shipped files (this dir is in packaging/image/amastan-source-paths.txt);
#   - crypto runs inside preloaded product images (sidecar-a, cert-rotator), never host pip;
#   - compose project/containers come from SWG_COMPOSE_CMD (amastan-community), not lab names.
# Host needs: bash, coreutils, docker compose, python3 (stdlib only: Envoy render + JSON).
#
# Caller provides: ROOT, DOCKER, COMPOSE (array), log(), die().

# STACK_PREP_DIR (the helpers), STACK_PREP_PYTHON (their interpreter) and PREP_PRIV_BIN are
# test-gated: resolved with the other gated paths, after the gate is defined (W9-1 GATE-EXEC).
# So are the waits (STACK_PREP_WASM_TIMEOUT, STACK_PREP_POLL, STACK_PREP_ENVOY_WAIT,
# STACK_PREP_WAIT_PROGRESS) and the CA followers' state directory (W9-SEC1).
# W9-SEC1: token lifetimes and the renewal threshold are fixed; nothing set them.
STACK_PREP_CLASSIFY_DAYS=365
STACK_PREP_TOKEN_DAYS=365
STACK_PREP_RENEW_DAYS=30
readonly STACK_PREP_CLASSIFY_DAYS STACK_PREP_TOKEN_DAYS STACK_PREP_RENEW_DAYS

PREP_KEYFILE="config/mongo/keyfile"
PREP_WASM_JSON="config/generated/wasm_plugin_config.json"
PREP_ENVOY_YAML="config/generated/envoy-standard.yaml"
PREP_LISTENERS="config/dynamic/listeners.yaml"
# F-001: every guarded render carries this marker (sidecar/app/proxy_dest_guard.py GUARD_MARKER).
PREP_GUARD_MARKER="amastan-proxy-dest-guard v1"
PREP_SECRETS="monitoring/prometheus/secrets"
# W9-4 Q4: the Keycloak truststore (bound read-only into keycloak and keycloak-init) is
# PREP_KEYCLOAK_TRUSTSTORE, resolved with the other test-gated paths (W9-1e block below).
PREP_METRICS_TOKEN="$PREP_SECRETS/sidecar_metrics_bearer_token"
# The scrape token's audience (sidecar/app/jwt_tokens.py METRICS_AUDIENCE). One of any other
# audience is replaced at stack start: before the W2 proof fix it was a console token, which
# the sidecar refuses since Wave 2 (401, it is no console account) and Prometheus goes blind.
PREP_METRICS_AUD="swg-metrics"
PREP_EMAIL_TOKEN="$PREP_SECRETS/email_classify_bearer_token"

# Files a Community service bind-mounts (or reads through a mounted dir) and cannot
# start without. Checked with test -s right before each compose up.
PREP_REQUIRED_SIDECAR=(
  .env
  "$PREP_KEYFILE"
  config/jwt/private.pem
  config/jwt/public.pem
)
PREP_REQUIRED_ALL=(
  "${PREP_REQUIRED_SIDECAR[@]}"
  config/my_wasm_filter.wasm
  config/haproxy/haproxy-standard.cfg
  "$PREP_ENVOY_YAML"
  "$PREP_LISTENERS"
  certs/ca.crt
  certs/ca.key
  certs/server.crt
  certs/server.key
  certs/sidecar-8443.pem
  "$PREP_METRICS_TOKEN"
)

prep_need_python() {
  command -v "$STACK_PREP_PYTHON" >/dev/null 2>&1 || die "python3 not found on the host (needed to render Envoy config)"
}

prep_require_files() {
  local stage=$1 f
  shift
  for f in "$@"; do
    [[ -s $ROOT/$f ]] || die "$stage: required file missing or empty: /opt/amastan/$f"
  done
}

# Days until the JWT in FILE expires (FILE holds a raw token, or JSON with classify_jwt).
# Prints -1 when absent/unreadable, so callers renew; also when AUD ($2) is given and is not
# the token's audience.
prep_jwt_days_left() {
  "$STACK_PREP_PYTHON" -I - "$@" <<'PY' 2>/dev/null || echo -1
import base64, json, sys, time
try:
    raw = open(sys.argv[1], encoding="utf-8").read().strip()
    if raw.startswith("{"):
        raw = str(json.loads(raw).get("classify_jwt") or "")
    seg = raw.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    if len(sys.argv) > 2 and claims.get("aud") != sys.argv[2]:
        raise ValueError("another audience")
    print(int((int(claims["exp"]) - time.time()) // 86400))
except Exception:
    print(-1)
PY
}

prep_token_fresh() { # prep_token_fresh FILE [AUD]
  [[ -s $ROOT/$1 ]] || return 1
  local left
  left=$(prep_jwt_days_left "$ROOT/$1" ${2:+"$2"})
  ((left >= STACK_PREP_RENEW_DAYS))
}

# --- Host-only steps (no containers) -------------------------------------------------

prep_mongo_keyfile() {
  local kf="$ROOT/$PREP_KEYFILE"
  if [[ -d $kf ]]; then
    # Docker creates an empty dir when it bind-mounts a missing file.
    rmdir "$kf" 2>/dev/null || die "$PREP_KEYFILE is a non-empty directory — remove it, then retry"
    log "removed empty directory left at $PREP_KEYFILE by an earlier docker start"
  fi
  if [[ -s $kf ]]; then
    chmod 400 "$kf"
    return 0
  fi
  mkdir -p "$(dirname "$kf")"
  local tmp
  tmp=$(mktemp "$kf.XXXXXX")
  # 756 base64 chars (mongod keyFile: 6..1024 chars of the base64 set), same as
  # scripts/runtime/generate-mongo-keyfile.sh without needing openssl.
  head -c 567 /dev/urandom | base64 -w0 >"$tmp"
  chmod 400 "$tmp"
  mv -f "$tmp" "$kf"
  log "created $PREP_KEYFILE (mode 400)"
}

prep_jwt_public() {
  local priv="$ROOT/config/jwt/private.pem" pub="$ROOT/config/jwt/public.pem"
  [[ -s $priv ]] || die "missing /opt/amastan/config/jwt/private.pem — Setup Apply did not create the JWT key"
  [[ -s $pub ]] && return 0
  command -v openssl >/dev/null 2>&1 || die "missing config/jwt/public.pem and no openssl to derive it"
  openssl pkey -in "$priv" -pubout -out "$pub" 2>/dev/null || die "cannot derive config/jwt/public.pem from private.pem"
  chmod 644 "$pub"
  log "derived config/jwt/public.pem"
}

prep_dirs() {
  # Bind-mounted directories: create them ourselves so Docker does not (root-owned, 755).
  mkdir -p "$ROOT/models" "$ROOT/sidecar-cache" "$ROOT/certs/admin-ui" "$ROOT/$PREP_SECRETS" \
    "$ROOT/config/dynamic" "$ROOT/config/jwt" "$ROOT/config/goblin" "$ROOT/secrets" "$ROOT/data"
  chmod 755 "$ROOT/$PREP_SECRETS"
  # P4: secrets/ lists filenames; keep the directory owner-only (writers also use 0700).
  chmod 700 "$ROOT/secrets" 2>/dev/null || log "WARNING: could not set $ROOT/secrets to mode 0700; check its owner (CTO Wave 3 self-audit)"
  install -d -m 700 "$ROOT/config/generated"
  # W5-SSO: IdP keytab dir (2750, owner sidecar, group G). Keycloak mounts :ro with group_add G.
  local kdir="${SWG_KERBEROS_DIR:-/var/lib/amastan/kerberos}"
  local kgid="${SWG_KERBEROS_GID:-10006}"
  local side_uid=${SIDECAR_UID:-10005}
  install -d -m 2750 "$kdir" 2>/dev/null || mkdir -p "$kdir" 2>/dev/null || true
  chown "$side_uid:$kgid" "$kdir" 2>/dev/null || true
  chmod 2750 "$kdir" 2>/dev/null || true
  # W9-4: create only (an operator's CA files stay as they are); Docker would make it root 0755.
  install -d -m 0755 "$PREP_KEYCLOAK_TRUSTSTORE" 2>/dev/null \
    || log "WARNING: could not create $PREP_KEYCLOAK_TRUSTSTORE (keycloak-truststore); run: sudo install -d -m 0755 $PREP_KEYCLOAK_TRUSTSTORE"
  prep_fix_nonroot_ownership
}

# W2-K2: everything non-root sidecar (10005) / cert-rotator (10004) reads or writes must be
# owned for that uid on a fresh install and on upgrade. Named volumes are fixed via
# `docker volume inspect` (never a hard-coded /var/lib/docker path); missing volumes are a no-op.
prep_fix_nonroot_ownership() {
  local side_uid=${SIDECAR_UID:-10005} rot_uid=${CERT_ROTATOR_UID:-10004}
  # Sidecar binds (writable): dynamic listeners, HF/transformers cache home, models.
  chown -R "$side_uid:$side_uid" "$ROOT/config/dynamic" "$ROOT/sidecar-cache" "$ROOT/models" 2>/dev/null || true
  # Sidecar reads 0600 host secrets: JWT private key and Goblin hop token (same uid).
  if [[ -d $ROOT/config/jwt ]]; then
    chown -R "$side_uid:$side_uid" "$ROOT/config/jwt" 2>/dev/null || true
    [[ -f $ROOT/config/jwt/private.pem ]] && chmod 0600 "$ROOT/config/jwt/private.pem" 2>/dev/null || true
    [[ -f $ROOT/config/jwt/public.pem ]] && chmod 0644 "$ROOT/config/jwt/public.pem" 2>/dev/null || true
  fi
  if [[ -d $ROOT/config/goblin ]]; then
    chown -R "$side_uid:$side_uid" "$ROOT/config/goblin" 2>/dev/null || true
    [[ -f $ROOT/config/goblin/hop-token ]] && chmod 0600 "$ROOT/config/goblin/hop-token" 2>/dev/null || true
  fi
  # Rotator writes under certs/; Envoy (root after nft) reads certs/envoy — mode 0640 on keys.
  # `chown -R` is physical (-P): it follows no link, the one named included.
  if [[ -d $ROOT/certs ]]; then
    chown -R "$rot_uid:$rot_uid" "$ROOT/certs" 2>/dev/null || true
    # Envoy process is root after dropping NET_ADMIN; keep server.key 0640 (owner+group).
    # W2-PF3 round 3: certs/ is the certificate manager's and it may be running: a mode is set
    # only on the file itself, never through a link (safe-owner.py; a link stops the start).
    prep_safe set "$ROOT/certs" - 0640 server.key envoy/server.key || true
    prep_safe set "$ROOT/certs" - 0600 ca.key || true
  fi
  # Named volumes: prep_nonroot_volume_ownership, once the compose model renders (it needs
  # secrets/<service>.env): their real names carry the compose project prefix.
}

# W2-PF3 round 3: owners, modes and copies that root sets in a folder a container can write
# (certs/ is the certificate manager's, uid 10004, and it may be running during the start) go
# through safe-owner.py: never through a link, never on anything but a regular file or folder,
# on the opened object (no name looked up twice). A link or special file found there is an
# ERROR naming the path and the start stops (fail closed); another failure (no permission when
# the prepare step runs without root) is an ERROR line and the caller's return code.
prep_safe() {
  local rc=0 out line
  out=$("$STACK_PREP_PYTHON" -I "$STACK_PREP_DIR/safe-owner.py" "$@" 2>&1) || rc=$?
  ((rc == 0)) && return 0
  while IFS= read -r line; do [[ -n $line ]] && log "$line"; done <<<"$out"
  ((rc == 3)) && die "stopped: a link or special file where the stack start sets owners or modes (see the ERROR above); remove it, then start again"
  return "$rc"
}

# prep_safe_read BASE REL: the bytes of BASE/REL on stdout, read only if it is a regular file
# reached without a link (same rules and return codes as prep_safe).
prep_safe_read() {
  local rc=0 errf line
  errf=$(mktemp "${TMPDIR:-/tmp}/amastan-safe-read.XXXXXX") || die "cannot create a temporary file"
  "$STACK_PREP_PYTHON" -I "$STACK_PREP_DIR/safe-owner.py" read "$1" "$2" 2>"$errf" || rc=$?
  if ((rc != 0)); then
    while IFS= read -r line; do [[ -n $line ]] && log "$line"; done <"$errf"
  fi
  rm -f "$errf"
  ((rc == 3)) && die "stopped: a link or special file where the stack start reads the CA (see the ERROR above); remove it, then start again"
  return "$rc"
}

# The owner to give, as uid:gid, when the prepare step runs as root; "-" (leave it) otherwise.
prep_root_owner() {
  if [[ $(id -u) -eq 0 ]]; then printf '%s' "$1"; else printf -- '-'; fi
}

# W2-PF3: the named volumes a non-root product process writes, by their real Docker name, read
# from the compose model of this start: compose itself resolves the project prefix (`-p` of the
# compose command: amastan-community on Lite and Community, swg-project on the HA lab) and any
# `name:`. A process is ours when its service sets `user:` to the sidecar or rotator uid, or runs
# the sidecar / rotator image without a `user:` line (the image's USER applies: the Community
# mail and SaaS-posture workers). Keycloak's database volume is not ours: the Postgres image's
# entrypoint gives PGDATA to its own user at every container start, and changing its owner here
# while the database runs cuts Postgres off its own files (W5F-PG).
# One line per volume: "<real name> <uid> <service>:<target>", or "CONFLICT <real name> <text>"
# when two of our processes with different uids write the same volume.
prep_nonroot_volumes() {
  local json
  json=$(prep_compose_model "the named-volume ownership step") || return 1
  "$STACK_PREP_PYTHON" -I -c '
import json, sys
side, rot = sys.argv[1], sys.argv[2]
model = json.loads(sys.stdin.read())
project = str(model.get("name") or "")
volumes = model.get("volumes") or {}
def uid_of(svc):
    user = str(svc.get("user") or "").split(":")[0].strip()
    if user:
        return user
    image = str(svc.get("image") or "")
    dockerfile = "" if image else str((svc.get("build") or {}).get("dockerfile") or "")
    if image.startswith("amastan/sidecar:") or dockerfile == "sidecar/Dockerfile":
        return side
    if image.startswith("amastan/cert-rotator:") or dockerfile == "Dockerfile.cert-rotator":
        return rot
    return ""
want = {}
for name, svc in sorted((model.get("services") or {}).items()):
    for v in svc.get("volumes") or []:
        key = v.get("source")
        if v.get("type") != "volume" or v.get("read_only") or not key:
            continue
        uid = uid_of(svc)
        if uid not in (side, rot):
            continue
        real = str((volumes.get(key) or {}).get("name") or (project + "_" + key if project else key))
        where = name + ":" + str(v.get("target"))
        if real in want and want[real][0] != uid:
            print("CONFLICT %s uid %s (%s) and uid %s (%s)" % (real, want[real][0], want[real][1], uid, where))
            continue
        want.setdefault(real, (uid, where))
for real, (uid, where) in sorted(want.items()):
    print(real, uid, where)
' "${SIDECAR_UID:-10005}" "${CERT_ROTATOR_UID:-10004}" <<<"$json"
}

# Give every named volume of prep_nonroot_volumes to its process (upgrade: volumes made while
# the product ran as root). A volume compose has not created yet takes the image's mount-point
# ownership when compose creates it (sidecar/Dockerfile). A volume whose data folder cannot be
# found, or cannot be given, is an ERROR line that names it; the start goes on.

# W3-P: dedicated box_key volume directory must be mode 0700 (sidecar uid owns it).
prep_box_key_volume_mode() {
  local docker_bin=${DOCKER:-docker} vol real mp project
  if ! command -v "$docker_bin" >/dev/null 2>&1; then
    log "docker not on PATH; skip box_key volume mode"
    return 0
  fi
  json=$(prep_compose_model "the box_key volume mode step") || return 0
  real=$("$STACK_PREP_PYTHON" -I -c '
import json, sys
model = json.loads(sys.stdin.read())
project = str(model.get("name") or "")
vols = model.get("volumes") or {}
key = "box_key_data"
if key not in vols:
    print("")
    raise SystemExit(0)
real = str((vols.get(key) or {}).get("name") or (project + "_" + key if project else key))
print(real)
' <<<"$json")
  [[ -n $real ]] || return 0
  if ! "$docker_bin" volume inspect "$real" >/dev/null 2>&1; then
    log "box_key volume $real does not exist yet; mode 0700 comes on first create"
    return 0
  fi
  mp=$("$docker_bin" volume inspect -f '{{.Mountpoint}}' "$real" 2>/dev/null || true)
  [[ -n $mp && -d $mp ]] || return 0
  chmod 0700 "$mp" 2>/dev/null || log "WARN: could not chmod 0700 on box_key volume $real ($mp)"
  log "box_key volume $real: mode 0700"
}

prep_nonroot_volume_ownership() {
  local out real uid where rc=0
  out=$(prep_nonroot_volumes) || exit 1
  while read -r real uid where; do
    [[ -n $real ]] || continue
    if [[ $real == CONFLICT ]]; then
      log "ERROR: named volume $uid is written by two processes with different uids ($where): left as it is"
      rc=1
      continue
    fi
    prep_named_volume_ownership "$real" "$uid" "$where" || rc=1
  done <<<"$out"
  return "$rc"
}

# Resolve a named volume's data directory with `docker volume inspect` and chown it.
# When the volume does not exist yet, do nothing (fresh volume inherits image mount-point ownership).
prep_named_volume_ownership() {
  local vol=$1 uid=$2 where=${3:-} mp err docker_bin=${DOCKER:-docker}
  if ! command -v "$docker_bin" >/dev/null 2>&1; then
    log "docker not on PATH; skip named volume ownership for $vol"
    return 0
  fi
  if ! "$docker_bin" volume inspect "$vol" >/dev/null 2>&1; then
    log "named volume $vol${where:+ ($where)} does not exist yet; ownership comes from the image mount point on first create"
    return 0
  fi
  # W2-PF3 round 3: only a plain volume of the local driver, whose data folder is Docker's own
  # (<DockerRootDir>/volumes/<name>/_data), is chowned. A volume with driver options (a bind of a
  # host folder: driver_opts o=bind, device=/etc) reports that host folder as its Mountpoint.
  local info driver opts root real want
  info=$("$docker_bin" volume inspect -f '{{.Driver}}|{{json .Options}}|{{.Mountpoint}}' "$vol" 2>/dev/null || true)
  IFS='|' read -r driver opts mp <<<"$info"
  if [[ $driver != local || ! ( -z $opts || $opts == null || $opts == '{}' ) ]]; then
    log "ERROR: named volume $vol${where:+ ($where)}: driver ${driver:-unknown} with options ${opts:-none}, not a plain local volume (a bind of a host folder?); its owner is not changed"
    return 1
  fi
  if [[ -z $mp || ! -d $mp ]]; then
    log "ERROR: named volume $vol${where:+ ($where)}: no usable data folder from docker volume inspect (${mp:-none}); left as it is, uid $uid may not be able to write it"
    return 1
  fi
  root=$("$docker_bin" info -f '{{.DockerRootDir}}' 2>/dev/null || true)
  real=$(realpath -e -- "$mp" 2>/dev/null || true)
  want=$( [[ -n $root ]] && realpath -e -- "$root/volumes/$vol/_data" 2>/dev/null || true)
  if [[ -z $real || -z $want || $real != "$want" ]]; then
    log "ERROR: named volume $vol${where:+ ($where)}: its data folder ($mp) is not Docker's own folder for it (${root:-unknown Docker root}/volumes/$vol/_data); its owner is not changed"
    return 1
  fi
  mp=$real
  # Physical (-P, the default of -R): no link inside the volume is followed.
  if ! err=$(chown -R "$uid:$uid" "$mp" 2>&1); then
    log "ERROR: named volume $vol${where:+ ($where)} could not be given to uid $uid: $(printf '%s\n' "$err" | tail -n1)"
    return 1
  fi
  log "named volume $vol${where:+ ($where)}: owned by uid $uid"
}

# ai-lite (service "triton" in the lite layout) mounts ONNX weights the image does not
# ship. Without them it runs but answers 503 (not ready); nothing depends_on it, so
# compose up does not wait on it. Warn loudly instead of failing Setup.
prep_ai_lite_weights() {
  local w=${AI_LITE_WEIGHTS_HOST:-./var/ai-lite-weights} f missing=()
  [[ $w == /* ]] || w="$ROOT/${w#./}"
  mkdir -p "$w"
  for f in edge_ai/model.onnx edge_ai/tokenizer heavy_ai/model.onnx heavy_ai/tokenizer; do
    [[ -e $w/$f ]] || missing+=("$f")
  done
  if ((${#missing[@]})); then
    log "WARN: ai-lite weights missing under $w (${missing[*]}): AI classification (edge_ai/heavy_ai) stays not-ready; the rest of the stack starts"
  fi
}

# The compose model of this start as JSON, for the steps that read it. Every caller runs after
# prep_write_service_secrets, so the model renders on a healthy box; when it does not, that is
# an error with compose's own message (`compose up` would fail on the same render a moment
# later). It used to be read as "no model, nothing to check". Prints the model; on failure
# prints the reason on stderr and returns 1 (callers: `json=$(prep_compose_model what) || exit 1`).
prep_compose_model() {
  local what=${1:-a prepare step} out errf rc=0
  errf=$(mktemp "${TMPDIR:-/tmp}/amastan-compose-config.XXXXXX") || { log "cannot create a temporary file"; return 1; }
  out=$("${COMPOSE[@]}" config --format json 2>"$errf") || rc=$?
  if ((rc)); then
    log "docker compose config failed (exit $rc) for $what:"
    tail -n 5 "$errf" | while IFS= read -r line; do log "  $line"; done
    rm -f "$errf"
    return 1
  fi
  rm -f "$errf"
  printf '%s' "$out"
}

# Warn about any other bind source under /opt/amastan that does not exist: Docker would
# silently create an empty directory there.
prep_warn_missing_bind_sources() {
  local json
  json=$(prep_compose_model "the bind-source check") || exit 1
  "$STACK_PREP_PYTHON" -I -c '
import json, os, sys
root = os.path.realpath(sys.argv[1])
try:
    doc = json.loads(sys.stdin.read())
except ValueError:
    sys.exit(0)
seen = set()
for name, svc in sorted((doc.get("services") or {}).items()):
    for v in svc.get("volumes") or []:
        src = v.get("source") or ""
        if v.get("type") != "bind" or not src.startswith(root + "/") or os.path.exists(src):
            continue
        rel = os.path.relpath(src, root)
        if rel not in seen:
            seen.add(rel)
            print(f"WARN: bind source missing, Docker will create an empty dir: /opt/amastan/{rel} (service {name})")
' "$ROOT" <<<"$json" | while IFS= read -r line; do log "$line"; done
}

# --- TLS (cert-rotator image, one-off container) -------------------------------------

# W6R-CERT round 2 (CTO ruling): nothing renews certs/sidecar-8443.pem while the stack runs, and
# its alerts (monitoring/prometheus/alert-rules-w6r-cert.yml) tell the operator to restart the
# appliance. So a stack start re-issues it as soon as its warning can fire: less than 30 % of its
# lifetime (notAfter - notBefore) left, never later than the warning's floor (6.979 days =
# 603000 s, which also covers the last day). Prints the seconds for `openssl x509 -checkend`;
# dates it cannot read give the floor.
PREP_8443_RENEW_FLOOR_S=603000
prep_8443_renew_seconds() {
  local nb na b="" a="" share=0
  nb=$(openssl x509 -in "$1" -noout -startdate 2>/dev/null) || nb=""
  na=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null) || na=""
  nb=${nb#notBefore=} na=${na#notAfter=}
  # `date -d ""` is today's midnight: only a date that is there is read.
  [[ -n $nb ]] && b=$(date -u -d "$nb" +%s 2>/dev/null) || b=""
  [[ -n $na ]] && a=$(date -u -d "$na" +%s 2>/dev/null) || a=""
  if [[ $b =~ ^[0-9]+$ && $a =~ ^[0-9]+$ ]] && ((a > b)); then
    share=$(((a - b) * 3 / 10))
  fi
  if ((share > PREP_8443_RENEW_FLOOR_S)); then
    printf '%s' "$share"
  else
    printf '%s' "$PREP_8443_RENEW_FLOOR_S"
  fi
}

prep_tls() {
  local c="$ROOT/certs" reissue=() chk renew_s
  if [[ -s $c/sidecar-8443.pem && -s $c/ca.crt ]] && command -v openssl >/dev/null 2>&1; then
    # Re-issue :8443 once its expiry warning can fire (prep_8443_renew_seconds), and (W2-PF11)
    # when it does not verify against the live CA: a CA activation re-issues it, but a box that
    # missed that (an older release, a failed step) would keep serving a leaf its enrolled PCs no
    # longer accept. The same CA signs it, so enrolled PCs (which trust the appliance CA, not the
    # leaf) keep connecting. Read without following a link (certs/ is the certificate manager's).
    chk=$(mktemp -d "${TMPDIR:-/tmp}/amastan-8443.XXXXXX") || die "cannot create a temporary folder"
    if prep_safe_read "$c" sidecar-8443.pem >"$chk/leaf.pem" && prep_safe_read "$c" ca.crt >"$chk/ca.crt"; then
      renew_s=$(prep_8443_renew_seconds "$chk/leaf.pem")
      if ! openssl x509 -in "$chk/leaf.pem" -noout -checkend "$renew_s" >/dev/null 2>&1 ||
        ! openssl verify -CAfile "$chk/ca.crt" "$chk/leaf.pem" >/dev/null 2>&1; then
        reissue=(--reissue-8443)
      fi
    fi
    rm -rf "$chk"
  fi
  if [[ -s $c/ca.crt && -s $c/ca.key && -s $c/server.crt && -s $c/server.key && -s $c/sidecar-8443.pem && ${#reissue[@]} -eq 0 ]]; then
    return 0
  fi
  [[ -n ${SWG_DATA_IP:-} ]] || die "SWG_DATA_IP unset — cannot issue the HAProxy :8443 certificate"
  log "issuing appliance TLS material in certs/ (cert-rotator image, offline)"
  local out
  out=$("${COMPOSE[@]}" run --rm --no-deps -T --pull never --entrypoint python3 cert-rotator \
    /scripts/appliance/stack-prepare/tls-bootstrap.py --certs-dir /certs \
    --data-ip "$SWG_DATA_IP" --mgmt-ip "${SWG_MGMT_IP:-}" "${reissue[@]}" 2>&1) ||
    die "TLS bootstrap failed: $(printf '%s\n' "$out" | grep -v '^\s*$' | tail -n1)"
  printf '%s\n' "$out" | grep '^created' | while IFS= read -r line; do log "$line"; done
}

# HTTPS inspection: the TLS bump (uid 10003, compose/community/appliance-services.yml)
# uses certs/tls-bump/ — on new installs an Amastan Interception CA distinct from the
# appliance/control-plane CA (Wave 2 Q9 / W4-CA). The folder must exist BEFORE tls-bootstrap
# so first boot can mint that pair (amastan_stack_prepare calls this once before prep_tls and
# again after, to apply owner/mode to the minted files).
# W2-PF3 round 2: a CA activation from the console may write here too (certmgmt/ca_lifecycle.py,
# the certificate manager, uid 10004), so the folder is the manager's with the bump's group and
# set-group-id (2750); the key is 0440 (manager + bump group; no other uid).
# W2-PF3 round 3 / W4-CA round 5–7: never replace an existing tls-bump pair (split or legacy).
# Fresh install: empty bump before tls-bootstrap mints Interception CA in the same boot as the
# appliance CA. Upgrade with existing appliance CA + empty bump: restore the legacy shared
# copy (pre-W4 prep_safe behaviour) — silent-minting a new Interception CA would break
# enrolled PCs that still trust the shared root. Lone bump files: leave for tls-bootstrap
# to refuse (do not overwrite).
TLS_BUMP_UID=${TLS_BUMP_UID:-10003}
prep_tls_bump_ca() {
  local c="$ROOT/certs" rot_uid=${CERT_ROTATOR_UID:-10004} own
  own=$(prep_root_owner "$rot_uid:$TLS_BUMP_UID")
  # Owner before mode (a chown may clear the set-group-id bit). Create even when the appliance
  # CA is not minted yet (this runs before prep_tls on first boot).
  prep_safe dir "$c" tls-bump "$own" 2750 || die "cannot set up certs/tls-bump for the TLS bump"
  if [[ -s $c/tls-bump/ca.crt && -s $c/tls-bump/ca.key ]]; then
    # Existing pair (split or legacy shared): owner/mode only — never replace content.
    prep_safe set "$c" "$own" 0440 tls-bump/ca.key || die "cannot set owner/mode on certs/tls-bump/ca.key"
    prep_safe set "$c" "$own" 0444 tls-bump/ca.crt || die "cannot set owner/mode on certs/tls-bump/ca.crt"
    return 0
  fi
  # Lone file: do not restore over it — tls-bootstrap refuses when it runs.
  if [[ -s $c/tls-bump/ca.crt || -s $c/tls-bump/ca.key ]]; then
    return 0
  fi
  # Truly empty bump.
  if [[ -s $c/ca.crt && -s $c/ca.key ]]; then
    # Existing appliance CA: restore the shared copy (legacy), same owners/modes as pre-W4.
    prep_safe copy "$c" ca.key tls-bump ca.key "$own" 0440 || die "cannot restore the CA key for the TLS bump"
    prep_safe copy "$c" ca.crt tls-bump ca.crt "$own" 0444 || die "cannot restore the CA certificate for the TLS bump"
    log "Interception CA missing — restored the shared appliance CA (legacy); split through the CA transition"
    return 0
  fi
  # Fresh install: appliance CA not minted yet — leave empty for tls-bootstrap to mint
  # Amastan Interception CA in the same boot.
  return 0
}

# Envoy sees only public TLS files (F-059). Docker creates a directory at the bind-mount
# source when the path is missing — refuse that before compose up.
prep_envoy_certs() {
  [[ -n ${ROOT:-} ]] || die "ROOT unset; cannot prepare Envoy TLS files"
  local c="$ROOT/certs" d="$ROOT/certs/envoy" f p
  [[ -n $c && -n $d ]] || die "internal: empty certificate path"
  case "$d" in */certs/envoy) ;; *) die "internal: envoy path must end in /certs/envoy";; esac
  if [[ -L $d ]]; then
    die "certs/envoy is a symlink; remove it and use a real directory"
  fi
  if [[ -e $d && ! -d $d ]]; then
    die "certs/envoy exists but is not a directory"
  fi
  if [[ -d $c ]]; then
    [[ $d == "$c/envoy" ]] || die "certs/envoy must sit directly under certs/"
  fi
  for f in ca.crt server.crt server.key; do
    p="$c/$f"
    if [[ -d $p ]]; then
      die "certs/$f is a directory (usually a missing bind-mount source) — remove it, then retry amastan-stack-up"
    fi
    [[ -f $p && -s $p ]] || die "Envoy TLS file missing or empty: certs/$f (amastan-stack-up must run tls-bootstrap first)"
  done
  if [[ -d $d ]]; then
    p=$(stat -c '%a' "$d" 2>/dev/null) || p=""
  else
    p=""
  fi
  if [[ -n $p && ${#p} -ge 3 ]]; then
    local gw ow
    gw=${p:1:1}
    ow=${p:2:1}
    if [[ $gw =~ [2367] || $ow =~ [2367] ]]; then
      die "certs/envoy is group- or world-writable (mode $p); fix permissions before amastan-stack-up"
    fi
  fi
  prep_need_python
  local scripts_runtime
  scripts_runtime="$(cd "$STACK_PREP_DIR/../../runtime" && pwd)"
  "$STACK_PREP_PYTHON" -I -c "
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location(
    'certmgmt_envoy_public', '$scripts_runtime/certmgmt/envoy_public.py',
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
import sys
try:
    mod.prepare_envoy_directory(Path('$c'))
except Exception as e:
    print(f'ERROR: {e}', file=sys.stderr)
    sys.exit(3)
" || die "prep_envoy_certs failed (see the ERROR above)"
  # SDS description is static under config/ (mounted read-only at /etc/envoy/sds/leaf.yaml).
  # Never write leaf-sds.yaml into certs/envoy — that directory keeps exactly three files.
  # server.key must stay 0640 (group/owner read; never world).
  # W2-PF3: the certificate manager (uid 10004) writes this folder at every leaf rotation, the
  # automatic renewal included. The folder is created, and its files are written new, here:
  # after prep_fix_nonroot_ownership, so they are given to it here, on the first start too.
  # Round 3: through safe-owner.py (the manager may be running: never through a link).
  local own rc=0
  own=$(prep_root_owner "${CERT_ROTATOR_UID:-10004}:${CERT_ROTATOR_UID:-10004}")
  prep_safe set "$c" - 0640 server.key || rc=$?
  prep_safe set "$c" "$own" - envoy envoy/ca.crt envoy/server.crt || rc=$?
  prep_safe set "$c" "$own" 0640 envoy/server.key || rc=$?
  ((rc == 0)) || log "ERROR: certs/envoy could not be given to the certificate manager (uid ${CERT_ROTATOR_UID:-10004}); leaf rotation fails with Permission denied until it is"
}

# Public certificates for the sidecar (CA download in the Admin UI, CA fingerprint sent
# to Windows agents, self-test ST-10, the live interception CA handed to enrolled PCs from
# tls-bump/ca.crt). Certificates only: each source must hold PEM certificates and nothing else
# (copy-certs, the rule the certificate manager applies too), so no private key is mounted.
# W2-PF3 round 3: in certs/ (the manager's), so through safe-owner.py, never through a link.
# W2-PF11: the certificate manager refreshes this copy when a CA is activated (the sidecar hands
# it to agents and puts it in the Windows bundle), so it is the manager's from the first start.
prep_public_certs() {
  local c="$ROOT/certs" own
  own=$(prep_root_owner "${CERT_ROTATOR_UID:-10004}:${CERT_ROTATOR_UID:-10004}")
  prep_safe dir "$c" public "$own" 0755 || die "cannot set up certs/public"
  prep_safe copy-certs "$c" ca.crt public ca.crt "$own" 0444 || die "cannot copy the CA certificate to certs/public"
  prep_safe copy-certs "$c" server.crt public server.crt "$own" 0444 || die "cannot copy the server certificate to certs/public"
  # W5 WIN11 sitting: the sidecar hands the live interception (TLS bump) CA to enrolled PCs from
  # /certs/tls-bump/ca.crt, and its /certs is this copy. The certificate only: tls-bump/ca.key is
  # never copied. The certificate manager refreshes it on CA activation and rollback. With no live
  # interception CA, an old copy is removed so PCs are never handed a root this box no longer uses.
  if [[ -s $c/tls-bump/ca.crt ]]; then
    prep_safe dir "$c" public/tls-bump "$own" 0755 || die "cannot set up certs/public/tls-bump"
    prep_safe copy-certs "$c" tls-bump/ca.crt public/tls-bump ca.crt "$own" 0444 \
      || die "cannot copy the interception CA certificate to certs/public"
  else
    prep_safe remove "$c" public/tls-bump ca.crt \
      || die "cannot remove the old interception CA certificate from certs/public"
  fi
}

# Goblin's :4443 certificate signed by the appliance CA (gap D2). Setup renders it
# self-signed (render-appliance-env.sh, before this CA exists), so browsers refused the
# remote-browser page; clients already trust the appliance CA for HTTPS inspection.
# Keeps Goblin's key and its names; idempotent; also makes the CA the trust anchor the
# sidecar pins (hop-ca.crt) and goblin-control verifies against (ca.crt).
GOBLIN_PROD_DIR=${GOBLIN_PROD_DIR:-/etc/amastan/goblin}
prep_goblin_tls() {
  local g=$GOBLIN_PROD_DIR c="$ROOT/certs" san tmp ca
  [[ -s $g/tls.crt && -s $g/tls.key ]] || return 0
  [[ -s $c/ca.crt && -s $c/ca.key ]] || die "appliance CA missing in certs/ (TLS bootstrap)"
  # W2-PF3 round 3: certs/ is the certificate manager's (it may be running): the CA is read from
  # it only as regular files, never through a link (a link to a host file would be copied into
  # /etc/amastan/goblin, world-readable), into a folder of root's for the steps below.
  ca=$(mktemp -d "$ROOT/.goblin-ca.XXXXXX")
  if ! { prep_safe_read "$c" ca.crt >"$ca/ca.crt" && prep_safe_read "$c" ca.key >"$ca/ca.key"; }; then
    rm -rf "$ca"
    die "cannot read the appliance CA in certs/ for the Goblin certificate"
  fi
  if ! openssl verify -CAfile "$ca/ca.crt" "$g/tls.crt" >/dev/null 2>&1; then
    san=$(openssl x509 -in "$g/tls.crt" -noout -ext subjectAltName 2>/dev/null | tail -n 1 |
      sed 's/IP Address:/IP:/g; s/[[:space:]]//g')
    [[ -n $san ]] || { rm -rf "$ca"; die "Goblin certificate has no subjectAltName: $g/tls.crt"; }
    tmp=$(mktemp -d "$ROOT/.goblin-tls.XXXXXX")
    printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$san" >"$tmp/ext"
    openssl req -new -key "$g/tls.key" -subj /CN=goblin-hop -out "$tmp/csr" 2>/dev/null &&
      openssl x509 -req -in "$tmp/csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -days 825 -sha256 -extfile "$tmp/ext" -out "$tmp/tls.crt" 2>/dev/null ||
      { rm -rf "$tmp" "$ca"; die "cannot sign the Goblin certificate with the appliance CA"; }
    install -m 0644 "$tmp/tls.crt" "$g/tls.crt"
    rm -rf "$tmp"
    log "Goblin :4443 certificate issued by the appliance CA ($san)"
  fi
  install -m 0644 "$ca/ca.crt" "$g/ca.crt"
  install -m 0644 "$ca/ca.crt" "$g/hop-ca.crt"
  if [[ -d $ROOT/config/goblin ]]; then
    install -m 0644 "$ca/ca.crt" "$ROOT/config/goblin/hop-ca.crt"
  fi
  rm -rf "$ca"
}

# proof36 (grok fx36 P2): Setup writes the pack's container memory limits (SWG_*_MEM_LIMIT) into
# the stack .env, and an existing value used to win over a later apply, so a box that first got
# sidecar 1536m kept it through every update and its workers were OOM-killed. Every start puts the
# limits of the SKU file Setup applies for the pack (stackenv.SKUEnvRel: lite ->
# community-lite.env, community -> community.env) into the stack .env: a different value is
# replaced, a missing key is added, a repeated key is dropped. Only the free packs on the lite
# layout; anything else (HA lab, other packs) is left alone. Every other line, the owner and the
# mode are kept (temp + rename). A limit that is not <digits>[kmg] stops the start.
prep_sku_mem_limits() {
  local envf=$ROOT/.env pack layout sku tmp
  [[ -s $envf ]] || return 0
  pack=$(sed -n 's/^SWG_PACK=//p' "$envf" | tail -n 1 | tr -d "\"'[:space:]")
  layout=$(sed -n 's/^SWG_LAYOUT=//p' "$envf" | tail -n 1 | tr -d "\"'[:space:]")
  [[ $layout == lite ]] || return 0
  case $pack in
    lite) sku=$ROOT/config/sku/community-lite.env ;;
    community) sku=$ROOT/config/sku/community.env ;;
    *) return 0 ;;
  esac
  [[ -f $sku ]] || die "missing $sku (the SKU file of pack $pack)"
  if grep -E '^[[:space:]]*SWG_[A-Z0-9_]+_MEM_LIMIT[[:space:]]*=' "$sku" |
    grep -qvE '^SWG_[A-Z0-9_]+_MEM_LIMIT=[0-9]+[kmgKMG]?$'; then
    die "$sku has a memory limit that is not <digits>[kmg]"
  fi
  tmp=$(mktemp "$envf.XXXXXX") || die "cannot write next to $envf"
  if ! awk -v skufile="$sku" '
      BEGIN {
        while ((getline line < skufile) > 0) {
          if (line !~ /^SWG_[A-Z0-9_]+_MEM_LIMIT=[0-9]+[kmgKMG]?$/) continue
          k = substr(line, 1, index(line, "=") - 1)
          if (!(k in want)) order[++n] = k
          want[k] = substr(line, index(line, "=") + 1)
        }
        close(skufile)
      }
      {
        k = $0; sub(/=.*/, "", k)
        if (index($0, "=") && (k in want)) {
          if (!(k in done)) { print k "=" want[k]; done[k] = 1 }
          next
        }
        print
      }
      END { for (i = 1; i <= n; i++) if (!(order[i] in done)) print order[i] "=" want[order[i]] }
    ' "$envf" >"$tmp"; then
    rm -f "$tmp"
    die "cannot read $envf or $sku"
  fi
  if cmp -s "$tmp" "$envf"; then
    rm -f "$tmp"
    return 0
  fi
  if ! { chmod --reference="$envf" "$tmp" && chown --reference="$envf" "$tmp" && mv -f "$tmp" "$envf"; }; then
    rm -f "$tmp"
    die "cannot update the memory limits in $envf"
  fi
  log "memory limits of pack $pack applied to the stack .env from ${sku#"$ROOT"/}"
}

# W2-L + W3-P F-162: the gateway reserve Goblin takes off the RAM before it admits a
# remote-browser session counts Keycloak and its database when SSO is on
# (config/packs/gateway-reserve.json has both numbers). Setup wrote the numbers once
# (render-appliance-env.sh), and the switch can change afterwards (runtime-set
# SWG_SSO_ENABLED). Every start puts the reserve of the current switch and recomputes
# GOBLIN_MAX_SESSIONS from host RAM + that reserve (same arithmetic as render-appliance-env.sh),
# never above the licence cap. Owner and mode of appliance.env are preserved (temp + rename).
prep_goblin_gateway_reserve() {
  local envf=$GOBLIN_PROD_DIR/appliance.env cur want pack state tmp src
  local cur_sess want_sess mem_mib licence_cap
  [[ -s $envf ]] || return 0
  cur=$(sed -n 's/^GOBLIN_GATEWAY_RESERVE_MIB=//p' "$envf" | tail -n 1)
  [[ -n $cur ]] || return 0
  cur_sess=$(sed -n 's/^GOBLIN_MAX_SESSIONS=//p' "$envf" | tail -n 1)
  if ! declare -F amastan_sso_enabled_resolve >/dev/null; then
    # PREP_SSO_LIB: test-gated, resolved when the library was sourced (ruling W9-1 GATE-BEFORE-SOURCE).
    [[ -f $PREP_SSO_LIB ]] || die "missing $PREP_SSO_LIB"
    # shellcheck source=/opt/amastan/scripts/appliance/lib-sso-enabled.sh
    source "$PREP_SSO_LIB"
  fi
  amastan_sso_enabled_resolve "$ROOT/.env"
  state=$(amastan_sso_enabled_reserve_state)
  # The pack, as render-appliance-env.sh finds it: the active SKU file, else the stack .env
  # (Setup writes the SKU of the chosen pack there), else Lite.
  pack=""
  for src in "$ROOT/config/sku/active.env" "$ROOT/.env"; do
    [[ -z $pack && -f $src ]] || continue
    pack=$(sed -n 's/^SWG_PACK=//p' "$src" | tail -n 1 | tr -d "\"'[:space:]")
  done
  pack=${pack:-lite}
  prep_need_python
  want=$(env ROOT="$ROOT" "$STACK_PREP_PYTHON" -B - "$pack" "$state" <<'PY'
import os
import sys

sys.path.insert(0, os.path.join(os.environ["ROOT"], "scripts", "goblin"))
from pack_memory_budget import load_gateway_reserve_mib

print(load_gateway_reserve_mib(sys.argv[1], sso_enabled=sys.argv[2] != "off"))
PY
  ) || die "cannot read the gateway reserve of pack $pack (config/packs/gateway-reserve.json)"
  [[ $want =~ ^[0-9]+$ ]] || die "gateway reserve of pack $pack is not a number"

  mem_mib=""
  if [[ -r /proc/meminfo ]]; then
    mem_mib=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
  fi
  licence_cap=""
  for src in "$ROOT/config/sku/active.env" "$ROOT/.env" "$envf"; do
    [[ -z $licence_cap && -f $src ]] || continue
    licence_cap=$(sed -n 's/^RBI_MAX_SESSIONS=//p' "$src" | tail -n 1 | tr -d "\"'[:space:]")
    [[ -n $licence_cap ]] || licence_cap=$(sed -n 's/^GOBLIN_LICENCE_MAX_SESSIONS=//p' "$src" | tail -n 1 | tr -d "\"'[:space:]")
    [[ -n $licence_cap ]] || licence_cap=$(sed -n 's/^SWG_MAX_USERS=//p' "$src" | tail -n 1 | tr -d "\"'[:space:]")
  done
  want_sess=$(env ROOT="$ROOT" "$STACK_PREP_PYTHON" -B - "${mem_mib}" "${licence_cap}" "$want" <<'PY'
import os
import sys

sys.path.insert(0, os.path.join(os.environ["ROOT"], "scripts", "goblin"))
from max_sessions import render_appliance_max_sessions

mem_s, lic_s, gw_s = sys.argv[1], sys.argv[2], sys.argv[3]
mem = int(mem_s) if mem_s.strip() else None
lic = int(lic_s) if lic_s.strip() else None
gw = int(gw_s) if gw_s.strip() else None
print(
    render_appliance_max_sessions(
        licence_cap=lic,
        mem_total_mib=mem,
        gateway_reserve_mib=gw,
    )
)
PY
  ) || die "cannot recompute GOBLIN_MAX_SESSIONS"
  [[ $want_sess =~ ^[0-9]+$ ]] || die "GOBLIN_MAX_SESSIONS is not a number"

  if [[ $want == "$cur" && $want_sess == "${cur_sess:-}" ]]; then
    return 0
  fi
  tmp=$(mktemp "$envf.XXXXXX") || die "cannot write next to $envf"
  if ! { chmod --reference="$envf" "$tmp" && chown --reference="$envf" "$tmp" &&
    sed -e "s/^GOBLIN_GATEWAY_RESERVE_MIB=.*/GOBLIN_GATEWAY_RESERVE_MIB=$want/" \
        -e "s/^GOBLIN_MAX_SESSIONS=.*/GOBLIN_MAX_SESSIONS=$want_sess/" \
        "$envf" >"$tmp" &&
    mv -f "$tmp" "$envf"; }; then
    rm -f "$tmp"
    die "cannot update Goblin reserve/sessions in $envf"
  fi
  log "Goblin gateway reserve $cur -> $want MiB (pack $pack, SSO $state); max sessions ${cur_sess:-?} -> $want_sess"
}

# --- Stage 1: sidecar-a policy snapshot -> Envoy render, tokens -----------------------

# ai_guard as this start will have it: the Community pack and an "ai-guard" service in the compose
# model. The model lists only the active profiles and overlays, so it is the one source for both
# the overlay and this render (the overlay is chosen from the resolved module set, not from
# SWG_MODULES_ENABLED, which is empty unless the operator named modules). The pack comes from
# sidecar-a's SWG_PACK in the same model. Sets PREP_AI_GUARD_WANTED once: true, false, or
# unknown (no model).
prep_ai_guard_state() {
  [[ -n ${PREP_AI_GUARD_WANTED:-} ]] && return 0
  local json
  json=$(prep_compose_model "the ai_guard state") || exit 1
  PREP_AI_GUARD_WANTED=$("$STACK_PREP_PYTHON" -I -c '
import json, sys
try:
    model = json.loads(sys.stdin.read())
except ValueError:
    print("unknown")
    raise SystemExit(0)
services = model.get("services") or {}
env = (services.get("sidecar-a") or {}).get("environment") or {}
if isinstance(env, list):
    env = dict(e.split("=", 1) if "=" in e else (e, "") for e in env)
pack = str(env.get("SWG_PACK") or "").strip().lower()
print("true" if pack == "community" and "ai-guard" in services else "false")
' <<<"$json" 2>/dev/null) || PREP_AI_GUARD_WANTED=unknown
  [[ $PREP_AI_GUARD_WANTED == true || $PREP_AI_GUARD_WANTED == false ]] || PREP_AI_GUARD_WANTED=unknown
}

# First 16 hex of sha256(AI_DRILL_KEY) from the stack .env, or "none" (absent or not 64 hex, the
# same rule the sidecar helper applies). Only the digest is ever printed or logged, never the key.
prep_wanted_drill_digest() {
  "$STACK_PREP_PYTHON" -I - "$ROOT/.env" <<'PY' 2>/dev/null || echo none
import hashlib, re, sys
key = ""
try:
    for line in open(sys.argv[1], encoding="utf-8"):
        if line.startswith("AI_DRILL_KEY="):
            key = line.split("=", 1)[1].strip().strip("'\"")
except OSError:
    pass
print(hashlib.sha256(key.encode()).hexdigest()[:16] if re.fullmatch(r"[0-9a-fA-F]{64}", key) else "none")
PY
}

# The same digest of ai_guard.drill_key in the rendered plugin config: the rendered config is
# where R47 keeps the state it compares, so the digest is read from there ("none" = no key).
prep_rendered_drill_digest() {
  "$STACK_PREP_PYTHON" -I - "$ROOT/$PREP_WASM_JSON" <<'PY' 2>/dev/null || echo none
import hashlib, json, sys
try:
    guard = json.load(open(sys.argv[1], encoding="utf-8")).get("ai_guard")
    key = guard.get("drill_key") if isinstance(guard, dict) else None
except Exception:
    key = None
print(hashlib.sha256(key.encode()).hexdigest()[:16] if isinstance(key, str) and key else "none")
PY
}

# ai_guard.enabled in the rendered plugin config: true or false (key absent = false).
prep_rendered_ai_guard() {
  "$STACK_PREP_PYTHON" -I - "$ROOT/$PREP_WASM_JSON" <<'PY' 2>/dev/null || echo unknown
import json, sys
try:
    guard = json.load(open(sys.argv[1], encoding="utf-8")).get("ai_guard")
except Exception:
    print("unknown")
    raise SystemExit(0)
print("true" if isinstance(guard, dict) and guard.get("enabled") is True else "false")
PY
}

# The Envoy renderer with the plane addresses of this start (runtime.env is sourced, not exported;
# .env holds them too on a Setup box). Exit 3 = a proxy guard error (no or refused resolver).
prep_render_env() {
  SWG_MGMT_IP=${SWG_MGMT_IP:-} SWG_DATA_IP=${SWG_DATA_IP:-} \
    "$STACK_PREP_PYTHON" "$ROOT/scripts/runtime/render-envoy-configs.py" --root "$ROOT" "$@"
}

prep_guard_say() {
  [[ -n ${PREP_GUARD_SAID:-} ]] && return 0
  PREP_GUARD_SAID=1
  log "$1"
}

# The guard stamps in FILE: every distinct "amastan-proxy-dest-guard v1 sha256=<digest>" (one line).
prep_guard_stamps() {
  grep -o "$PREP_GUARD_MARKER sha256=[0-9a-f]*" "$1" 2>/dev/null | sort -u | paste -sd' '
}

# The stamp of config/dynamic/proxy-dns.json (what this start's guard is), empty when it is missing.
prep_guard_want() {
  local d
  d=$(prep_render_env --guard-digest 2>/dev/null) || return 0
  printf '%s sha256=%s' "$PREP_GUARD_MARKER" "$d"
}

# F-001 (A4): an upgraded box must not keep a config rendered before the proxy guard (Docker DNS,
# no deny rules) or with another resolver list / appliance address than this start has.
prep_envoy_guard_current() {
  local f=$ROOT/$PREP_ENVOY_YAML why
  if grep -Fq '127.0.0.11' "$f"; then
    prep_guard_say "the rendered Envoy config uses Docker DNS (127.0.0.11): re-rendering Envoy"
    return 1
  fi
  if ! grep -Fq "$PREP_GUARD_MARKER" "$f"; then
    prep_guard_say "the rendered Envoy config has no proxy destination guard: re-rendering Envoy"
    return 1
  fi
  if ! why=$(prep_render_env --check-proxy-guard 2>&1); then
    prep_guard_say "proxy guard: $(printf '%s\n' "$why" | tail -n1): re-rendering Envoy"
    return 1
  fi
  if [[ $(prep_guard_stamps "$f") != "$(prep_guard_want)" ]]; then
    prep_guard_say "the rendered Envoy config is from another proxy guard than proxy-dns.json: re-rendering Envoy"
    return 1
  fi
}

# Stale = a listeners.yaml from before the proxy guard (Docker DNS, no guard marker) or from another
# guard than this start's proxy-dns.json (review P2-1: resolver or address change; the sidecar helper
# keeps any existing file). Call after the render, so proxy-dns.json is this start's.
prep_listeners_stale() {
  local f=$ROOT/$PREP_LISTENERS
  [[ -s $f ]] || return 1
  grep -Fq '127.0.0.11' "$f" && return 0
  [[ $(prep_guard_stamps "$f") != "$(prep_guard_want)" ]]
}

# Fresh = rendered with the current proxy guard, classify JWT not near expiry, the appeal exemption
# host of this start, and ai_guard as the module state is now (R47: Setup switching the module must
# change Envoy on this start, not 10 min later).
prep_envoy_fresh() {
  [[ -s $ROOT/$PREP_ENVOY_YAML ]] && grep -q . "$ROOT/$PREP_WASM_JSON" 2>/dev/null || return 1
  prep_envoy_guard_current || return 1
  local left rendered
  left=$(prep_jwt_days_left "$ROOT/$PREP_WASM_JSON")
  ((left >= STACK_PREP_RENEW_DAYS)) || return 1
  # The filter passes POST /appeal to the sidecar only for the host in its static config: a config
  # rendered for another appeal address (an upgrade from the loopback default, a new data address)
  # would refuse every appeal.
  if [[ -n ${PREP_APPEAL_HOST_WANTED:-} ]]; then
    rendered=$(prep_rendered_appeal_host)
    if [[ $rendered != "$PREP_APPEAL_HOST_WANTED" ]]; then
      if [[ -z ${PREP_APPEAL_HOST_SAID:-} ]]; then
        PREP_APPEAL_HOST_SAID=1
        log "the rendered Envoy config passes appeals for ${rendered:-no host}, not $PREP_APPEAL_HOST_WANTED: re-rendering Envoy"
      fi
      return 1
    fi
  fi
  prep_ai_guard_state
  rendered=$(prep_rendered_ai_guard)
  if [[ $PREP_AI_GUARD_WANTED != unknown && $rendered == "$PREP_AI_GUARD_WANTED" ]]; then
    # Guard on and rendered on: the leak-drill key must be the one in .env now (an upgraded box
    # gets its key at Setup, or the key changes), else drills run against a stale key.
    [[ $PREP_AI_GUARD_WANTED == true ]] || return 0
    [[ $(prep_wanted_drill_digest) == "$(prep_rendered_drill_digest)" ]] && return 0
    if [[ -z ${PREP_AI_GUARD_SAID:-} ]]; then
      PREP_AI_GUARD_SAID=1
      log "the AI drill key in .env differs from the rendered Envoy config: re-rendering Envoy"
    fi
    return 1
  fi
  if [[ -z ${PREP_AI_GUARD_SAID:-} ]]; then
    PREP_AI_GUARD_SAID=1
    if [[ $PREP_AI_GUARD_WANTED == unknown ]]; then
      log "cannot read the ai_guard module state from the compose model: re-rendering Envoy"
    else
      log "ai_guard is $([[ $PREP_AI_GUARD_WANTED == true ]] && echo on || echo off) but the rendered Envoy config has it $([[ $rendered == true ]] && echo on || echo off): re-rendering Envoy"
    fi
  fi
  return 1
}

prep_stage1_needed() {
  prep_envoy_fresh || return 0
  [[ -s $ROOT/$PREP_LISTENERS ]] || return 0
  prep_listeners_stale && return 0
  prep_token_fresh "$PREP_METRICS_TOKEN" "$PREP_METRICS_AUD" || return 0
  prep_token_fresh "$PREP_EMAIL_TOKEN" || return 0
  return 1
}

prep_sidecar_exec() {
  "$DOCKER" exec -i "$PREP_SIDECAR_CID" python3 - "$@" <"$STACK_PREP_DIR/sidecar-helper.py"
}

prep_write_private() {
  # stdin -> ROOT/$1 with mode $2, atomically.
  local dest="$ROOT/$1" mode=$2 tmp
  tmp=$(mktemp "$dest.XXXXXX")
  chmod "$mode" "$tmp"
  cat >"$tmp"
  mv -f "$tmp" "$dest"
}

prep_render_envoy() {
  local deadline=$((SECONDS + STACK_PREP_WASM_TIMEOUT)) last="no policy snapshot yet" errf state json next_build=0 warns line rc
  errf=$(mktemp)
  log "waiting up to ${STACK_PREP_WASM_TIMEOUT}s for the sidecar-a policy snapshot"
  while :; do
    state=$("$DOCKER" inspect -f '{{.State.Status}}' "$PREP_SIDECAR_CID" 2>/dev/null || echo gone)
    if [[ $state != running ]]; then
      rm -f "$errf"
      die "sidecar-a is $state while waiting for its policy snapshot — check: docker logs ${PREP_SIDECAR_CID:0:12}"
    fi
    if json=$(prep_sidecar_exec wasm "$STACK_PREP_CLASSIFY_DAYS" 2>"$errf"); then
      # The helper's own warnings (e.g. R51: AI catalogue unusable, guard left off) go to the log.
      warns=$(grep '^sidecar-helper: WARN: ' "$errf" || true)
      printf '%s\n' "$json" | prep_write_private "$PREP_WASM_JSON" 600
      rc=0
      prep_render_env >/dev/null 2>"$errf" || rc=$?
      if ((rc == 0)); then
        rm -f "$errf"
        if [[ -n $warns ]]; then
          while IFS= read -r line; do log "${line#sidecar-helper: }"; done <<<"$warns"
        fi
        log "rendered $PREP_ENVOY_YAML from the sidecar policy snapshot"
        return 0
      fi
      if ((rc == 3)); then
        # No or refused resolver, unknown plane address: waiting for the sidecar cannot fix it. Review
        # P2-2: stop only Envoy. The renderer left refusal configs (envoy-entrypoint.sh refuses them
        # with the reason) and removed proxy-dns.json; the rest of the stack, Admin UI included, starts.
        last=$(grep -v '^\s*$' "$errf" | tail -n1)
        rm -f "$errf"
        PREP_GUARD_REFUSED=1
        log "${last#ERROR: }: Envoy (the data-plane proxy) will not start; the rest of the appliance starts. Fix: an IPv4 DNS server in Setup or SWG_PROXY_DNS_RESOLVERS in /opt/amastan/.env, then restart amastan-stack (reason also in: docker logs <envoy-a>)"
        return 0
      fi
    fi
    [[ -s $errf ]] && last=$(grep -v '^\s*$' "$errf" | tail -n1)
    # Do not wait for the sidecar's own loop (first try at leadership, then every
    # EDGE_POLICY_SNAPSHOT_SECONDS): build it ourselves, at most every 30 s.
    if ((SECONDS >= next_build)); then
      next_build=$((SECONDS + 30))
      prep_sidecar_exec snapshot >/dev/null 2>>"$errf" || true
    fi
    if ((SECONDS >= deadline)); then
      rm -f "$errf"
      die "Envoy config not ready after ${STACK_PREP_WASM_TIMEOUT}s: ${last}"
    fi
    sleep "$STACK_PREP_POLL"
  done
}

prep_token() { # prep_token KIND FILE [AUD]
  local kind=$1 rel=$2 aud=${3:-} tok errf
  prep_token_fresh "$rel" "$aud" && return 0
  errf=$(mktemp)
  # stdout is the token only; the sidecar's config warnings go to stderr.
  if ! tok=$(prep_sidecar_exec token "$kind" "$STACK_PREP_TOKEN_DAYS" 2>"$errf"); then
    tok=$(grep -v '^\s*$' "$errf" | tail -n1)
    rm -f "$errf"
    die "cannot mint $kind token in sidecar-a: $tok"
  fi
  rm -f "$errf"
  tok=$(printf '%s\n' "$tok" | tail -n1)
  [[ $tok == eyJ* ]] || die "cannot mint $kind token in sidecar-a: unexpected output"
  # Prometheus runs as nobody: 0644 inside the 0755 secrets dir, as the lab scripts do.
  printf '%s' "$tok" | prep_write_private "$rel" 644
  log "wrote $rel"
}

# The replica set must have a PRIMARY before any Mongo client starts, and the content workers'
# Mongo accounts must exist before they start (W3-K r4). The sidecars do not depend on
# mongo-rs-init (later overlays replace depends_on with !override), so it runs here, before
# sidecar-a; the content workers depend on it (service_completed_successfully), so the final
# `up` runs it once more. Idempotent: with a PRIMARY it only creates or updates the accounts.
prep_mongo_rs() {
  log "initialising the Mongo replica set and the content workers' accounts (mongo-rs-init)"
  "${COMPOSE[@]}" run --rm -T --pull never mongo-rs-init >&2 ||
    die "mongo-rs-init failed: no PRIMARY, or a content worker's Mongo account could not be set — see its output above and docker compose logs mongo-rs-0"
}

prep_stage1() {
  prep_stage1_needed || { log "runtime files present — skipping staged sidecar-a start"; return 0; }
  prep_require_files "before sidecar-a" "${PREP_REQUIRED_SIDECAR[@]}"
  log "starting sidecar-a and its dependencies (mongo, redis, keycloak)"
  "${COMPOSE[@]}" up -d --no-build --pull never sidecar-a >&2 ||
    die "compose up sidecar-a failed (mongo-rs-0 / redis-master not healthy?) — see docker compose ps"
  PREP_SIDECAR_CID=$("${COMPOSE[@]}" ps -q sidecar-a 2>/dev/null | head -n1)
  [[ -n $PREP_SIDECAR_CID ]] || die "sidecar-a container not found after compose up"
  prep_envoy_fresh || prep_render_envoy
  if [[ -n ${PREP_GUARD_REFUSED:-} ]]; then
    # Envoy refuses its config; listeners.yaml only has to exist for the start (any old one stays and is
    # rewritten from the guard of the next good start, its stamp differs).
    [[ -s $ROOT/$PREP_LISTENERS ]] || printf '# proxy guard refused: Envoy does not start\nresources: []\n' >"$ROOT/$PREP_LISTENERS"
  # The helper keeps an existing listeners.yaml: drop one from before the proxy guard first.
  elif prep_listeners_stale; then
    log "$PREP_LISTENERS predates the proxy destination guard (Docker DNS or no guard): rewriting it"
    rm -f "$ROOT/$PREP_LISTENERS"
  fi
  # After the snapshot exists, so the first listeners.yaml already embeds the policy.
  local out
  if [[ -z ${PREP_GUARD_REFUSED:-} ]]; then
    out=$(prep_sidecar_exec listeners 2>&1) ||
      die "cannot write $PREP_LISTENERS: $(printf '%s\n' "$out" | tail -n1)"
  fi
  prep_token metrics "$PREP_METRICS_TOKEN" "$PREP_METRICS_AUD"
  prep_token email "$PREP_EMAIL_TOKEN"
}

prep_export_compose_env() {
  # Compose interpolation (compose/community/appliance-mail.yml): EMAIL_CLASSIFY_BEARER.
  if [[ -s $ROOT/$PREP_EMAIL_TOKEN ]]; then
    EMAIL_CLASSIFY_BEARER=$(tr -d '\n\r' <"$ROOT/$PREP_EMAIL_TOKEN")
    export EMAIL_CLASSIFY_BEARER
  fi
  # compose/layout/standard.yml labels envoy-a with it: a re-rendered config recreates
  # envoy-a on the final `up -d` (R47b).
  if [[ -s $ROOT/$PREP_ENVOY_YAML ]]; then
    AMASTAN_ENVOY_CONFIG_SHA=$(sha256sum "$ROOT/$PREP_ENVOY_YAML" | cut -d' ' -f1)
    export AMASTAN_ENVOY_CONFIG_SHA
  fi
}

# W2-K2 / F-032: appliances set up before r1.1.0 lack AUDIT_CHAIN_SIGNING_KEY (and any
# other GenerateSecrets key added later). After setup.done, stack-dotenv-install refuses;
# stack-dotenv-merge-missing adds only empty generated keys and never changes existing ones.
prep_merge_missing_secrets() {
  local priv=$PREP_PRIV_BIN
  if [[ -x $priv ]]; then
    "$priv" stack-dotenv-merge-missing || die "stack-dotenv-merge-missing failed — cannot add missing generated secrets to .env"
  else
    # Image/dev trees without the priv helper: Setup owns the first mint; do not invent crypto here.
    log "amastan-priv not installed; skipping merge of missing generated secrets"
  fi
  prep_ensure_upgrade_defaults
}

# W2-L: non-secret upgrade defaults (SWG_SSO_ENABLED=1 when missing). Never changes an existing value.
# "Missing" is what the shared reader calls absent (lib-sso-enabled.sh), the same as the Go
# verb: a line with blanks around "=" or an empty value is present, a comment line is not.
prep_ensure_upgrade_defaults() {
  local envf=$ROOT/.env
  [[ -s $envf ]] || return 0
  if ! declare -F amastan_sso_enabled_from_dotenv >/dev/null; then
    # PREP_SSO_LIB: test-gated, resolved when the library was sourced (ruling W9-1 GATE-BEFORE-SOURCE).
    [[ -f $PREP_SSO_LIB ]] || die "missing $PREP_SSO_LIB"
    # shellcheck source=/opt/amastan/scripts/appliance/lib-sso-enabled.sh
    source "$PREP_SSO_LIB"
  fi
  if amastan_sso_enabled_from_dotenv "$envf" >/dev/null; then
    return 0
  fi
  # Append once. Value 1: appliances that pre-date this key always ran Keycloak.
  printf '\nSWG_SSO_ENABLED=1\n' >>"$envf" || die "failed to append SWG_SSO_ENABLED to .env"
  chmod 0600 "$envf" 2>/dev/null || true
  log "added missing upgrade default SWG_SSO_ENABLED=1 (Keycloak was always-on before; never changes an existing line)"
}

# F-131 (W3-K r4): the content workers' Mongo account passwords. Go mints them with the other
# stack secrets (GenerateSecrets: Setup, and stack-dotenv-merge-missing just before this at
# every start); this adds one only when it is still absent or blank (a tree without amastan-priv),
# in the same format (32 random bytes, base64). Never changes a value, never prints one. The
# .env is replaced in one rename, with its mode and owner kept.
PREP_MONGO_ACCOUNT_PASSWORD_KEYS=(
  MONGODB_DLP_ENGINE_PASSWORD
  MONGODB_DLP_WORKER_PASSWORD
  MONGODB_SAAS_POSTURE_WORKER_PASSWORD
  MONGODB_MAIL_ENGINE_PASSWORD
  MONGODB_SIEM_EXPORTER_PASSWORD
)
prep_ensure_mongo_worker_passwords() {
  local envf=$ROOT/.env out
  [[ -s $envf ]] || die "missing $envf — Setup Apply must create the stack secrets file"
  [[ ! -L $envf ]] || die "$envf is a symbolic link; refusing to write through it"
  prep_need_python
  out=$("$STACK_PREP_PYTHON" -I - "$envf" "${PREP_MONGO_ACCOUNT_PASSWORD_KEYS[@]}" <<'PY'
import base64, os, secrets, sys
path, keys = sys.argv[1], sys.argv[2:]
with open(path, encoding="utf-8") as f:
    lines = f.read().splitlines(keepends=True)

def key_of(line):
    s = line.strip()
    if not s or s.startswith("#") or "=" not in s:
        return None
    return s.split("=", 1)[0].strip()

def value_of(line):
    v = line.strip().split("=", 1)[1].strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v

# As the secrets writer reads the .env: the last line of a key wins.
current = {}
for line in lines:
    k = key_of(line)
    if k is not None:
        current[k] = value_of(line)
missing = [k for k in keys if not current.get(k, "").strip()]
if not missing:
    sys.exit(0)
# A blank line of a missing key is dropped (replaced, not doubled).
lines = [line for line in lines if key_of(line) not in missing]
if lines and not lines[-1].endswith("\n"):
    lines[-1] += "\n"
for k in missing:
    lines.append(f"{k}={base64.b64encode(secrets.token_bytes(32)).decode('ascii')}\n")
st = os.stat(path)
tmp = os.path.join(os.path.dirname(path), f".env.mongo-accounts.{os.urandom(6).hex()}")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(lines)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, st.st_mode & 0o7777)
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except PermissionError:
        pass
    os.replace(tmp, path)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
print(" ".join(missing))
PY
  ) || die "failed to add the content workers' Mongo account passwords to .env"
  [[ -z $out ]] || log "added missing generated secret(s) $out (values never printed)"
}

# W3-K r5: the step right before prep_write_service_secrets (stack start and every lab deploy).
# A content worker's account password missing or blank in the stack .env stops the start with
# an error that names the key, read as the writer reads the .env (the last line of a key wins).
# Otherwise the writer gives that worker no MONGODB_URI and it fails later with an unrelated
# sign-in error. Names only, never a value.
prep_require_mongo_worker_passwords() {
  local envf=$ROOT/.env missing
  [[ -s $envf ]] || die "missing $envf — Setup Apply must create the stack secrets file"
  prep_need_python
  missing=$("$STACK_PREP_PYTHON" -I - "$envf" "${PREP_MONGO_ACCOUNT_PASSWORD_KEYS[@]}" <<'PY'
import sys
path, keys = sys.argv[1], sys.argv[2:]
vals = {}
with open(path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        vals[k.strip()] = v
print(" ".join(k for k in keys if not vals.get(k, "").strip()))
PY
  ) || die "cannot read $envf to check the content workers' Mongo account passwords"
  [[ -z $missing ]] || die "the stack .env has no value for ${missing// /, }: the content workers' Mongo accounts cannot be created (prep_ensure_mongo_worker_passwords mints them)"
}

# Where the block page's appeal form and the warning page's "Continue anyway" post
# (APPEAL_BASE_URL): on an appliance the data address, which a staff browser sends to its proxy
# and the proxy's filter hands to the sidecar. Never a loopback address: a browser keeps those
# off the proxy, so the form would post to the staff PC itself. Never the management address:
# the roles stay apart, and the filter must not pass appeals for it.
# Exported for every compose call of this start (the environment wins over the stack .env);
# nothing is written to the .env, so a changed data address is followed at the next start.
# An explicit value that can work (http:// or https://, a gateway name, a port, nothing else) is
# kept as it is; any other is replaced by the data address, with one line that says why. The
# rule and its reasons: stack-prepare/appeal-base.py. Also sets PREP_APPEAL_HOST_WANTED, the
# host the filter's appeal exemption must carry (prep_envoy_fresh); empty = not compared.
#
# The helper answers with ONE line of fixed words, the data address and a host's characters
# ("appeal-base/1 WHY REASON BASE HOST"). Nothing else is taken from it: a line that is not
# exactly that (or a helper that fails) is refused as a whole, and the data address of this
# start is used, with a warning. Of what an admin can set, only a host made of a host's
# characters reaches a variable here; the text of APPEAL_BASE_URL never does.
prep_appeal_base_url() {
  local out why='' reason='' base='' host='' data given
  local line='^appeal-base/1 (explicit|derived|replaced|unknown) ([a-z0-9]+|-) (http://[0-9.]+|-) ([][a-z0-9._:-]+|-)$'
  local quad='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
  PREP_APPEAL_HOST_WANTED=
  out=$(SWG_DATA_IP=${SWG_DATA_IP:-} SWG_MGMT_IP=${SWG_MGMT_IP:-} APPEAL_BASE_URL=${APPEAL_BASE_URL:-} \
    "$STACK_PREP_PYTHON" -I "$STACK_PREP_DIR/appeal-base.py" resolve "$ROOT/.env") || out=
  if [[ $out =~ $line ]]; then
    why=${BASH_REMATCH[1]} reason=${BASH_REMATCH[2]} base=${BASH_REMATCH[3]} host=${BASH_REMATCH[4]}
    case $why in
      derived | replaced) [[ ${base#http://} =~ $quad ]] || why='' ;;   # the data address, nothing else
    esac
  fi
  if [[ -z $why ]]; then
    data=${SWG_DATA_IP:-}
    if [[ $data =~ $quad && $data != 127.* && $data != 0.0.0.0 ]]; then
      export APPEAL_BASE_URL=http://$data
      PREP_APPEAL_HOST_WANTED=$data
      log "WARNING: cannot work out the appeal address (APPEAL_BASE_URL) for this start: using http://$data (the data address) for block page appeals"
    else
      log "WARNING: cannot work out the appeal address (APPEAL_BASE_URL) for this start and SWG_DATA_IP is unknown: block page appeals and \"Continue anyway\" may not reach the appliance"
    fi
    return 0
  fi
  [[ $host == - ]] || PREP_APPEAL_HOST_WANTED=$host
  case $why in
    explicit)
      # Kept as it is. From the stack .env compose reads the admin's own line; from runtime.env
      # (sourced, not exported) compose would never see the value that was judged, and the
      # exemption host wanted would differ from the one rendered at every start.
      given=${APPEAL_BASE_URL:-}
      [[ -z ${given// /} ]] || export APPEAL_BASE_URL
      ;;
    derived)
      export APPEAL_BASE_URL=$base
      log "block page appeals post to $base (the data address; APPEAL_BASE_URL is not set)"
      ;;
    replaced)
      export APPEAL_BASE_URL=$base
      log "$(prep_appeal_reason_words "$reason"): using $base (the data address) for block page appeals"
      ;;
    *)
      log "WARNING: APPEAL_BASE_URL is not usable and SWG_DATA_IP is unknown: block page appeals and \"Continue anyway\" will not reach the appliance"
      ;;
  esac
}

# Why the stack start does not use the APPEAL_BASE_URL it was given, in plain words (the reasons
# of stack-prepare/appeal-base.py). Never the value: it may hold a password or a control character.
prep_appeal_reason_words() {
  case $1 in
    loopback) echo "APPEAL_BASE_URL is a loopback address, which no staff browser sends to the proxy" ;;
    management) echo "APPEAL_BASE_URL is the management address, and appeals come in through the proxy on the data address" ;;
    control) echo "APPEAL_BASE_URL holds a control character (a line break, a tab)" ;;
    scheme) echo "APPEAL_BASE_URL does not start with http:// or https://" ;;
    userinfo) echo "APPEAL_BASE_URL holds a user name or a password (the part in front of @)" ;;
    host) echo "APPEAL_BASE_URL has no host a browser accepts (a name written with letters, digits, dots and hyphens, or a plain IPv4 address)" ;;
    spelling) echo "APPEAL_BASE_URL writes its address in a form a browser rewrites before it sends it (a leading zero, hex, one number, a final dot)" ;;
    port) echo "the port in APPEAL_BASE_URL is not a number from 1 to 65535" ;;
    path) echo "APPEAL_BASE_URL has a path after the host (the block page adds /appeal itself)" ;;
    query) echo "APPEAL_BASE_URL has a query (the part from ?) after the host" ;;
    fragment) echo "APPEAL_BASE_URL has a fragment (the part from #) after the host" ;;
    ipv6) echo "APPEAL_BASE_URL is an IPv6 address, which the proxy cannot pass appeals for yet" ;;
    *) echo "APPEAL_BASE_URL is not an address a staff browser can post appeals to" ;;
  esac
}

# The appeal exemption host in the rendered plugin config ("" when absent or unreadable). Only a
# host's characters are printed (the start log quotes this): anything else is "(not a host name)".
prep_rendered_appeal_host() {
  "$STACK_PREP_PYTHON" -I - "$ROOT/$PREP_WASM_JSON" <<'PY' 2>/dev/null || true
import json, re, sys
try:
    host = json.load(open(sys.argv[1], encoding="utf-8")).get("appeal_bypass_host")
except Exception:
    host = None
host = host.strip().lower() if isinstance(host, str) else ""
print(host if re.fullmatch(r"[a-z0-9._:\[\]-]*", host) else "(not a host name)")
PY
}

# Split the most sensitive secrets out of the shared .env into per-service files
# (mode 0600). Compose mounts only the consumer's file — required entries (missing file =
# hard compose error). Host owner: the container process uid so a compromised peer cannot
# read the file from a shared host bind; Docker daemon (root) is the only process that
# opens env_file on the host to inject into the container.
#
# The rotator token is in cert-rotator.env only. The rotator and the control sidecars
# (sidecar, sidecar-a, sidecar-b) list that file; sidecar.env, which every sidecar lists
# (sidecar-c and sidecar-d too), does not carry it.
#
# Same mapping and same bytes as WriteServiceSecrets in
# appliance-cli/internal/stackenv/service_secrets.go (a Go test compares the two).
prep_write_service_secrets() {
  local envf=$ROOT/.env
  [[ -s $envf ]] || die "missing $envf — Setup Apply must create the stack secrets file"
  # F-140: refuse a symlinked secrets/ (same as the Go writer).
  if [[ -L $ROOT/secrets ]]; then
    die "secrets/ is a symbolic link; refusing to write through it"
  fi
  prep_need_python
  "$STACK_PREP_PYTHON" -I - "$ROOT" <<'PY' || die "failed to write secrets/<service>.env"
import os, re, sys
root = sys.argv[1]
env_path = os.path.join(root, ".env")
vals = {}
with open(env_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        vals[k.strip()] = v
secretdir = os.path.join(root, "secrets")
# F-140: refuse a symlinked secrets/ (also checked in the bash wrapper).
if os.path.islink(secretdir):
    sys.exit(f"secrets/ is a symbolic link; refusing to write through it")

# F-142: warn once when hand-set KC_DB_PASSWORD / KEYCLOAK_ADMIN disagree with generated keys.
kc_db = (vals.get("KEYCLOAK_DB_PASSWORD") or "").strip()
kc_hand = (vals.get("KC_DB_PASSWORD") or "").strip()
if kc_db and kc_hand and kc_db != kc_hand:
    print(
        "WARNING: KC_DB_PASSWORD in .env disagrees with KEYCLOAK_DB_PASSWORD; "
        "the generated KEYCLOAK_* value is what the writers use",
        file=sys.stderr,
    )
admin_gen_user = (vals.get("KEYCLOAK_ADMIN_USER") or "admin").strip() or "admin"
admin_hand = (vals.get("KEYCLOAK_ADMIN") or "").strip()
if admin_hand and admin_hand != admin_gen_user:
    print(
        "WARNING: KEYCLOAK_ADMIN in .env disagrees with KEYCLOAK_ADMIN_USER; "
        "the generated KEYCLOAK_* value is what the writers use",
        file=sys.stderr,
    )

# Compose reads these files back with its own env-file rules: in a bare value "$" is
# interpolated and " #" starts a comment. A value is written bare only when it is made of
# characters compose never interprets; any other value is single-quoted, which compose keeps
# literally. A value that cannot be single-quoted is refused: the message names the key,
# never the value.
BARE = re.compile(r"[A-Za-z0-9_./:@%+=,-]*")

def env_line(name, k, v):
    if any(c in v for c in "'\n\r\0"):
        sys.exit(f"secrets/{name}: the value of {k} contains a single quote or a line break; it cannot be written to an env file")
    if BARE.fullmatch(v):
        return f"{k}={v}\n"
    return f"{k}='{v}'\n"

pending = []

# F-131 (W3-K r4): a content worker's own Mongo sign-in, as Go MongoURI builds it. Go's
# url.QueryEscape and quote_plus(safe="") escape the same characters, so "+" never reaches
# pymongo as a blank.
from urllib.parse import quote_plus

def mongo_uri(user, password):
    return (
        "mongodb://" + quote_plus(user.strip(), safe="") + ":" + quote_plus(password, safe="")
        + "@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin"
    )

# keys: copied from the .env under the same name, in this order (absent or blank: no line).
# derived: (key, source, fallback, when) — see Go ServiceSecretDerived.
# mongo_account: ("user", "PASSWORD_KEY") — MONGODB_URI for that account only (Go MongoAccount);
#   no password, no line: the .env's own MONGODB_URI (root, for the sidecars) is never copied.
# defaults: (key, value) when the key is absent from the .env entirely.
def write(name, keys, uid=None, derived=(), defaults=(), mongo_account=None):
    lines = []
    written = set()
    for k in keys:
        if k not in vals or not str(vals[k]).strip():
            continue
        lines.append(env_line(name, k, vals[k]))
        written.add(k)
    for key, source, fallback, when in derived:
        if key in written or not any(str(vals.get(w, "")).strip() for w in when):
            continue
        value = (str(vals.get(source, "")).strip() if source else "") or fallback
        if value:
            lines.append(env_line(name, key, value))
            written.add(key)
    if mongo_account is not None:
        user, password_key = mongo_account
        password = vals.get(password_key, "")
        if str(password).strip():
            lines.append(env_line(name, "MONGODB_URI", mongo_uri(user, password)))
    for key, value in defaults:
        if key in vals:
            continue
        lines.append(env_line(name, key, value))
    pending.append((name, lines, uid))

# Owners: cert-rotator.env → 10004; sidecar.env → 10005; mongodb.env → root;
# content workers → 10005 (sidecar family USER).
write("cert-rotator.env", ["CERT_ROTATOR_API_TOKEN"], uid=10004)
write(
    "sidecar.env",
    [
        "AUDIT_CHAIN_SIGNING_KEY",
        "AI_DRILL_KEY",
        "JWT_PRIVATE_KEY_PATH",
        "MONGODB_ROOT_PASSWORD",
        "KEYCLOAK_DIRECTORY_CLIENT_ID",
        "KEYCLOAK_DIRECTORY_CLIENT_SECRET",
    ],
    uid=10005,
    defaults=[
        ("JWT_PRIVATE_KEY_PATH", "/config/jwt/private.pem"),
        ("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory"),
    ],
)
# mongodb.env also carries the content workers' account passwords: mongo-rs-init creates the
# accounts with them (W3-K r4).
write(
    "mongodb.env",
    [
        "MONGODB_ROOT_PASSWORD",
        "MONGODB_ROOT_USER",
        "MONGODB_DLP_ENGINE_PASSWORD",
        "MONGODB_DLP_WORKER_PASSWORD",
        "MONGODB_SAAS_POSTURE_WORKER_PASSWORD",
        "MONGODB_MAIL_ENGINE_PASSWORD",
        "MONGODB_SIEM_EXPORTER_PASSWORD",
    ],
    uid=None,
)
write(
    "keycloak.env",
    [
        "KEYCLOAK_ADMIN_USER",
        "KEYCLOAK_ADMIN_PASSWORD",
        "KEYCLOAK_DB_PASSWORD",
        "KC_DB_PASSWORD",
        "KC_BOOTSTRAP_ADMIN_PASSWORD",
        "KEYCLOAK_ADMIN",
        "KEYCLOAK_DIRECTORY_CLIENT_ID",
        "KEYCLOAK_DIRECTORY_CLIENT_SECRET",
    ],
    uid=1000,
    derived=[
        ("KC_DB_PASSWORD", "KEYCLOAK_DB_PASSWORD", "", ["KEYCLOAK_DB_PASSWORD"]),
        ("KC_BOOTSTRAP_ADMIN_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD", "", ["KEYCLOAK_ADMIN_PASSWORD"]),
        ("KEYCLOAK_ADMIN", "KEYCLOAK_ADMIN_USER", "admin", ["KEYCLOAK_ADMIN_PASSWORD"]),
        ("KC_BOOTSTRAP_ADMIN_USERNAME", "KEYCLOAK_ADMIN_USER", "admin", ["KEYCLOAK_ADMIN_PASSWORD"]),
    ],
    defaults=[("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")],
)
write(
    "keycloak-db.env",
    [
        "POSTGRES_PASSWORD",
        "KEYCLOAK_DB_PASSWORD",
    ],
    uid=None,
    derived=[
        ("POSTGRES_PASSWORD", "KEYCLOAK_DB_PASSWORD", "", ["KEYCLOAK_DB_PASSWORD"]),
    ],
)
# F-131: content workers — no rotator token, trail key, AI drill key, Keycloak or Mongo root.
# W3-K r4: nor a root sign-in; each signs in to Mongo with its own account.
write(
    "dlp-engine.env",
    ["REDIS_PASSWORD", "DLP_ENGINE_INTERNAL_TOKEN"],
    uid=10005,
    mongo_account=("swg_dlp_engine", "MONGODB_DLP_ENGINE_PASSWORD"),
)
write(
    "dlp-worker.env",
    ["REDIS_PASSWORD"],
    uid=10005,
    mongo_account=("swg_dlp_worker", "MONGODB_DLP_WORKER_PASSWORD"),
)
write(
    "saas-posture-worker.env",
    ["REDIS_PASSWORD"],
    uid=10005,
    mongo_account=("swg_saas_posture_worker", "MONGODB_SAAS_POSTURE_WORKER_PASSWORD"),
)
write(
    "mail-engine.env",
    ["MAIL_ENGINE_TOKEN"],
    uid=10005,
    mongo_account=("swg_mail_engine", "MONGODB_MAIL_ENGINE_PASSWORD"),
)
# W9-1e: the SIEM exporter, Redis and its own Mongo account only.
write(
    "siem-exporter.env",
    ["REDIS_PASSWORD"],
    uid=10005,
    mongo_account=("swg_siem_exporter", "MONGODB_SIEM_EXPORTER_PASSWORD"),
)

# F-139: stage every file under secrets.next, then swap the directory in one step.
next_dir = secretdir + ".next"
prev_dir = secretdir + ".prev"
import shutil
if os.path.isdir(next_dir) or os.path.islink(next_dir):
    shutil.rmtree(next_dir, ignore_errors=True)
    try:
        os.unlink(next_dir)
    except OSError:
        pass
if os.path.isdir(prev_dir) or os.path.islink(prev_dir):
    shutil.rmtree(prev_dir, ignore_errors=True)
    try:
        os.unlink(prev_dir)
    except OSError:
        pass
os.makedirs(next_dir, mode=0o700)
os.chmod(next_dir, 0o700)
for name, lines, uid in pending:
    path = os.path.join(next_dir, name)
    tmp = os.path.join(next_dir, f".tmp-{os.urandom(6).hex()}-{name}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(lines)
        os.chmod(tmp, 0o600)
        if uid is not None:
            try:
                os.chown(tmp, uid, uid)
            except PermissionError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        shutil.rmtree(next_dir, ignore_errors=True)
        raise
if os.path.lexists(secretdir):
    if os.path.islink(secretdir):
        shutil.rmtree(next_dir, ignore_errors=True)
        sys.exit("secrets/ is a symbolic link; refusing to write through it")
    os.rename(secretdir, prev_dir)
# Keep unmanaged files (README, operator notes) from the previous secrets/.
# As the Go twin (copyServiceSecretsEntry): a link stays a link, a directory is copied entry by
# entry, a file is created exclusively with its own permission bits from the first instant
# (never the umask's, never through a planted link), then filled.
import stat

def copy_kept(src, dst):
    st = os.lstat(src)
    perm = stat.S_IMODE(st.st_mode) & 0o777
    if stat.S_ISLNK(st.st_mode):
        os.symlink(os.readlink(src), dst)
    elif stat.S_ISDIR(st.st_mode):
        os.mkdir(dst, perm)
        for entry in os.listdir(src):
            copy_kept(os.path.join(src, entry), os.path.join(dst, entry))
    elif stat.S_ISREG(st.st_mode):
        with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), "rb") as fin:
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, perm)
            with os.fdopen(fd, "wb") as fout:
                shutil.copyfileobj(fin, fout)
    else:
        raise OSError(f"{os.path.basename(src)}: not a file, directory or link")

managed = {name for name, _, _ in pending}
if os.path.isdir(prev_dir):
    try:
        for entry in os.listdir(prev_dir):
            if entry in managed:
                continue
            copy_kept(os.path.join(prev_dir, entry), os.path.join(next_dir, entry))
    except BaseException:
        # The previous secrets/ goes back in place (as the Go writer restores it).
        shutil.rmtree(next_dir, ignore_errors=True)
        os.rename(prev_dir, secretdir)
        raise
os.rename(next_dir, secretdir)
shutil.rmtree(prev_dir, ignore_errors=True)
print(
    "wrote secrets/cert-rotator.env secrets/sidecar.env secrets/mongodb.env "
    "secrets/keycloak.env secrets/keycloak-db.env "
    "secrets/dlp-engine.env secrets/dlp-worker.env "
    "secrets/saas-posture-worker.env secrets/mail-engine.env secrets/siem-exporter.env",
    file=sys.stderr,
)
PY
}

# ---------- W9-1e: management egress (design docs/design/w9-1-siem-tls.md §14.12-§14.18) ----------
# The mgmt-egress overlay puts siem-exporter, keycloak, keycloak-init and mail-engine on the amastan-mgmt0
# bridge, which the host firewall SNATs to the management address. Without the host firewall
# baseline (it drops -i amastan-mgmt0 until SNAT is installed) no member may start.
PREP_MGMT_EGRESS_OVERLAY="compose/overlays/mgmt-egress.yml"
# W9-5b R1: Alertmanager's membership, appended right after the overlay where it pages PagerDuty
# (the argv carries the PagerDuty module: every pack but the Lite pack (and lab layout lite), which is frozen).
PREP_MGMT_EGRESS_ALERTMANAGER="compose/overlays/mgmt-egress-alertmanager.yml"
PREP_PAGERDUTY_MODULE="compose/modules/alertmanager-pagerduty.yml"

# Ruling W9-1 TEST-OVERRIDES: a test-gated path (appliance-cli/internal/diskencrypt/
# amastan-test-env-vars.list) is honoured only under a valid disposable-VM marker, the one switch
# of scripts/productization/amastan-test-env.sh; otherwise (no marker, no helper) the fixed path,
# and a value that was ignored is logged. Prints the path.  Args: VAR FIXED
prep_test_gated_path() {
  local var=$1 fixed=$2 val=${!1:-}
  if [[ -n $val && $val != "$fixed" ]]; then
    if _prep_test_env_overrides_active; then
      printf '%s' "$val"
      return 0
    fi
    # stderr: the caller reads the path from stdout (a deploy script's log() prints to stdout).
    log "$var from the environment ignored (no disposable-VM marker): using $fixed" >&2
  fi
  printf '%s' "$fixed"
}

# Ruling W9-1 GATE-ROOT: the switch comes from the fixed install root, else the copy in this
# library's own tree (scripts/appliance/stack-prepare -> scripts/productization); never from $ROOT
# or a function a caller defined. Sourced in a subshell each time.
_PREP_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
_prep_test_env_overrides_active() {
  local helper
  for helper in /opt/amastan/scripts/productization/amastan-test-env.sh \
    "$_PREP_LIB_DIR/../../productization/amastan-test-env.sh"; do
    if [[ -f $helper ]]; then
      # shellcheck source=scripts/productization/amastan-test-env.sh
      (source "$helper" && amastan_test_env_overrides_active)
      return
    fi
  done
  return 1
}
# Ruling W9-1 GATE-BEFORE-SOURCE: a file sourced after this library (the SSO reader, a caller's)
# cannot redefine the gate: a redefinition fails, and set -e stops the caller.
readonly -f prep_test_gated_path _prep_test_env_overrides_active
readonly _PREP_LIB_DIR
# Ruling W9-1 GATE-BEFORE-SOURCE: the library's gated paths are resolved here, when it is sourced,
# before any of its steps sources or runs a file, and are readonly.
PREP_LAB_MARKER=$(prep_test_gated_path AMASTAN_LAB_MARKER /etc/amastan/lab-appliance)
PREP_HOST_FIREWALL=$(prep_test_gated_path AMASTAN_HOST_FIREWALL_SCRIPT /opt/amastan/packaging/host/firewall/amastan-host-firewall.sh)
PREP_EGRESS_DIR=$(prep_test_gated_path AMASTAN_MGMT_EGRESS_DIR /run/amastan/egress)
PREP_SSO_LIB=$(prep_test_gated_path AMASTAN_SSO_LIB "$ROOT/scripts/appliance/lib-sso-enabled.sh")
# Ruling W9-1 GATE-EXEC: so are the programs the steps run before the gate (the interpreter, the
# helpers it runs, amastan-priv): the fixed ones unless the disposable-VM marker is valid.
STACK_PREP_DIR=$(prep_test_gated_path AMASTAN_STACK_PREPARE_DIR "$ROOT/scripts/appliance/stack-prepare")
# W9-SEC1: the interpreter is an absolute path (python3-minimal's), never a PATH lookup.
STACK_PREP_PYTHON=$(prep_test_gated_path AMASTAN_STACK_PYTHON /usr/bin/python3)
PREP_PRIV_BIN=$(prep_test_gated_path AMASTAN_PRIV_BIN /usr/local/sbin/amastan-priv)
readonly PREP_LAB_MARKER PREP_HOST_FIREWALL PREP_EGRESS_DIR PREP_SSO_LIB STACK_PREP_DIR STACK_PREP_PYTHON PREP_PRIV_BIN
# W9-4 Q4: the Keycloak truststore folder prep_dirs creates (as root): the fixed one unless the
# disposable-VM marker is valid.
PREP_KEYCLOAK_TRUSTSTORE=$(prep_test_gated_path AMASTAN_KEYCLOAK_TRUSTSTORE_DIR /var/lib/amastan/keycloak-truststore)
readonly PREP_KEYCLOAK_TRUSTSTORE
# W9-SEC1: the waits and the CA followers' state directory (reads below), test-gated the same way.
STACK_PREP_WASM_TIMEOUT=$(prep_test_gated_path AMASTAN_STACK_WASM_TIMEOUT 600)
STACK_PREP_POLL=$(prep_test_gated_path AMASTAN_STACK_POLL_SECONDS 5)
STACK_PREP_ENVOY_WAIT=$(prep_test_gated_path AMASTAN_STACK_ENVOY_WAIT_SECONDS 180)
STACK_PREP_WAIT_PROGRESS=$(prep_test_gated_path AMASTAN_STACK_WAIT_PROGRESS_SECONDS 30)
PREP_FOLLOWERS_STATE_DIR=$(prep_test_gated_path AMASTAN_CA_FOLLOWERS_STATE_DIR /run/amastan)
readonly STACK_PREP_WASM_TIMEOUT STACK_PREP_POLL STACK_PREP_ENVOY_WAIT STACK_PREP_WAIT_PROGRESS PREP_FOLLOWERS_STATE_DIR

# Deploy scripts only (amastan-stack-up never calls it): decides AMASTAN_MGMT_EGRESS for this
# deploy. No option: the lab marker (the one refuse_lab uses) is the only selector. A value
# already in the environment is ignored and named.
prep_require_host_firewall() {
  (($# == 0)) || die "unknown option $1"
  if [[ -n ${AMASTAN_MGMT_EGRESS+x} ]]; then
    log "AMASTAN_MGMT_EGRESS from the environment ignored (${AMASTAN_MGMT_EGRESS})"
  fi
  unset AMASTAN_MGMT_EGRESS
  # Ruling W9-1 SHIPPED-ENV-OVERRIDES: a test lab marker only under the disposable-VM marker
  # (PREP_LAB_MARKER, PREP_HOST_FIREWALL, PREP_EGRESS_DIR: resolved when the library was sourced).
  if [[ -e $PREP_LAB_MARKER ]]; then
    AMASTAN_MGMT_EGRESS=off
    log "management egress off: lab_no_host_firewall (lab marker ${PREP_LAB_MARKER}; the exporter holds its events)"
    return 0
  fi
  local unit
  [[ -f $PREP_HOST_FIREWALL && -x $PREP_HOST_FIREWALL ]] || die "host_firewall_missing:script"
  for unit in amastan-host-firewall.service amastan-host-firewall-check.timer; do
    systemctl is-enabled --quiet "$unit" || die "host_firewall_missing:unit:${unit}"
  done
  [[ -d $PREP_EGRESS_DIR ]] || die "host_firewall_missing:egress_dir"
  "$PREP_HOST_FIREWALL" verify --baseline >&2 || die "host_firewall_missing:baseline"
  AMASTAN_MGMT_EGRESS=on
  log "management egress on: host firewall baseline verified"
}

# §12.5: with the egress on, its /28 (SWG_MGMT_EGRESS_SUBNET) must overlap nothing: the fixed
# compose subnets, Docker's pools and networks, the host's routes and addresses, the customer
# LANs. A collision fails the start, naming what overlaps. Off: nothing to check.
prep_mgmt_egress_subnet() {
  [[ ${AMASTAN_MGMT_EGRESS:-} == on ]] || return 0
  local checker="$ROOT/scripts/integrations/check_mgmt_egress_subnet.py"
  [[ -f $checker ]] || die "mgmt_egress_subnet_check_missing: $checker"
  "$STACK_PREP_PYTHON" "$checker" --live --root "$ROOT" \
    --subnet "${SWG_MGMT_EGRESS_SUBNET:-172.31.4.0/28}" --customer-lans "${SWG_CUSTOMER_LANS:-}" \
    || die "mgmt_egress_subnet_collision (see above): change SWG_MGMT_EGRESS_SUBNET or the overlapping network"
}

# The egress step: prints <argv> with every form of the overlay (and of Alertmanager's file, W9-5b
# R1) removed, then the canonical overlay appended last only when AMASTAN_MGMT_EGRESS is exactly
# on, followed by Alertmanager's file when the argv carries the PagerDuty module. File arguments
# (-f X, --file X, --file=X, -f=X) are resolved from the working directory (the compose project
# dir); one whose target is one of the two (same path, or same device:inode for a hardlink) is
# that file, whatever its name. Fails closed on anything naming the family it cannot place.
amastan_mgmt_egress_argv() {
  local -a words=() out=()
  read -r -a words <<<"${1-}"
  local overlay="" overlay_id="" am="" am_id="" pd="" pagerduty=0 n=${#words[@]} i=0 tok file
  if overlay="$(realpath -e -- "${PWD}/${PREP_MGMT_EGRESS_OVERLAY}" 2>/dev/null)"; then
    overlay_id="$(stat -L -c %d:%i -- "$overlay")"
  else
    overlay=""
  fi
  if am="$(realpath -e -- "${PWD}/${PREP_MGMT_EGRESS_ALERTMANAGER}" 2>/dev/null)"; then
    am_id="$(stat -L -c %d:%i -- "$am")"
  else
    am=""
  fi
  pd="$(realpath -e -- "${PWD}/${PREP_PAGERDUTY_MODULE}" 2>/dev/null)" || pd=""
  # Token by token: a pair is dropped only when its file is the overlay. Otherwise the flag is
  # kept and its value is looked at as a token of its own (a value that is itself a flag, or a
  # family name, is never passed through unchecked).
  while ((i < n)); do
    tok=${words[i]}
    file=""
    case "$tok" in
      -f | --file)
        if ((i + 1 < n)) && [[ ${words[i + 1]} != -* ]]; then
          if _prep_is_mgmt_egress_overlay "${words[i + 1]}" "$overlay" "$overlay_id" "$am" "$am_id"; then
            i=$((i + 2))
            continue
          fi
          file=${words[i + 1]}
        fi
        ;;
      --file=* | -f=*)
        file=${tok#*=}
        if _prep_is_mgmt_egress_overlay "$file" "$overlay" "$overlay_id" "$am" "$am_id"; then
          i=$((i + 1))
          continue
        fi
        ;;
      *)
        # A value after -f/--file was placed above (stripped, or a family name refused); any
        # other token naming the family (-fX, --file:X, ...) is refused.
        [[ $tok != *mgmt-egress* ]] || die "mgmt_egress_overlay_unparsed:${tok}"
        ;;
    esac
    # A kept file that is the PagerDuty module (same resolved path) says Alertmanager pages here.
    if [[ -n $file && -n $pd ]] && [[ "$(realpath -e -- "$file" 2>/dev/null)" == "$pd" ]]; then
      pagerduty=1
    fi
    out+=("$tok")
    i=$((i + 1))
  done
  if [[ ${AMASTAN_MGMT_EGRESS:-} == on ]]; then
    out+=(-f "$PREP_MGMT_EGRESS_OVERLAY")
    if ((pagerduty)); then
      out+=(-f "$PREP_MGMT_EGRESS_ALERTMANAGER")
    fi
  fi
  printf '%s\n' "${out[*]}"
}

# 0 = the overlay or Alertmanager's file (strip it); 1 = another file (keep it); dies on a family
# name it cannot place.  Args: FILE OVERLAY OVERLAY_ID [AM AM_ID]
_prep_is_mgmt_egress_overlay() {
  local file=$1 overlay=$2 overlay_id=$3 am=${4-} am_id=${5-} real id
  if ! real="$(realpath -e -- "$file" 2>/dev/null)"; then
    [[ $file != *mgmt-egress* ]] || die "mgmt_egress_overlay_unparsed:${file}"
    return 1
  fi
  [[ -n $overlay && $real == "$overlay" ]] && return 0
  [[ -n $am && $real == "$am" ]] && return 0
  id="$(stat -L -c %d:%i -- "$real" 2>/dev/null)" || id=""
  [[ -n $overlay_id && $id == "$overlay_id" ]] && return 0
  [[ -n $am_id && $id == "$am_id" ]] && return 0
  [[ $file != *mgmt-egress* && $real != *mgmt-egress* ]] || die "mgmt_egress_overlay_unparsed:${file}"
  return 1
}

# The gate (R4j/R4k): renders the final argv as compose will start it and refuses a model that
# disagrees with the switch. Off: any egress network or member is mgmt_egress_without_baseline.
# On: no amastan-mgmt0 network, no member, or siem-exporter present but not a member is
# mgmt_egress_overlay_missing. A render or inspect it cannot read is mgmt_egress_render_failed:
# no fallback. The environment is the caller's, unchanged (COMPOSE_PROFILES, .env, ...).
amastan_mgmt_egress_gate() {
  local -a argv=("$@")
  local model verdict switch=off rc=0
  [[ ${AMASTAN_MGMT_EGRESS:-} == on ]] && switch=on
  ((${#argv[@]} >= 2)) || die "mgmt_egress_render_failed:no_argv"
  command -v "$STACK_PREP_PYTHON" >/dev/null 2>&1 || die "mgmt_egress_render_failed:no_python"
  model="$("${argv[@]}" config --format json)" || rc=$?
  if ((rc)); then
    # The same report as every other model reader (prep_compose_model); compose's message is above.
    log "docker compose config failed (exit $rc) for the management egress gate (see above)"
    die "mgmt_egress_render_failed:render"
  fi
  [[ -n $model ]] || die "mgmt_egress_render_failed:empty"
  if ! verdict="$("$STACK_PREP_PYTHON" -I -c "$_PREP_MGMT_EGRESS_GATE_PY" "$switch" "${argv[0]}" <<<"$model")"; then
    die "${verdict:-mgmt_egress_render_failed:check}"
  fi
  log "management egress gate: ${verdict} (switch ${switch})"
}

_PREP_MGMT_EGRESS_GATE_PY='
import json, subprocess, sys

switch, docker = sys.argv[1], sys.argv[2]
BRIDGE_OPT = "com.docker.network.bridge.name"


def stop(code):
    print(code)
    raise SystemExit(1)


def egress_name(value):
    return isinstance(value, str) and (value == "amastan-mgmt0" or value.endswith("_mgmt-egress"))


try:
    model = json.loads(sys.stdin.read())
except ValueError:
    stop("mgmt_egress_render_failed:not_json")
if not isinstance(model, dict):
    stop("mgmt_egress_render_failed:model")
networks = model.get("networks") or {}
services = model.get("services") or {}
if not isinstance(networks, dict) or not isinstance(services, dict):
    stop("mgmt_egress_render_failed:model")

egress, bridged = set(), set()
for key, spec in networks.items():
    spec = spec or {}
    if not isinstance(spec, dict):
        stop("mgmt_egress_render_failed:model")
    opts = spec.get("driver_opts") or {}
    if not isinstance(opts, dict):
        stop("mgmt_egress_render_failed:model")
    name = spec.get("name") or key
    names = [name, opts.get(BRIDGE_OPT)]
    if spec.get("external"):
        try:
            proc = subprocess.run([docker, "network", "inspect", name], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            stop(f"mgmt_egress_render_failed:inspect:{name}")
        if proc.returncode != 0:
            stop(f"mgmt_egress_render_failed:inspect:{name}")
        try:
            found = json.loads(proc.stdout)
        except ValueError:
            stop(f"mgmt_egress_render_failed:inspect:{name}")
        if not (isinstance(found, list) and len(found) == 1 and isinstance(found[0], dict)):
            stop(f"mgmt_egress_render_failed:inspect:{name}")
        live_opts = found[0].get("Options") or {}
        if not isinstance(live_opts, dict):
            stop(f"mgmt_egress_render_failed:inspect:{name}")
        names += [found[0].get("Name"), live_opts.get(BRIDGE_OPT)]
    if any(n == "amastan-mgmt0" for n in names):
        bridged.add(key)
    if key == "mgmt-egress" or any(egress_name(n) for n in names):
        egress.add(key)

members, on_bridge = set(), set()
for svc, spec in services.items():
    spec = spec or {}
    if not isinstance(spec, dict):
        stop("mgmt_egress_render_failed:model")
    nets = spec.get("networks") or {}
    if isinstance(nets, dict):
        joined = list(nets)
    elif isinstance(nets, list) and all(isinstance(n, str) for n in nets):
        joined = nets
    else:
        stop("mgmt_egress_render_failed:model")
    if any(n == "mgmt-egress" or n in egress for n in joined):
        members.add(svc)
    if any(n in bridged for n in joined):
        on_bridge.add(svc)

if switch != "on":
    if egress or members:
        stop("mgmt_egress_without_baseline")
    print("clean")
else:
    if not bridged or not on_bridge:
        stop("mgmt_egress_overlay_missing")
    if "siem-exporter" in services and "siem-exporter" not in on_bridge:
        stop("mgmt_egress_overlay_missing")
    print("on")
'

# Entry point: everything up to (not including) the final `compose up -d`.
amastan_stack_prepare() {
  prep_need_python
  prep_dirs
  # The stack .env is completed and secrets/<service>.env are written before any step that
  # runs docker compose (prep_tls is the first): every compose file names those files as
  # required env_file entries, so a compose call without them fails ("env file ... not found").
  prep_merge_missing_secrets
  prep_ensure_mongo_worker_passwords
  prep_require_mongo_worker_passwords
  prep_write_service_secrets
  # Before the first compose call of this start: every sidecar gets the appeal address from it.
  prep_appeal_base_url
  # The secrets files exist from here on: the first point where the compose files render on a
  # box that did not have them (an upgrade). amastan-stack-up checks its product images now,
  # before any step below starts a container.
  if declare -F amastan_stack_verify_product_images >/dev/null; then
    amastan_stack_verify_product_images
  fi
  prep_mongo_keyfile
  prep_jwt_public
  prep_ai_lite_weights
  # Upgrade: named volumes made while the product ran as root (needs the compose model, so after
  # the secrets files; before the first container). Each failure is an ERROR line naming the
  # volume; the rest of the appliance still starts.
  prep_nonroot_volume_ownership || true
  prep_box_key_volume_mode || true
  # W9-1e R4j: the secrets files exist, so the model renders. Refuse it here, before prep_tls (the
  # first step that runs a container), when it disagrees with the management egress switch. The
  # steps above only render the model and touch host files, so a broken render keeps their
  # r1.1.0 report (the product-image check, the first model reader), and no container has run.
  amastan_mgmt_egress_gate "${COMPOSE[@]}"
  prep_mgmt_egress_subnet
  # W4-CA: tls-bump/ before tls-bootstrap (mint interception CA); again after for owner/mode.
  prep_tls_bump_ca
  prep_tls
  prep_tls_bump_ca
  prep_envoy_certs
  prep_public_certs
  prep_goblin_tls
  prep_sku_mem_limits
  prep_goblin_gateway_reserve
  prep_mongo_rs
  prep_stage1
  prep_export_compose_env
  prep_require_files "before compose up" "${PREP_REQUIRED_ALL[@]}"
  prep_warn_missing_bind_sources
}

# --- CA followers (W2-PF11, proof attempt 4 K12) ----------------------------------------------
# After a CA activation the certificate manager re-issues certs/sidecar-8443.pem in place and
# writes certs/.ca-rotate/activated; the host turns that into amastan-ca-activated (root), which
# re-signs Goblin's certificate (prep_goblin_tls) and calls this. The stack start calls it too,
# after its compose up. A container reads these certificates when it starts (Goblin) or reloads
# (HAProxy, master-worker: SIGUSR2 starts new workers on the new file, the old ones finish their
# connections), so:
#   - goblin-control and goblin-proxy are restarted when Goblin's certificate is newer than their
#     start (no other way: Caddy and goblin-control load it once);
#   - HAProxy is reloaded (never restarted) when its :8443 file changed since it started and since
#     the last reload this did (stamp in PREP_FOLLOWERS_STATE_DIR, root's).
# Idempotent. Sets PREP_FOLLOWERS_SAID to one sentence of what it did (the callers log it).
# PREP_FOLLOWERS_STATE_DIR is resolved with the test-gated paths above (W9-SEC1).

# Seconds since the epoch (with fractions) of a container's start, empty when unknown.
prep_container_started() {
  local at
  at=$("$DOCKER" inspect -f '{{.State.StartedAt}}' "$1" 2>/dev/null) || return 0
  date -u -d "$at" +%s.%N 2>/dev/null || true
}

prep_newer_than() { # prep_newer_than FILE EPOCH: FILE's modification time is after EPOCH
  local m
  m=$(stat -c %.9Y -- "$1" 2>/dev/null) || return 1
  awk -v a="$m" -v b="$2" 'BEGIN { exit !(a > b) }'
}

prep_ca_followers() {
  local g=${GOBLIN_PROD_DIR:-/etc/amastan/goblin} pem="$ROOT/certs/sidecar-8443.pem"
  local svc cid started restarted=() reloaded="" stamp sha
  PREP_FOLLOWERS_SAID=""
  if [[ -s $g/tls.crt ]]; then
    for svc in goblin-control goblin-proxy; do
      cid=$("${COMPOSE[@]}" ps -q "$svc" 2>/dev/null | head -n1) || cid=""
      [[ -n $cid ]] || continue
      started=$(prep_container_started "$cid")
      if [[ -z $started ]] || prep_newer_than "$g/tls.crt" "$started"; then
        if "$DOCKER" restart "$cid" >/dev/null 2>&1; then
          restarted+=("$svc")
        else
          log "ERROR: $svc serves an older Goblin certificate and could not be restarted (docker restart ${cid:0:12})"
        fi
      fi
    done
  fi
  cid=$("${COMPOSE[@]}" ps -q haproxy 2>/dev/null | head -n1) || cid=""
  if [[ -n $cid && -f $pem && ! -L $pem ]]; then
    started=$(prep_container_started "$cid")
    sha=$(sha256sum -- "$pem" | cut -d' ' -f1)
    stamp=$(cat "$PREP_FOLLOWERS_STATE_DIR/haproxy-8443.loaded" 2>/dev/null || true)
    if [[ -n $started ]] && prep_newer_than "$pem" "$started" && [[ $stamp != "$cid $sha" ]]; then
      if "$DOCKER" kill -s USR2 "$cid" >/dev/null 2>&1; then
        reloaded=1
        install -d -m 0700 "$PREP_FOLLOWERS_STATE_DIR" 2>/dev/null || true
        printf '%s %s\n' "$cid" "$sha" >"$PREP_FOLLOWERS_STATE_DIR/haproxy-8443.loaded" 2>/dev/null || true
      else
        log "ERROR: HAProxy holds an older :8443 certificate and could not be reloaded (docker kill -s USR2 ${cid:0:12})"
      fi
    fi
  fi
  PREP_FOLLOWERS_SAID="Goblin restarted: ${restarted[*]:-none}; HAProxy :8443 $([[ -n $reloaded ]] && echo reloaded || echo unchanged)"
}

# --- Result of the final `compose up -d` (F-083, W1-G) ---------------------------------------
# HAProxy no longer waits for Envoy, so a box whose Envoy refuses to start (W1-A: no usable
# resolver, uncovered Docker subnet, stale config) keeps the device control plane :8443
# (HAProxy -> sidecar) and loses web proxying only. Enrolment :8010 is sidecar-a's own publish
# and never depended on Envoy or HAProxy.
# Nothing waits on HAProxy or Envoy any more, so `compose up` returns 0 when either is down:
# both are judged here whatever `up` returned.
#   0  all up, or only Envoy down while HAProxy is verified up and listening on :8443
#      ("WEB PROXY DOWN", the Envoy log line, "result: proxy-down"); amastan-stack.service
#      stays active and the Admin UI health page shows Envoy and edge_ready down;
#   1  (die) HAProxy missing, restarting, unhealthy or not listening on :8443; or compose up
#      failed and something other than Envoy is down, or nothing visibly is.
# Every appliance layout amastan-stack-up runs (Standard, Lite, Community) has a haproxy service.
# STACK_PREP_ENVOY_WAIT and STACK_PREP_WAIT_PROGRESS are resolved with the test-gated paths (W9-SEC1).

# One line per container: service|state|health|exitcode (health empty without a healthcheck).
prep_service_states() {
  "${COMPOSE[@]}" ps -a --format '{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}' 2>/dev/null || true
}

prep_is_envoy() { [[ $1 =~ ^envoy(-[a-z0-9]+)?$ ]]; }

# "envoy-a is restarting" / "envoy-a is running (unhealthy)"; empty when the row is fine.
# Pending (health starting) counts as not fine only when $2 is "final".
prep_row_problem() {
  local svc state health code
  IFS='|' read -r svc state health code <<<"$1"
  case $state in
    running)
      [[ $health == unhealthy || ($health == starting && $2 == final) ]] &&
        printf '%s is running (%s)' "$svc" "$health"
      ;;
    exited) [[ ${code:-0} == 0 ]] || printf '%s is exited (code %s)' "$svc" "$code" ;;
    *) printf '%s is %s' "$svc" "${state:-unknown}" ;;
  esac
  return 0
}

prep_service_cid() {
  "${COMPOSE[@]}" ps -a -q "$1" 2>/dev/null | head -n1 || true
}

# The line of the Envoy log that says why (entrypoint ERROR / Envoy critical), else its last line.
prep_envoy_reason() {
  local svc=$1 cid logs line
  cid=$(prep_service_cid "$svc")
  [[ -n $cid ]] || { printf 'no %s container' "$svc"; return 0; }
  logs=$("$DOCKER" logs --tail 200 "$cid" 2>&1) || logs=""
  line=$(grep -E 'ERROR|[Rr]efus|\[critical\]|\[error\]' <<<"$logs" | tail -n1) || line=""
  [[ -n $line ]] || line=$(grep -v '^[[:space:]]*$' <<<"$logs" | tail -n1) || line=""
  printf '%s (docker logs %s)' "${line:0:300}" "${cid:0:12}"
}

# HAProxy accepts on :8443 inside its container (bash /dev/tcp; the pinned image ships bash).
# Three tries, one second apart. A probe that cannot run counts as not listening.
prep_haproxy_listens() {
  local cid=$1 i
  for i in 1 2 3; do
    "$DOCKER" exec "$cid" timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8443' >/dev/null 2>&1 && return 0
    ((i == 3)) || sleep 1
  done
  return 1
}

# Wait (bounded) for every Envoy to be healthy and HAProxy's health to settle; say so.
# Sets PREP_ROWS to the last service states.
prep_wait_envoy() {
  local start=$SECONDS deadline=$((SECONDS + STACK_PREP_ENVOY_WAIT)) next_note row svc
  local pending looping said="" loop_polls=0 why
  next_note=$((SECONDS + STACK_PREP_WAIT_PROGRESS))
  while :; do
    PREP_ROWS=$(prep_service_states)
    pending="" looping=1 why=""
    while IFS= read -r row; do
      [[ -n $row ]] || continue
      svc=${row%%|*}
      if prep_is_envoy "$svc"; then
        [[ $row == "$svc|running|healthy|"* ]] && continue
        pending=1
        why="${why:+$why, }$(prep_row_problem "$row" final)"
        [[ $row == "$svc|restarting|"* || $row == "$svc|exited|"* ]] || looping=""
      elif [[ $svc == haproxy && $row == "haproxy|running|starting|"* ]]; then
        pending=1 looping=""
        why="${why:+$why, }haproxy health check still starting"
      fi
    done <<<"$PREP_ROWS"
    if [[ -z $pending ]]; then
      [[ -z $said ]] || log "Envoy healthy after $((SECONDS - start))s"
      return 0
    fi
    if [[ -z $said ]]; then
      said=1
      log "waiting up to ${STACK_PREP_ENVOY_WAIT}s for Envoy to be healthy (HAProxy and the device control plane :8443 do not wait for it)"
    fi
    # An Envoy that keeps exiting (W1-A refusal) will not get healthy by waiting longer.
    if [[ -n $looping ]]; then loop_polls=$((loop_polls + 1)); else loop_polls=0; fi
    if ((loop_polls >= 3)); then
      log "stopped waiting for Envoy after $((SECONDS - start))s: $why (it keeps exiting)"
      return 0
    fi
    if ((SECONDS >= deadline)); then
      log "Envoy not healthy after $((SECONDS - start))s: $why"
      return 0
    fi
    if ((SECONDS >= next_note)); then
      log "still waiting for Envoy ($((SECONDS - start))s of ${STACK_PREP_ENVOY_WAIT}s): $why"
      next_note=$((SECONDS + STACK_PREP_WAIT_PROGRESS))
    fi
    sleep "$STACK_PREP_POLL"
  done
}

amastan_stack_up_result() {
  local up_rc=$1 row svc p ha_row="" ha_cid sc_state="not running"
  local -a envoy_down=() envoy_up=() others=()
  PREP_ROWS=""
  prep_wait_envoy
  while IFS= read -r row; do
    [[ -n $row ]] || continue
    svc=${row%%|*}
    [[ $svc == haproxy ]] && ha_row=$row
    p=$(prep_row_problem "$row" final)
    [[ $svc == sidecar-a ]] && sc_state=${p:-up}
    if prep_is_envoy "$svc"; then
      if [[ -n $p ]]; then envoy_down+=("$svc|$p"); else envoy_up+=("$svc"); fi
    elif [[ -n $p ]]; then
      others+=("$p")
    fi
  done <<<"$PREP_ROWS"
  # HAProxy carries the device control plane :8443: down means a failed start, whatever `up` said.
  [[ -n $ha_row ]] || die "start failed — no haproxy container: the device control plane :8443 is down (see docker ps -a)"
  p=$(prep_row_problem "$ha_row" final)
  [[ -z $p ]] || die "start failed — $p: the device control plane :8443 is down (docker logs $(prep_service_cid haproxy | cut -c1-12))"
  ha_cid=$(prep_service_cid haproxy)
  [[ -n $ha_cid ]] && prep_haproxy_listens "$ha_cid" ||
    die "start failed — haproxy is running but not listening on :8443: the device control plane is down (docker logs ${ha_cid:0:12})"
  if ((up_rc != 0)) && ((${#others[@]} > 0 || ${#envoy_down[@]} == 0)); then
    local what="a service did not become healthy (see docker ps -a)"
    ((${#others[@]} == 0)) || what="$(IFS=';'; printf '%s' "${others[*]}" | sed 's/;/; /g')"
    ((${#envoy_down[@]} == 0)) || what="$what; also ${envoy_down[0]#*|}"
    die "compose up failed — $what"
  fi
  local e
  for e in "${envoy_down[@]}"; do
    svc=${e%%|*}
    log "WARNING: ${e#*|}: $(prep_envoy_reason "$svc")"
  done
  ((${#envoy_down[@]} > 0)) || return 0
  if ((${#envoy_up[@]} > 0)); then
    log "web proxy still up on ${envoy_up[*]}; HAProxy uses ${envoy_down[*]%%|*} again once it is healthy"
    return 0
  fi
  log "WEB PROXY DOWN: no Envoy is healthy, so web proxying is off (:80 answers 503, :443 is refused) until it is. HAProxy is up and keeps :8443 (device control plane, checked listening); enrolment :8010 is served by sidecar-a (sidecar-a: $sc_state). Envoy is picked up without a restart once it is healthy."
  log "result: proxy-down (the appliance is up; fix the Envoy error above)"
  return 0
}
