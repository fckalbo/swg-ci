#!/usr/bin/env bash
# One-shot MongoDB replica set initiation for Compose `ha-redundant` profile, and the content
# workers' own Mongo accounts (W3-K r4), on every start.
# F-132: the Mongo password never appears on mongosh's argv — use --password with no
# argument so mongosh reads it from stdin.
set -euo pipefail

RS="${MONGO_REPLICA_SET:-rs0}"
PRIMARY="${MONGO_RS_PRIMARY:-mongo-rs-0}"
MONGO_HOST="${MONGO_RS_CONNECT:-127.0.0.1}"
MONGO_URI="mongodb://${MONGO_HOST}:27017"
WAIT_ATTEMPTS="${MONGO_RS_WAIT_ATTEMPTS:-90}"
# Accounts are written on the PRIMARY: on the one-member set (standard/lite) that is this
# member; on the three-member HA set the driver finds it from the set's own member list.
if [[ "${MONGO_RS_SINGLE_MEMBER:-0}" == "1" ]]; then
  ACCOUNTS_URI="${MONGO_URI}"
else
  ACCOUNTS_URI="${MONGO_URI}/?replicaSet=${RS}"
fi

# F-131 (W3-K r4): the four content workers parse attacker-supplied files, so none signs in as
# root. Each has its own account (admin database) with one custom role that holds only the
# actions its code runs, on only the swg collections it uses: what the worker's own code reads
# or writes (find / insert / update; the mail engine also builds its own indexes and creates its
# two collections on a fresh box). W3-K r5: nothing else. The workers start with
# database.init_mongo_worker (sidecar/app/database.py), which builds no index and runs no
# migration, so no account holds createIndex on the appliance's collections or any right on
# the remote-browser sessions; the sidecar's full init_mongo builds the indexes as root.
# No built-in role, no other database, no cluster resource, no remove, no user or role admin.
# The passwords come from secrets/mongodb.env (this container's environment): mongosh reads
# them from process.env, never from its command line. Created on a fresh install, added on an
# upgrade (a box without the accounts), and set again on every start (password rotation).
# A missing or blank password stops this job with an ERROR that names its key (W3-K r5), before
# it signs in to Mongo: the workers would otherwise start and fail later with an unrelated
# sign-in error.
read -r -d '' CONTENT_ACCOUNTS_JSON <<'JSON' || true
{
  "database": "swg",
  "accounts": [
    {
      "service": "dlp-engine",
      "user": "swg_dlp_engine",
      "password_env": "MONGODB_DLP_ENGINE_PASSWORD",
      "role": "amastan_dlp_engine",
      "collections": {
        "dlp_policies": ["find"]
      }
    },
    {
      "service": "dlp-worker",
      "user": "swg_dlp_worker",
      "password_env": "MONGODB_DLP_WORKER_PASSWORD",
      "role": "amastan_dlp_worker",
      "collections": {
        "dlp_custom_rules": ["find"],
        "dlp_events": ["insert"],
        "dlp_exceptions": ["find"],
        "dlp_policies": ["find"]
      }
    },
    {
      "service": "saas-posture-worker",
      "user": "swg_saas_posture_worker",
      "password_env": "MONGODB_SAAS_POSTURE_WORKER_PASSWORD",
      "role": "amastan_saas_posture_worker",
      "collections": {
        "saas_posture_connectors": ["find", "insert", "update"],
        "saas_posture_findings": ["find", "insert", "update"],
        "saas_posture_inventory": ["find", "insert", "update"]
      }
    },
    {
      "service": "mail-engine",
      "user": "swg_mail_engine",
      "password_env": "MONGODB_MAIL_ENGINE_PASSWORD",
      "role": "amastan_mail_engine",
      "collections": {
        "mail_deliveries": ["createCollection", "createIndex", "find", "insert", "update"],
        "mail_settings": ["createCollection", "find", "insert", "update"],
        "mail_engine_status": ["createCollection", "find", "insert", "update"]
      }
    },
    {
      "service": "siem-exporter",
      "user": "swg_siem_exporter",
      "password_env": "MONGODB_SIEM_EXPORTER_PASSWORD",
      "role": "amastan_siem_exporter",
      "collections": {
        "admin_audit": ["changeStream", "find"],
        "admin_audit_checkpoints": ["changeStream", "find"],
        "dlp_cases": ["changeStream", "find"],
        "dlp_events": ["changeStream", "find"],
        "investigation_cases": ["changeStream", "find"],
        "notifications_inbox": ["changeStream", "find", "insert", "update"],
        "offline_heavy_actions": ["changeStream", "find"],
        "requests": ["changeStream", "find"],
        "siem_dead_letter": ["insert"]
      }
    }
  ]
}
JSON
export AMASTAN_CONTENT_ACCOUNTS="${CONTENT_ACCOUNTS_JSON}"

# Runs as root (password on stdin). Creates or updates each role, then each account.
read -r -d '' CONTENT_ACCOUNTS_JS <<'JS' || true
const spec = JSON.parse(process.env.AMASTAN_CONTENT_ACCOUNTS);
const admin = db.getSiblingDB('admin');
// Every password first: a missing one changes nothing and fails the job, naming its key.
const missing = spec.accounts.filter((a) => !(process.env[a.password_env] || '').trim());
if (missing.length) {
  missing.forEach((a) => print(`ERROR: ${a.password_env} is not set: the Mongo account of ${a.service} cannot be created`));
  quit(1);
}
let failed = 0;
for (const a of spec.accounts) {
  const pwd = process.env[a.password_env];
  const privileges = Object.keys(a.collections).sort().map((c) => ({
    resource: { db: spec.database, collection: c },
    actions: [...new Set(a.collections[c])].sort(),
  }));
  const roles = [{ role: a.role, db: 'admin' }];
  try {
    if (admin.getRole(a.role)) {
      admin.updateRole(a.role, { privileges, roles: [] });
    } else {
      admin.createRole({ role: a.role, privileges, roles: [] });
    }
    if (admin.getUser(a.user)) {
      admin.updateUser(a.user, { pwd, roles });
      print(`content account ${a.user} (${a.service}): updated`);
    } else {
      admin.createUser({ user: a.user, pwd, roles });
      print(`content account ${a.user} (${a.service}): created`);
    }
  } catch (e) {
    print(`ERROR: content account ${a.user} (${a.service}): ${e.codeName || e.name}: ${e.message}`);
    failed += 1;
  }
}
if (failed) { quit(1); }
JS

# Before anything signs in to Mongo: every account password is set (names only, never values).
require_content_account_passwords() {
  local key keys=0 missing=()
  while IFS= read -r key; do
    keys=$((keys + 1))
    [[ -n ${!key:-} && -n ${!key//[[:space:]]/} ]] || missing+=("$key")
  done < <(sed -n 's/.*"password_env": *"\([A-Z0-9_]*\)".*/\1/p' <<<"${CONTENT_ACCOUNTS_JSON}")
  if ((keys == 0)); then
    echo "ERROR: no content account password key found in the account list; refusing to go on unchecked" >&2
    return 1
  fi
  if ((${#missing[@]})); then
    for key in "${missing[@]}"; do
      echo "ERROR: ${key} is not set (secrets/mongodb.env): a content worker's Mongo account cannot be created; the stack start and the lab deploy mint it into the stack .env" >&2
    done
    return 1
  fi
}

# A missing password is already refused by require_content_account_passwords / the JS.
# Authentication failure against root must not be retried (wrong secret stays wrong).
# Everything else (connection blip, not-primary, election) is retried with backoff.
_content_accounts_auth_failure() {
  local msg="$1"
  grep -qiE 'AuthenticationFailed|authentication failed|auth(entication)? failed|not authorized|Unauthorized' <<<"${msg}"
}

ensure_content_accounts() {
  echo "==> Ensuring the content workers' Mongo accounts (never root)"
  # Five attempts over about 30 s of backoff (2+4+6+8 between tries); sleep is real in
  # production and a PATH stub in the unit tests.
  local attempts=5 attempt=1 out rc delay
  while ((attempt <= attempts)); do
    rc=0
    out="$(mongosh_auth "${ACCOUNTS_URI}" --eval "${CONTENT_ACCOUNTS_JS}" 2>&1)" || rc=$?
    if [[ -n "${out}" ]]; then
      printf '%s\n' "${out}"
    fi
    if [[ "${rc}" -eq 0 ]]; then
      return 0
    fi
    if _content_accounts_auth_failure "${out}"; then
      echo "ERROR: the content workers' Mongo accounts could not be set (authentication failure; see the lines above)" >&2
      return 1
    fi
    if ((attempt == attempts)); then
      break
    fi
    delay=$((attempt * 2))
    echo "==> Content account upsert failed (transient); retry ${attempt}/${attempts} in ${delay}s" >&2
    sleep "${delay}"
    attempt=$((attempt + 1))
  done
  echo "ERROR: the content workers' Mongo accounts could not be set after ${attempts} attempts (see the lines above)" >&2
  return 1
}

mongosh_auth() {
  # Password on stdin; -p / --password with no value makes mongosh prompt (never argv).
  printf '%s\n' "${MONGODB_ROOT_PASSWORD}" | mongosh --quiet \
    --username "${MONGODB_ROOT_USER}" \
    --password \
    --authenticationDatabase admin \
    "$@"
}

if [[ -n "${MONGODB_ROOT_USER:-}" && -n "${MONGODB_ROOT_PASSWORD:-}" ]]; then
  # W3-K r5: fail here, naming the key, not later in a worker with an unrelated sign-in error.
  require_content_account_passwords || exit 1
  if mongosh_auth \
    "${MONGO_URI}" \
    --eval 'try{const s=rs.status(); if(s.ok){print(s.members.find(m=>m.stateStr==="PRIMARY")?.name||"PRIMARY"); quit(0)}}catch(e){quit(1)}' \
    >/dev/null 2>&1; then
    echo "==> Replica set already has PRIMARY (authenticated check)"
    mongosh_auth \
      "${MONGO_URI}" \
      --eval 'rs.status().members.forEach(m => print(m.name + " " + m.stateStr))'
    # Restart, and the first start after an upgrade (a box without the accounts).
    ensure_content_accounts || exit 1
    exit 0
  fi
fi

echo "==> Waiting for ${MONGO_HOST} (up to $((WAIT_ATTEMPTS * 2))s)"
ready=0
for _ in $(seq 1 "$WAIT_ATTEMPTS"); do
  if mongosh --quiet "${MONGO_URI}" --eval 'db.adminCommand("ping").ok' >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [[ "$ready" -ne 1 ]]; then
  echo "ERROR: ${PRIMARY} did not respond to ping" >&2
  exit 1
fi

echo "==> Initiating replica set ${RS} (localhost exception via mongo-rs-0 network)"
if [[ "${MONGO_RS_SINGLE_MEMBER:-0}" == "1" ]]; then
  # Standard/lite layout: one-member RS so change streams still work (doc 24 §A1).
  MEMBERS_JS="{ _id: 0, host: 'mongo-rs-0:27017' }"
  echo "    single-member mode (MONGO_RS_SINGLE_MEMBER=1)"
else
  MEMBERS_JS="{ _id: 0, host: 'mongo-rs-0:27017' }, { _id: 1, host: 'mongo-rs-1:27017' }, { _id: 2, host: 'mongo-rs-2:27017' }"
fi
mongosh --quiet "${MONGO_URI}" --eval "
try {
  const st = rs.status();
  if (st.ok) { print('already initiated'); quit(0); }
} catch (e) {}
rs.initiate({
  _id: '${RS}',
  members: [
    ${MEMBERS_JS}
  ],
  settings: {
    electionTimeoutMillis: 15000,
    catchUpTakeoverDelayMillis: 60000,
  },
});
"

echo "==> Waiting for PRIMARY"
for _ in $(seq 1 60); do
  state="$(mongosh --quiet "${MONGO_URI}" --eval "
    try {
      const s = rs.status();
      const m = s.members.find(x => x.stateStr === 'PRIMARY');
      print(m ? m.name : '');
    } catch (e) { print(''); }
  " 2>/dev/null || true)"
  if [[ -n "$state" ]]; then
    echo "PRIMARY elected: $state"
    break
  fi
  sleep 2
done

echo "==> Replica set status"
mongosh --quiet "${MONGO_URI}" --eval 'rs.status().members.forEach(m => print(m.name + " " + m.stateStr))'

if [[ -n "${MONGODB_ROOT_USER:-}" && -n "${MONGODB_ROOT_PASSWORD:-}" ]]; then
  echo "==> Ensuring root user ${MONGODB_ROOT_USER} exists"
  MONGODB_ROOT_USER="${MONGODB_ROOT_USER}" MONGODB_ROOT_PASSWORD="${MONGODB_ROOT_PASSWORD}" \
  mongosh --quiet "${MONGO_URI}" --eval "
const user = process.env.MONGODB_ROOT_USER;
const pwd = process.env.MONGODB_ROOT_PASSWORD;
if (!user || !pwd) { quit(1); }
// Unauthenticated over the localhost exception: on MongoDB 8 it allows only
// createUser (usersInfo/getUser is refused), so create and accept \"exists\".
try {
  db.getSiblingDB('admin').createUser({
    user: user,
    pwd: pwd,
    roles: [{ role: 'root', db: 'admin' }],
  });
  print('created root user');
} catch (e) {
  if (e.code === 51003 || /already exists/.test(String(e.message))) {
    print('root user already exists');
  } else {
    throw e;
  }
}
"
  # Fresh install: root exists now; the localhost exception is closed, so sign in as root.
  ensure_content_accounts || exit 1
else
  echo "WARNING: MONGODB_ROOT_USER / MONGODB_ROOT_PASSWORD not set: the content workers' Mongo accounts were not created" >&2
fi
