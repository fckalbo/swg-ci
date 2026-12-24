#!/usr/bin/env bash
# Deploy Phase 9 HA stack on KVM lab appliance (single dev + test profile).
#   Proxy :80 / :443  ·  Sidecar-a admin :8010  ·  4 sidecars a–d
# Prefer: ./scripts/appliance/deploy-appliance.sh --layout ha  (writes /etc/amastan/runtime.env).
# This script remains the HA implementation; deploy-appliance.sh execs it for --layout ha.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"
LAB="${LAB:-swg@192.168.122.78}"
REMOTE_DIR="${REMOTE_DIR:-/home/swg/swg-project}"
# lab-appliance.yml is last so its redis/mongodb profile pins win over ha-data
# (`redis: profiles: [single, ha-sp]` would otherwise keep leftover redis-1 eligible).
HA_COMPOSE='docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile ha-redundant --profile email'
HA_COMPOSE="${SWG_COMPOSE_CMD_OVERRIDE:-${HA_COMPOSE}}"

deploy_ha_on_appliance() {
  set -euo pipefail
  cd "${REMOTE_DIR}"
  ADMIN_UI_SCHEME="$(amastan_admin_ui_scheme)"
  export ADMIN_UI_SCHEME

  if [[ -f "${REMOTE_DIR}/scripts/appliance/lib-modules.sh" ]]; then
    # shellcheck disable=SC1091
    source "${REMOTE_DIR}/scripts/appliance/lib-modules.sh"
    if [[ -n "${SWG_COMPOSE_CMD_OVERRIDE:-}" ]]; then
      HA_COMPOSE="${SWG_COMPOSE_CMD_OVERRIDE}"
    fi
    amastan_apply_modules_to_compose "${SWG_LAYOUT:-ha}" "${SWG_DEPLOY_MODULES:-}"
  fi
  HA_COMPOSE="$(amastan_compose_for_admin_ui_scheme "${HA_COMPOSE}" "${ADMIN_UI_SCHEME}")"

  # Runtime Envoy/Wasm artifacts live under config/generated/ (gitignored). Dirty tracked trees block deploy.
  local _dirty
  _dirty="$(git status --porcelain --untracked-files=no -- . 2>/dev/null)"
  if [[ -n "${_dirty}" && "${SWG_ALLOW_DIRTY_DEPLOY:-0}" != "1" ]]; then
    echo "ERROR: modified tracked files — commit or stash before deploy (or SWG_ALLOW_DIRTY_DEPLOY=1)" >&2
    echo "${_dirty}" >&2
    exit 1
  fi

  [[ -f bin/pilot-connect ]] && chmod +x bin/pilot-connect
  find scripts -name '*.sh' -exec chmod +x {} + 2>/dev/null || true

  echo "==> Management vs data LAN IPs (do not collapse .79 into .78)"
  chmod +x scripts/appliance/rewrite-appliance-lan-ip.sh
  # Two libvirt nets: virbr0 192.168.122.0/24 (DHCP .78 mgmt + secondary .79 data
  # on the same MAC) and virbr-data 192.168.123.0/24 (no leases — do not invent
  # 123.x). Wasm/Goblin hop/CLI stay on SWG_DATA_IP (.79).
  ./scripts/appliance/rewrite-appliance-lan-ip.sh
  if [[ -f "${REMOTE_DIR}/config/dynamic/appliance-lan-ip.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${REMOTE_DIR}/config/dynamic/appliance-lan-ip.env"
    set +a
    echo "SWG_MGMT_IP=${SWG_MGMT_IP:-} SWG_DATA_IP=${SWG_DATA_IP:-}"
  fi

  # The two token steps complete the .env, then secrets/<service>.env are written from it:
  # both before the first docker compose call of this deploy, which is in the legacy teardown
  # just below. Every compose file names those files as required env_file entries; without
  # them the teardown's compose calls fail (silenced there) and the old stacks stay up.
  # Only files are written here: ownership (prep_dirs) stays further down, and no listen
  # address changes (mgmt/data roles stay separate; :8010 stays plain HTTP).
  echo "==> DLP engine internal token (.env mode 600; value never printed)"
  chmod +x scripts/ops/ensure-dlp-engine-token.sh
  ./scripts/ops/ensure-dlp-engine-token.sh
  echo "==> cert-rotator API token (.env mode 600; value never printed)"
  chmod +x scripts/ops/ensure-cert-rotator-token.sh
  ./scripts/ops/ensure-cert-rotator-token.sh
  echo "==> secrets/*.env (per-service env files, before any compose call)"
  (
    ROOT="${REMOTE_DIR}"
    DOCKER="${DOCKER:-docker}"
    log() { echo "$*"; }
    die() { echo "ERROR: $*" >&2; exit 1; }
    # shellcheck disable=SC1091
    source "${REMOTE_DIR}/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    # W2-L: a box that pre-dates SWG_SSO_ENABLED always ran Keycloak. The same upgrade default
    # as stack start (=1, added once, never over an existing line), so that the sidecars and
    # the Keycloak this deploy keeps running agree.
    prep_ensure_upgrade_defaults
    # W3-K r5: the content workers' Mongo account passwords (as stack start), then the check
    # that fails naming a missing key; without them the workers get no Mongo sign-in.
    prep_ensure_mongo_worker_passwords
    prep_require_mongo_worker_passwords
    prep_write_service_secrets
  )

  echo "==> remove legacy evaluation / test / staging stacks"
  ./scripts/appliance/lab-teardown-legacy-stacks.sh

  echo "==> Mongo RS keyfile"
  if [[ -d config/mongo/keyfile ]]; then
    echo "WARN: config/mongo/keyfile is a directory; removing (Docker volume artifact)" >&2
    rm -rf config/mongo/keyfile 2>/dev/null || \
      docker run --rm -v "${REMOTE_DIR}/config/mongo:/mongo" alpine rm -rf /mongo/keyfile
  fi
  if [[ ! -f config/mongo/keyfile ]]; then
    chmod +x scripts/runtime/generate-mongo-keyfile.sh
    ./scripts/runtime/generate-mongo-keyfile.sh
  fi

  echo "==> JWT public key (sidecar verifies admin Bearer tokens)"
  if [[ ! -f config/jwt/public.pem ]] && [[ -f config/jwt/private.pem ]]; then
    openssl rsa -in config/jwt/private.pem -pubout -out config/jwt/public.pem
    chmod 644 config/jwt/public.pem
    echo "Generated config/jwt/public.pem from private.pem"
  fi

  echo "==> Sidecar TLS leaf for HAProxy :8443 (HTTP :8010 stays)"
  chmod +x scripts/appliance/ensure-sidecar-8443-cert.sh
  ./scripts/appliance/ensure-sidecar-8443-cert.sh

  echo "==> Endpoint agent packages (Windows/Linux/macOS admin download)"
  chmod +x scripts/appliance/ensure-endpoint-agent-packages.sh scripts/appliance/ensure-windows-agent-package.sh
  ./scripts/appliance/ensure-endpoint-agent-packages.sh

  echo "==> Feature profiles (S8: a feature that is off is not started and does not listen)"
  # Flag value: exported env first, else the appliance .env (that key only; .env is not sourced).
  _flag_on() {
    local v="${!1:-}"
    [[ -z "${v}" && -f "${REMOTE_DIR}/.env" ]] && v="$(sed -n "s/^${1}=//p" "${REMOTE_DIR}/.env" | tail -1 | tr -d '"'"'"' \r')"
    [[ "${v,,}" =~ ^(1|true|yes)$ ]]
  }
  local _prof _flag _svcs
  FEATURE_PROFILES_OFF=()
  for _prof in "ztna:FF_ZTNA_ENABLED:pomerium ztna-demo-app" "dns:FF_DNS_BLOCKING_ENABLED:blocky" \
               "opa:FF_OPA_ENABLED:opa" "lab-sinks:SWG_LAB_SINKS:alert-webhook-sink" \
               "mail:FF_MAIL_ENGINE_ENABLED:mail-engine" "lab-mail:SWG_LAB_MAIL:mailpit" \
               "metrics-push:SWG_METRICS_PUSH_ENABLED:metrics-push"; do
    IFS=: read -r _p _flag _svcs <<<"${_prof}"
    if _flag_on "${_flag}"; then
      HA_COMPOSE="${HA_COMPOSE} --profile ${_p}"
      echo "    ${_p}: on (${_flag})"
    else
      FEATURE_PROFILES_OFF+=("${_p}:${_svcs}")
      echo "    ${_p}: off (${_flag} not true) — will stop/remove: ${_svcs}"
    fi
  done

  # Mail engine (doc 21 §6): sidecars reach it only when the profile runs; the internal token is
  # generated once into .env (never printed). Lab: first-boot outbound goes to Mailpit.
  if _flag_on FF_MAIL_ENGINE_ENABLED; then
    if ! grep -q '^MAIL_ENGINE_TOKEN=.\+' "${REMOTE_DIR}/.env" 2>/dev/null; then
      printf 'MAIL_ENGINE_TOKEN=%s\n' "$(openssl rand -hex 32)" >>"${REMOTE_DIR}/.env"
      echo "    mail: generated MAIL_ENGINE_TOKEN in .env"
    fi
    export MAIL_ENGINE_TOKEN="$(sed -n 's/^MAIL_ENGINE_TOKEN=//p' "${REMOTE_DIR}/.env" | tail -1 | tr -d '"'"'"' \r')"
    export MAIL_ENGINE_URL="http://mail-engine:8000"
    if _flag_on SWG_LAB_MAIL; then
      export MAIL_BOOTSTRAP_SMTP_HOST=mailpit MAIL_BOOTSTRAP_SMTP_PORT=1025 \
        MAIL_BOOTSTRAP_SMTP_FROM=swg-lab@amastan.test MAIL_BOOTSTRAP_SMTP_STARTTLS=false
      echo "    mail: lab outbound default = Mailpit (SWG_LAB_MAIL=1)"
    fi
    # ME-4: inbound mail moves into the engine; email-ingester stops (2525 served once, same volumes).
    if _flag_on FF_MAIL_ENGINE_INBOUND; then
      HA_COMPOSE="${HA_COMPOSE/ --profile email/} -f docker-compose.mail-inbound.yml"
      FEATURE_PROFILES_OFF+=("email:email-ingester")
      echo "    mail: inbound in the engine (FF_MAIL_ENGINE_INBOUND) — email-ingester will stop"
    fi
    # Reports go through the engine; the lab-only Python smtpd sink is no longer needed.
    FEATURE_PROFILES_OFF+=("appliance:mail-processing-sidecar")
  else
    export MAIL_ENGINE_URL=""
  fi

  # S9: Alertmanager delivers to ALERT_WEBHOOK_URL (customer SIEM / Teams / webhook) or Slack.
  # The lab sink is used only when it actually runs; never point Alertmanager at a missing host.
  _alert_url="${ALERT_WEBHOOK_URL:-}"
  [[ -z "${_alert_url}" && -f "${REMOTE_DIR}/.env" ]] && _alert_url="$(sed -n 's/^ALERT_WEBHOOK_URL=//p' "${REMOTE_DIR}/.env" | tail -1 | tr -d '"'"'"' \r')"
  _slack="${SLACK_WEBHOOK_URL:-}"
  [[ -z "${_slack}" && -f "${REMOTE_DIR}/.env" ]] && _slack="$(sed -n 's/^SLACK_WEBHOOK_URL=//p' "${REMOTE_DIR}/.env" | tail -1)"
  if [[ -z "${_alert_url}" ]] && _flag_on SWG_LAB_SINKS; then
    export ALERT_WEBHOOK_URL="http://alert-webhook-sink:9098/alerts"
    echo "    alerts: lab webhook sink (SWG_LAB_SINKS=1)"
  elif [[ -z "${_alert_url}" && -z "${_slack}" ]]; then
    echo "WARN: no alert receiver configured (set ALERT_WEBHOOK_URL or SLACK_WEBHOOK_URL) — alerts stay in Alertmanager UI only" >&2
  else
    echo "    alerts: configured receiver"
  fi

  echo "==> build HA stack"
  export SWG_ML_DISABLED=${SWG_ML_DISABLED:-1}
  # Capacity pack overlay (workers / RBI / mem hints) — avoid reset to compose defaults (R-A01).
  if [[ -f "${REMOTE_DIR}/config/sku/active.env" ]]; then
    echo "==> sourcing config/sku/active.env for compose interpolation"
    set -a
    # shellcheck disable=SC1091
    source "${REMOTE_DIR}/config/sku/active.env"
    set +a
  elif [[ -n "${SWG_SKU_DEFAULT:-}" && -f "${REMOTE_DIR}/config/sku/sku-${SWG_SKU_DEFAULT}.env" ]]; then
    echo "==> sourcing config/sku/sku-${SWG_SKU_DEFAULT}.env (SWG_SKU_DEFAULT)"
    set -a
    # shellcheck disable=SC1090
    source "${REMOTE_DIR}/config/sku/sku-${SWG_SKU_DEFAULT}.env"
    set +a
  fi

  # W2-K2: same ownership + per-service secrets steps as stack-prepare before any
  # compose up. Token file is written by ensure-cert-rotator-token above (before the legacy
  # teardown, with a first write of secrets/*.env; written again here after the steps that
  # may add keys to .env). Does not
  # change listen addresses (mgmt/data roles stay separate; :8010 stays plain HTTP).
  echo "==> stack-prepare ownership + secrets/*.env (lab)"
  ROOT="${REMOTE_DIR}"
  DOCKER="${DOCKER:-docker}"
  log() { echo "$*"; }
  die() { echo "ERROR: $*" >&2; exit 1; }
  # shellcheck disable=SC1091
  source "${REMOTE_DIR}/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
  prep_dirs
  prep_ensure_mongo_worker_passwords
  prep_require_mongo_worker_passwords
  prep_write_service_secrets
  # W9-1e: the management egress (docs/design/w9-1-siem-tls.md §14.15-§14.18). The prep decides
  # the switch (lab marker: off; else the host firewall must verify: on); the step strips every
  # form of the overlay and appends it last only when on; the gate renders the final argv and
  # refuses a model that disagrees with the switch. Last argv change, before its first use.
  prep_require_host_firewall
  HA_COMPOSE="$(amastan_mgmt_egress_argv "${HA_COMPOSE}")"
  # W2-PF3: named volumes made while the product ran as root (their names carry this deploy's
  # project prefix, read from its own compose command). Needs root on the host: when the deploy
  # runs without it, each volume it cannot take over is named in an ERROR line.
  read -r -a COMPOSE <<<"${HA_COMPOSE}"
  amastan_mgmt_egress_gate "${COMPOSE[@]}"
  prep_mgmt_egress_subnet
  prep_nonroot_volume_ownership || true

  echo "==> Render Envoy runtime configs (templates → config/generated/)"
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx swg-project-sidecar-a-1; then
    ./scripts/appliance/sync-envoy-wasm-from-sidecar.sh --prepare-only
  elif [[ -f "${REMOTE_DIR}/config/generated/wasm_plugin_config.json" ]]; then
    python3 "${REMOTE_DIR}/scripts/runtime/render-envoy-configs.py" --root "${REMOTE_DIR}"
  else
    echo "    envoy render: deferred until sidecar-a policy snapshot (first boot)"
  fi

  # W2-N: rebuild derived Envoy when the image label does not match Dockerfile.envoy + entrypoint.
  # shellcheck source=scripts/appliance/lib-envoy-image-build.sh
  source "${REMOTE_DIR}/scripts/appliance/lib-envoy-image-build.sh"
  amastan_ensure_envoy_images "${REMOTE_DIR}" swg-project envoy-a envoy-b

  # W9-1e R4k: the gate again, right before the first build/up (the render and image steps
  # above ran in between).
  amastan_mgmt_egress_gate "${COMPOSE[@]}"
  # Let docker-compose read mem limits from .env (do not override with old defaults here).
  ${HA_COMPOSE} build sidecar-a sidecar-b sidecar-c sidecar-d dlp-worker dlp-engine saas-posture-worker siem-exporter admin-ui
  # Profile services built from the sidecar image must be rebuilt too, or they keep an old image.
  if _flag_on FF_MAIL_ENGINE_ENABLED; then ${HA_COMPOSE} build mail-engine; fi
  # FA-075: only force-recreate redis stack when SWG_FORCE_RECREATE=1
  # ME-4: email-ingester must release port 2525 before mail-engine (inbound) binds it.
  if _flag_on FF_MAIL_ENGINE_ENABLED && _flag_on FF_MAIL_ENGINE_INBOUND; then
    ${HA_COMPOSE} --profile email rm -s -f email-ingester >/dev/null 2>&1 || true
  fi

  if [[ "${SWG_FORCE_RECREATE:-0}" == "1" ]]; then
    ${HA_COMPOSE} up -d --force-recreate redis-master redis-replica redis-sentinel-1 redis-sentinel-2 redis-sentinel-3
  else
    ${HA_COMPOSE} up -d redis-master redis-replica redis-sentinel-1 redis-sentinel-2 redis-sentinel-3
  fi

  echo "==> Start sidecar prerequisites and prepare private Envoy configs"
  ${HA_COMPOSE} up -d sidecar-a
  ./scripts/appliance/sync-envoy-wasm-from-sidecar.sh --prepare-only

  echo "==> Prometheus sidecar scrape token (METRICS_REQUIRE_AUTH)"
  chmod +x scripts/ops/ensure-prometheus-metrics-token.sh
  ./scripts/ops/ensure-prometheus-metrics-token.sh

  echo "==> Email ingester classify JWT"
  chmod +x scripts/ops/ensure-email-ingester-token.sh
  ./scripts/ops/ensure-email-ingester-token.sh
  export EMAIL_CLASSIFY_BEARER="$(tr -d '\n' < monitoring/prometheus/secrets/email_classify_bearer_token)"

  # Self-licensing is lab-only. Customer / sealed boxes activate a vendor token
  # (Admin UI → Billing, or PUT /admin/license/activate); deploy never mints.
  # Lab opt-in: export SWG_LAB_SELF_LICENSE=1 or put it in the appliance .env.
  if [[ -z "${SWG_LAB_SELF_LICENSE:-}" && -f "${REMOTE_DIR}/.env" ]]; then
    SWG_LAB_SELF_LICENSE="$(sed -n 's/^SWG_LAB_SELF_LICENSE=//p' "${REMOTE_DIR}/.env" | tail -1 | tr -d '"'"'"' \r')"
  fi
  if [[ "${SWG_LAB_SELF_LICENSE:-0}" == "1" ]] && command -v python3 >/dev/null 2>&1; then
    echo "==> Lab license (SWG_LAB_SELF_LICENSE=1: self-mint with lab key)"
    LIC_TOKEN="$(python3 scripts/identity/e2e_mint_license_token.py | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' || true)"
    ADMIN_TOKEN="$(python3 scripts/identity/generate_jwt.py --sub lab-deploy --tenant_id global --roles superadmin 2>/dev/null | tail -n1)"
    if [[ -n "${LIC_TOKEN}" && -n "${ADMIN_TOKEN}" ]]; then
      curl -sf -X PUT "http://127.0.0.1:8010/admin/license/activate" \
        -H @"$(amastan_bearer_hdr "${ADMIN_TOKEN}")" \
        -H "Content-Type: application/json" \
        -d "{\"token\":\"${LIC_TOKEN}\"}" >/dev/null \
        && echo "license activated (lab self-mint)" || echo "WARN: license activate failed (email classify may 402)"
    else
      echo "WARN: lab self-mint failed (missing lab key?) — licence unchanged"
    fi
  else
    echo "==> License: not self-minting (SWG_LAB_SELF_LICENSE!=1); keeping the activated vendor licence"
  fi

  if declare -F amastan_module_enabled >/dev/null 2>&1 && amastan_module_enabled rbi; then
    echo "==> Goblin RBI (render appliance.env + host firewall, before stack up)"
    chmod +x scripts/goblin/render-appliance-env.sh scripts/goblin/install-host-firewall.sh
    ./scripts/goblin/render-appliance-env.sh || {
      echo "ERROR: render-appliance-env.sh failed — refusing deploy with rbi on" >&2
      exit 1
    }
    _gob_env="${GOBLIN_ENV_FILE:-/etc/goblin/appliance.env}"
    if [[ ! -f "${_gob_env}" && -f "${REMOTE_DIR}/config/goblin/appliance.env" ]]; then
      _gob_env="${REMOTE_DIR}/config/goblin/appliance.env"
    fi
    if [[ -f "${_gob_env}" ]]; then
      set -a
      # shellcheck disable=SC1090
      source "${_gob_env}"
      set +a
      export GOBLIN_ENV_FILE="${_gob_env}"
    fi
    if command -v sudo >/dev/null 2>&1; then
      sudo "${REMOTE_DIR}/scripts/goblin/install-host-firewall.sh" \
        || echo "WARN: goblin host firewall install failed — sessions may 503 until fixed" >&2
    else
      echo "WARN: sudo missing — skip goblin host firewall install" >&2
    fi
    echo "    build goblin-control then goblin-runner (sequential)"
    ${HA_COMPOSE} build goblin-control
    ${HA_COMPOSE} build goblin-runner
  else
    echo "    Goblin RBI: skipped (rbi module off)"
  fi

  ${HA_COMPOSE} build email-ingester 2>/dev/null || true

  if [[ "${SWG_FORCE_RECREATE:-0}" == "1" ]]; then
    ${HA_COMPOSE} up -d --force-recreate
  else
    ${HA_COMPOSE} up -d
  fi

  # S8: containers of switched-off features keep running after `up -d` (compose ignores inactive
  # profiles), so stop and remove them explicitly. No volumes are removed.
  for _prof in "${FEATURE_PROFILES_OFF[@]}"; do
    IFS=: read -r _p _svcs <<<"${_prof}"
    # shellcheck disable=SC2086
    ${HA_COMPOSE} --profile "${_p}" rm -s -f ${_svcs} >/dev/null 2>&1 || true
  done

  # W9-6 P3-FOLD: a failed prune is never swallowed. Its exit is kept, the rest of the deploy still
  # runs (the stack stays whole), and the deploy ends non-zero below; Health shows "not applied".
  module_prune_rc=0
  if declare -F amastan_stop_module_services_off >/dev/null 2>&1; then
    amastan_stop_module_services_off "${SWG_LAYOUT:-ha}" "${SWG_DEPLOY_MODULES:-}" || module_prune_rc=$?
  fi

  echo "==> Observability HA (prometheus; grafana only when obs_full module on)"
  ${HA_COMPOSE} up -d prometheus_ha
  if declare -F amastan_module_enabled >/dev/null 2>&1 && amastan_module_enabled obs_full; then
    ${HA_COMPOSE} up -d grafana_ha
  else
    echo "    grafana_ha: skipped (obs_full module off)"
  fi

  if [[ -x "${REMOTE_DIR}/scripts/appliance/assert-admin-ui-plane-isolation.sh" ]]; then
    "${REMOTE_DIR}/scripts/appliance/assert-admin-ui-plane-isolation.sh"
  fi

  echo "==> Admin UI (scheme=${ADMIN_UI_SCHEME})"
  ${HA_COMPOSE} up -d --build admin-ui

  if [[ -x "${REMOTE_DIR}/scripts/appliance/assert-admin-ui-plane-isolation.sh" ]]; then
    "${REMOTE_DIR}/scripts/appliance/assert-admin-ui-plane-isolation.sh"
  fi

  echo "==> Ensure Redis Sentinels running (sidecar dependency)"
  ${HA_COMPOSE} up -d redis-sentinel-1 redis-sentinel-2 redis-sentinel-3 2>/dev/null || true
  # Single-profile redis-1 is not in appliance profiles; drop leftovers compose `up` will not stop.
  docker rm -f swg-project-redis-1 >/dev/null 2>&1 || true

  if declare -F amastan_module_enabled >/dev/null 2>&1 && amastan_module_enabled rbi; then
    echo "==> Goblin RBI post-up"
    grep -q 'GOBLIN_HOP_URL' docker-compose.lab-appliance.yml \
      && echo "    OK: sidecar hop defaults present" \
      || echo "WARN: GOBLIN_HOP_URL missing from compose overlay"
    if [[ -x "${REMOTE_DIR}/scripts/goblin/verify-appliance.sh" ]]; then
      "${REMOTE_DIR}/scripts/goblin/verify-appliance.sh" \
        || echo "WARN: verify-appliance.sh reported failures (see above)" >&2
    fi
  fi
  echo "==> Post-deploy proxy + Wasm sync"
  "${REMOTE_DIR}/scripts/appliance/lab-appliance-ensure-proxy.sh" || true

  echo "==> Envoy admin on compose network (system-health edge_ready)"
  chmod +x scripts/appliance/apply-dataplane-health-oracle.sh
  if grep -A6 '^admin:' config/generated/envoy-a.yaml | grep -q '127.0.0.1'; then
    ./scripts/appliance/apply-dataplane-health-oracle.sh \
      || echo "WARN: envoy admin bind patch failed" >&2
  else
    echo "OK: envoy-a admin already 0.0.0.0 (host 9901 stays 127.0.0.1)"
  fi

  echo "==> Keycloak realm bootstrap"
  ${HA_COMPOSE} up keycloak-init || echo "WARN: keycloak-init failed (see docker logs swg-project-keycloak-init-1)"

  sudo scripts/runtime/sync-host-agent-env.sh || scripts/runtime/sync-host-agent-env.sh || true

  echo "==> Record deploy manifest (git SHA + image digests)"
  chmod +x scripts/appliance/record-deploy-manifest.sh
  HA_COMPOSE="${HA_COMPOSE}" STAMP="$(date +%Y%m%d-%H%M%S)" ./scripts/appliance/record-deploy-manifest.sh

  # R-A01: full HA up can still leave workers at overlay defaults if env was missing mid-deploy.
  # Re-apply persisted SKU so GUNICORN_WORKERS / GOBLIN_LICENCE_MAX_SESSIONS match active.env.
  if [[ -f "${REMOTE_DIR}/config/sku/active.env" ]]; then
    echo "==> Re-apply active SKU overlay (R-A01)"
    chmod +x scripts/ops/amastanctl
    ./scripts/ops/amastanctl apply-sku --from-active --apply --confirm \
      || echo "WARN: amastanctl apply-sku --from-active failed" >&2
  elif [[ -n "${SWG_SKU_DEFAULT:-}" ]]; then
    echo "==> Apply SWG_SKU_DEFAULT=${SWG_SKU_DEFAULT}"
    chmod +x scripts/ops/amastanctl
    ./scripts/ops/amastanctl apply-sku "${SWG_SKU_DEFAULT}" --apply --confirm \
      || echo "WARN: amastanctl apply-sku ${SWG_SKU_DEFAULT} failed" >&2
  fi

  # Doc 24 §A3: persist compose argv + MAIL/ALERT so reboot recover does not drop them.
  if [[ -f "${REMOTE_DIR}/scripts/appliance/lib-runtime-env.sh" ]]; then
    # shellcheck disable=SC1091
    source "${REMOTE_DIR}/scripts/appliance/lib-runtime-env.sh"
    amastan_write_runtime_env "${SWG_LAYOUT:-ha}" "${HA_COMPOSE}" \
      || echo "WARN: runtime.env write failed — reboot recover may miss MAIL_ENGINE_URL" >&2
  fi
  if ((module_prune_rc != 0)); then
    echo "ERROR: deploy finished, but switched-off modules and Use my monitoring are not applied: stopping them failed (exit ${module_prune_rc}, see above). Fix it and re-run the deploy." >&2
    return 1
  fi
}

if [[ "$(cd "$ROOT" && pwd)" == "$(cd "$REMOTE_DIR" 2>/dev/null && pwd)" ]]; then
  echo "==> deploy on local appliance (${REMOTE_DIR})"
  command -v go >/dev/null 2>&1 && (cd "${ROOT}/pilot-connector" && GOOS=linux GOARCH=amd64 go build -o "${ROOT}/bin/pilot-connect" .) || true
  make -C "${ROOT}" build-wasm-filter 2>/dev/null || true
  deploy_ha_on_appliance
  echo "==> audit-rebuild live contracts"
if [[ -f tests/audit-rebuild/test_live_contracts.py ]]; then
  AUDIT_LIVE=1 .venv/bin/pytest tests/audit-rebuild/ -q --tb=line || {
    echo "WARN: tests/audit-rebuild failed — investigate before pilot use" >&2
  }
else
  echo "WARN: tests/audit-rebuild missing" >&2
fi
echo "deploy-lab-appliance-ha: done — single HA stack :80 / :8010 (dev + test)"
  echo "Post-reboot recovery: ./scripts/appliance/recover-appliance-after-reboot.sh"
  echo "Install @reboot systemd: sudo ./scripts/appliance/install-recover-appliance-service.sh"
  exit 0
fi

export PATH="${HOME}/.local/go/bin:${PATH}"
command -v go >/dev/null 2>&1 && (cd "${ROOT}/pilot-connector" && GOOS=linux GOARCH=amd64 go build -o "${ROOT}/bin/pilot-connect" .) || true
make -C "${ROOT}" build-wasm-filter 2>/dev/null || true

rsync -az \
  --exclude '.git' --exclude '.env' --exclude '.env.*' --exclude 'node_modules' \
  --exclude '.venv' --exclude '.venv-test' --exclude 'sidecar-cache' --exclude '__pycache__' \
  --exclude 'config/generated/' \
  --exclude 'target' --exclude 'presentation.zip' --exclude 'presentation' \
  --exclude 'benchmark-results' \
  --exclude 'config/dynamic/listeners.yaml' \
  --exclude 'config/jwt/private.pem' --exclude 'config/jwt/public.pem' \
  --exclude 'config/mongo/keyfile' \
  --exclude 'dist/SWG-Agent-Windows' \
  "${ROOT}/" "${LAB}:${REMOTE_DIR}/"

ssh "${LAB}" "cd ${REMOTE_DIR} && find scripts -name '*.sh' -exec chmod +x {} + && REMOTE_DIR=${REMOTE_DIR} HA_COMPOSE='${HA_COMPOSE}' bash scripts/appliance/deploy-lab-appliance-ha.sh"

echo "deploy-lab-appliance-ha: done"
echo "Post-reboot recovery: ssh ${LAB} 'cd ${REMOTE_DIR} && ./scripts/appliance/recover-appliance-after-reboot.sh'"
