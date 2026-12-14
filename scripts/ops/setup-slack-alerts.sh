#!/usr/bin/env bash
# Enable Alertmanager → Slack using SLACK_WEBHOOK_URL from env, .env, or config/slack.webhook (gitignored).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WEBHOOK_FILE="${ROOT}/config/slack.webhook"
ENV_FILE="${ROOT}/.env"

if [[ -z "${SLACK_WEBHOOK_URL:-}" ]] && [[ -f "$WEBHOOK_FILE" ]]; then
  SLACK_WEBHOOK_URL="$(tr -d '[:space:]' < "$WEBHOOK_FILE")"
fi

if [[ -z "${SLACK_WEBHOOK_URL:-}" ]] && [[ -f "$ENV_FILE" ]]; then
  SLACK_WEBHOOK_URL="$(grep -E '^SLACK_WEBHOOK_URL=' "$ENV_FILE" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"' | tr -d "'" || true)"
fi

if [[ -z "${SLACK_WEBHOOK_URL:-}" ]]; then
  cat >&2 <<'EOF'
ERROR: SLACK_WEBHOOK_URL not set.

Provide one of:
  export SLACK_WEBHOOK_URL='https://hooks.slack.com/services/T.../B.../...'
  echo 'https://hooks.slack.com/services/...' > config/slack.webhook   # gitignored
  Add SLACK_WEBHOOK_URL=... to .env

Then re-run: ./scripts/ops/setup-slack-alerts.sh
EOF
  exit 1
fi

if [[ ! "$SLACK_WEBHOOK_URL" =~ ^https://hooks\.slack\.com/services/ ]]; then
  echo "WARN: URL does not look like a Slack incoming webhook" >&2
fi

# Merge into .env (gitignored) for Compose
touch "$ENV_FILE"
if grep -q '^SLACK_WEBHOOK_URL=' "$ENV_FILE" 2>/dev/null; then
  sed -i "s|^SLACK_WEBHOOK_URL=.*|SLACK_WEBHOOK_URL=${SLACK_WEBHOOK_URL}|" "$ENV_FILE"
else
  echo "SLACK_WEBHOOK_URL=${SLACK_WEBHOOK_URL}" >> "$ENV_FILE"
fi

echo "==> Recreating Alertmanager with Slack routing"
docker compose -p swg-project --profile ha up -d --force-recreate alertmanager

echo "==> Waiting for Alertmanager health"
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:9093/-/healthy >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if docker exec swg-project-alertmanager-1 sh -c 'grep -q slack_api_url /etc/alertmanager/alertmanager.runtime.yml 2>/dev/null'; then
  echo "OK: Slack config active in alertmanager.runtime.yml"
else
  echo "WARN: Could not confirm slack_api_url in runtime config (check container logs)" >&2
fi

./scripts/ops/verify-observability.sh
echo "Slack alerts configured. Fire a test alert from Prometheus rules or amtool when ready."
