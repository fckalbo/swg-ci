#!/usr/bin/env sh
# Pick Alertmanager config (local UI-only vs Slack webhook) and exec alertmanager.
set -eu

OUT=/etc/alertmanager/alertmanager.runtime.yml
LOCAL=/etc/alertmanager/alertmanager.yml
SLACK_TPL=/etc/alertmanager/alertmanager.slack.yml.tpl

if [ -n "${SLACK_WEBHOOK_URL:-}" ] && [ -f "$SLACK_TPL" ]; then
  # envsubst from gettext if available; else sed fallback
  if command -v envsubst >/dev/null 2>&1; then
    envsubst < "$SLACK_TPL" > "$OUT"
  else
    sed "s|\${SLACK_WEBHOOK_URL}|${SLACK_WEBHOOK_URL}|g" "$SLACK_TPL" > "$OUT"
  fi
else
  cp "$LOCAL" "$OUT"
fi

exec /bin/alertmanager \
  --config.file="$OUT" \
  --storage.path=/alertmanager \
  --web.external-url=http://localhost:9093
