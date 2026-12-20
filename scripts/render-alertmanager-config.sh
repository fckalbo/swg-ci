#!/usr/bin/env sh
# Pick Alertmanager config: Slack webhook, generic webhook sink, or UI-only default.
set -eu

OUT=/etc/alertmanager/alertmanager.runtime.yml
LOCAL=/etc/alertmanager/alertmanager.yml
SLACK_TPL=/etc/alertmanager/alertmanager.slack.yml.tpl
WEBHOOK_TPL=/etc/alertmanager/alertmanager.webhook.yml.tpl

_render() {
  src="$1"
  if command -v envsubst >/dev/null 2>&1; then
    envsubst < "$src" > "$OUT"
  else
    sed \
      -e "s|\${SLACK_WEBHOOK_URL}|${SLACK_WEBHOOK_URL:-}|g" \
      -e "s|\${ALERT_WEBHOOK_URL}|${ALERT_WEBHOOK_URL:-}|g" \
      "$src" > "$OUT"
  fi
}

if [ -n "${SLACK_WEBHOOK_URL:-}" ] && [ -f "$SLACK_TPL" ]; then
  _render "$SLACK_TPL"
elif [ -n "${ALERT_WEBHOOK_URL:-}" ] && [ -f "$WEBHOOK_TPL" ]; then
  _render "$WEBHOOK_TPL"
else
  cp "$LOCAL" "$OUT"
fi

# W6F-LABA-ALERTS (LABA-02): every config sends delivery="direct" alerts (MongoDBDown) to the mail
# engine with this token as a Bearer credentials_file. Written 0600, then dropped from the
# environment so Alertmanager never runs with it. Empty when the mail engine is off: the post is then
# refused and Alertmanager counts a failed notification (never a silent success).
TOKEN_FILE=/etc/alertmanager/mail-engine.token
( umask 077 && printf '%s' "${MAIL_ENGINE_TOKEN:-}" > "$TOKEN_FILE" )
unset MAIL_ENGINE_TOKEN

exec /bin/alertmanager \
  --config.file="$OUT" \
  --storage.path=/alertmanager \
  --web.external-url=http://localhost:9093
