#!/usr/bin/env sh
# Pick Alertmanager config: PagerDuty, Slack webhook, generic webhook sink, or UI-only default.
set -eu

OUT=/etc/alertmanager/alertmanager.runtime.yml
LOCAL=/etc/alertmanager/alertmanager.yml
SLACK_TPL=/etc/alertmanager/alertmanager.slack.yml.tpl
WEBHOOK_TPL=/etc/alertmanager/alertmanager.webhook.yml.tpl
# W9-5: PagerDuty only when its routing-key file is there (the key never enters the YAML or the env).
PAGERDUTY_TPL=/etc/alertmanager/alertmanager.pagerduty.yml.tpl
PAGERDUTY_KEY=/etc/alertmanager/pagerduty/routing.key
# W9-5 (CTO Q11): PagerDuty's documented Events API v2 endpoints; the region file (written by the
# console next to the key) says us or eu. Missing means us. Anything else is not a choice.
PAGERDUTY_REGION=/etc/alertmanager/pagerduty/region
PAGERDUTY_US=https://events.pagerduty.com/v2/enqueue
PAGERDUTY_EU=https://events.eu.pagerduty.com/v2/enqueue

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

pd_url=$PAGERDUTY_US
pd_region_ok=1
if [ -f "$PAGERDUTY_REGION" ]; then
  case "$(tr -d '\n' < "$PAGERDUTY_REGION")" in
    us) ;;
    eu) pd_url=$PAGERDUTY_EU ;;
    *)
      pd_region_ok=0
      echo "render-config: $PAGERDUTY_REGION is not us or eu: PagerDuty is not configured" >&2
      ;;
  esac
fi

if [ -f "$PAGERDUTY_KEY" ] && [ ! -s "$PAGERDUTY_KEY" ]; then
  echo "render-config: $PAGERDUTY_KEY is empty: PagerDuty is not configured" >&2
elif [ -s "$PAGERDUTY_KEY" ] && [ ! -f "$PAGERDUTY_TPL" ]; then
  echo "render-config: $PAGERDUTY_TPL is missing: PagerDuty is not configured" >&2
fi
if [ "$pd_region_ok" = 1 ] && [ -s "$PAGERDUTY_KEY" ] && [ -f "$PAGERDUTY_TPL" ]; then
  sed "s|$PAGERDUTY_US|$pd_url|" "$PAGERDUTY_TPL" > "$OUT"
elif [ -n "${SLACK_WEBHOOK_URL:-}" ] && [ -f "$SLACK_TPL" ]; then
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
