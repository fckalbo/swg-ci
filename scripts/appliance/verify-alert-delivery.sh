#!/usr/bin/env bash
# S9: prove one alert path end to end — a synthetic critical alert goes through Alertmanager and
# is DELIVERED to the configured receiver (webhook / Slack / email), not just accepted by the API.
# PASS needs: notifications sent +1 or more, no failed notification after a settle period, and
# (lab sink) the drill id written to monitoring/alert-delivery/alertmanager.jsonl. Read-only apart from the synthetic alert.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AM="${AM_URL:-http://127.0.0.1:9093}"
WAIT_S="${ALERT_DRILL_WAIT_S:-120}"
SINK_LOG="${ROOT}/monitoring/alert-delivery/alertmanager.jsonl"

counter() {  # sum of an Alertmanager counter over all integrations
  curl -fsS --max-time 5 "${AM}/metrics" | awk -v m="$1" '$1 ~ "^"m"\\{" {s+=$2} END {printf "%d\n", s}'
}
receivers="$(curl -fsS --max-time 5 "${AM}/api/v2/status" | python3 -c '
import json, sys
cfg = json.load(sys.stdin).get("config", {}).get("original", "")
print(sum(cfg.count(k) for k in ("webhook_configs", "slack_configs", "email_configs")))')"
if [[ "${receivers}" -eq 0 ]]; then
  echo "FAIL: Alertmanager has no delivery receiver (set ALERT_WEBHOOK_URL / SLACK_WEBHOOK_URL)"
  exit 1
fi

sent0="$(counter alertmanager_notifications_total)"
fail0="$(counter alertmanager_notifications_failed_total)"
drill="drill-$(date +%s)-$$"
now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
end="$(date -u -d '+5 min' +%Y-%m-%dT%H:%M:%SZ)"
curl -fsS --max-time 5 -X POST -H 'Content-Type: application/json' "${AM}/api/v2/alerts" -d "[{
  \"labels\": {\"alertname\": \"SwgAlertDeliveryDrill\", \"severity\": \"critical\", \"drill_id\": \"${drill}\"},
  \"annotations\": {\"summary\": \"Alert delivery drill (safe to ignore)\"},
  \"startsAt\": \"${now}\", \"endsAt\": \"${end}\"}]" >/dev/null
echo "fired ${drill} (receivers configured: ${receivers}); waiting up to ${WAIT_S}s for delivery"

delivered=0
for _ in $(seq 1 $((WAIT_S / 5))); do
  sleep 5
  sent="$(counter alertmanager_notifications_total)"
  fail="$(counter alertmanager_notifications_failed_total)"
  if [[ "${fail}" -gt "${fail0}" ]]; then
    echo "FAIL: Alertmanager notification failed (failed ${fail0} -> ${fail}); check receiver URL / reachability"
    exit 1
  fi
  if [[ "${sent}" -gt "${sent0}" ]]; then delivered=1; break; fi
done
[[ "${delivered}" -eq 1 ]] || { echo "FAIL: no notification sent within ${WAIT_S}s"; exit 1; }
# An attempt is counted when it starts; a failure only after it times out. Let it settle.
sleep "${ALERT_DRILL_SETTLE_S:-25}"
fail="$(counter alertmanager_notifications_failed_total)"
if [[ "${fail}" -gt "${fail0}" ]]; then
  echo "FAIL: the delivery attempt failed (failed ${fail0} -> ${fail}); check receiver URL / reachability"
  exit 1
fi

if [[ -f "${SINK_LOG}" ]] && grep -q "${drill}" "${SINK_LOG}"; then
  echo "PASS: drill ${drill} delivered and recorded by the lab webhook sink"
elif [[ "${ALERT_DRILL_REQUIRE_SINK:-0}" == "1" ]]; then
  echo "FAIL: lab sink expected but drill ${drill} not found in ${SINK_LOG}"
  exit 1
else
  echo "PASS: drill ${drill} delivered (receiver outside this box; notifications ${sent0} -> ${sent}, 0 failed)"
fi
