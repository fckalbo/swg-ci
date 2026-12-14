# Rendered when ALERT_WEBHOOK_URL is set (scripts/render-alertmanager-config.sh).
global:
  resolve_timeout: 5m

route:
  receiver: webhook-pilot
  group_by: [alertname, severity]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h
  routes:
    - matchers:
        - severity = critical
      receiver: webhook-pilot
      repeat_interval: 1h

receivers:
  - name: webhook-pilot
    webhook_configs:
      - url: '${ALERT_WEBHOOK_URL}'
        send_resolved: true

inhibit_rules:
  - source_matchers: [severity = critical]
    target_matchers: [severity = warning]
    equal: [alertname]
