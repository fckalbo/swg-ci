# Rendered when SLACK_WEBHOOK_URL is set (scripts/render-alertmanager-config.sh).
global:
  resolve_timeout: 5m
  slack_api_url: '${SLACK_WEBHOOK_URL}'

route:
  receiver: slack-pilot
  group_by: [alertname, severity]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h
  routes:
    # W6F-LABA-ALERTS (LABA-02): the bell and the chat/email dispatch live in MongoDB, so an alert
    # labelled delivery="direct" (MongoDBDown) goes straight to the mail engine, which posts it to
    # the chat channels from its own copy of the list. continue: the receivers below still get it.
    - matchers:
        - delivery = direct
      receiver: direct-chat
      group_by: [alertname]
      group_wait: 10s
      group_interval: 1m
      repeat_interval: 1h
      continue: true
    - matchers:
        - severity = critical
      receiver: slack-pilot
      repeat_interval: 1h

receivers:
  - name: slack-pilot
    slack_configs:
      - channel: '#swg-alerts'
        send_resolved: true
        title: '{{ .Status | toUpper }} — {{ .CommonLabels.alertname }}'
        text: >-
          {{ range .Alerts }}
          *{{ .Annotations.summary }}*
          {{ .Annotations.description }}
          {{ end }}
  # Token: /etc/alertmanager/mail-engine.token, written by render-config.sh from MAIL_ENGINE_TOKEN.
  - name: direct-chat
    webhook_configs:
      - url: http://mail-engine:8000/v1/alertmanager
        send_resolved: true
        max_alerts: 10
        http_config:
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/mail-engine.token

inhibit_rules:
  - source_matchers: [severity = critical]
    target_matchers: [severity = warning]
    equal: [alertname]
  # W6F-LABA-ALERTS (LABA-13): after the clock is set back, readings stamped ahead of the clock mix
  # with new ones; the rate / reset / predict comparisons that this makes fire falsely are held
  # while ApplianceClockSetBack fires. Never held: alerts on what is down or full now, and every
  # security alert (certificate renewal and expiry, scan fail-open, tamper, licence, auth, DLP),
  # so a clock step buys nobody quiet time. sidecar/tests/test_w6f_laba_alerts.py checks the list.
  - source_matchers: [alertname = ApplianceClockSetBack]
    target_matchers:
      - alertname =~ "EnvoyRestarted|ApplianceRestarted|GatewayHigh5xxRatio|HighBlockRate|HighBlockRateSurge|HighBlockRateSpike|HighLatency|HighTritonTimeoutRate|AiChecksFailing|AiPageModelBusy|RbiHopUnreachable|HighClassifyErrorRate|HighTritonP99Latency|HighCircuitBreakerOpenRate|HighLeaderLockRenewalFailures|HostDiskWillFillIn6h"
