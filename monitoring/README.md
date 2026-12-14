# Monitoring Stack Notes

This folder contains Prometheus and Grafana configuration for AI-SWG observability.

## Dashboards

Grafana dashboard JSON files are provisioned from:

- `/var/lib/grafana/dashboards` (container path)
- `monitoring/grafana/dashboards` (repo path)

Included dashboards:

- `overview.json`: request and verdict overview, health, and blocked-domain placeholder table
- `ai-performance.json`: score distributions, triage paths, and latency quantiles
- `infrastructure.json`: target health, Envoy connection load, throughput, and latency
- `hardware.json`: sidecar hardware view via Grafana JSON API datasource placeholder

## Provisioning

Grafana file provisioning is defined in:

- `monitoring/grafana/provisioning/dashboards/dashboards.yml`
- `monitoring/grafana/provisioning/datasources/prometheus.yml`

Prometheus alert rules are defined in:

- `monitoring/prometheus/alert-rules.yml`

And loaded by:

- `monitoring/prometheus/prometheus.yml` via `rule_files`.

## Hardware Dashboard JSON API Setup

The hardware dashboard expects a JSON API datasource with UID `JSON_API`.

Manual setup in Grafana:

1. Install/configure a JSON API datasource plugin if not already present.
2. Create datasource:
   - Name: `JSON API`
   - UID: `JSON_API`
   - URL: `http://swg-sidecar:8000/hardware-metrics`
3. Map fields from response:
   - `hardware.cpu_usage_percent`
   - `hardware.memory_usage_percent`
   - `hardware.memory_used_mb`
   - `hardware.memory_total_mb`

## Useful Verification Queries

- Total requests (24h): `sum(increase(http_requests_total[24h]))`
- Verdict rpm: `sum by (verdict) (rate(swg_verdicts_total[1m])) * 60`
- p95 latency: `histogram_quantile(0.95, sum(rate(swg_request_duration_seconds_bucket[5m])) by (le))`
- Healthy targets: `sum(up{job=~"envoy|triton|sidecar"})`
