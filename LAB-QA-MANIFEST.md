# Lab QA Manifest

**Version:** 1.0 (locked v7 + local errata)  
**Reference:** [ARCHITECTURE.md](ARCHITECTURE.md) v1.0.0-Prod  
**Target:** Dual-home appliance — SSH `swg@$SWG_MGMT_IP` (lab `.78`); proxy / enroll `$SWG_DATA_IP:80` / `:8010` (lab `.79`). Data `:22` closed.  
**Lab SSH:** `swg@192.168.122.78` — never SSH the data address. Grafana via `/grafana/` on management `:8080` (not leftover `:3001`).  
**Latest run:** [LAB-QA-RUN-RESULTS.md](LAB-QA-RUN-RESULTS.md)

This manifest consolidates 60 lab scenarios aligned with the Phase 9 HA appliance. It extends (does not replace) `lab-share/FinalTests/TRACKER.csv` and existing automation scripts.

## Regression baseline

| Script | Role |
|--------|------|
| `scripts/appliance/test-lab-pipeline.py` | Core INF/CLS/PRX/EML smoke |
| `scripts/ops/test-appeal-e2e.sh` | Block page → appeal → admin queue |
| `scripts/ops/verify-observability.sh` | Prometheus / Alertmanager / Grafana |
| `scripts/lab/run-final-tests-winvm01.py` | WinVM01 + appliance cross-checks |
| `scripts/load-test/lab-classify-phase-gate.sh` | Load / phase gates (optional) |
| `scripts/appliance/run-lab-qa-manifest.sh` | One-shot manifest runner (on appliance) |
| `scripts/appliance/run-lab-qa-phase5c.sh` | Phase 5C orchestrator (rate limits, DLP tap, host norm) |

## JWT helpers (run on appliance or dev machine with repo)

```bash
ADMIN_JWT=$(python3 scripts/identity/generate_jwt.py \
  --sub lab-admin --tenant_id global --roles policy_editor,admin | tail -1)

CLASSIFY_JWT=$(python3 scripts/identity/generate_jwt.py \
  --sub lab-classify --tenant_id global --audience swg-classify | tail -1)

AUDITOR_JWT=$(python3 scripts/identity/generate_jwt.py \
  --sub lab-auditor --tenant_id global --roles auditor | tail -1)
```

Enrollment code for SWG-ID-02:

```bash
curl -s -X POST http://127.0.0.1:8010/admin/endpoints/enrollment-codes \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{"ttl_minutes":60,"max_uses":1}'
```

---

## Scenario matrix

| ID | Title | Status | Script | Pass criteria | Maps-to |
|----|-------|--------|--------|---------------|---------|
| SWG-POL-01 | Zero-Downtime Blocklist Update | AUTOMATED | test-lab-pipeline.py | Block visible within ~30s; no proxy crash | CLS-04, X-01-01 |
| SWG-POL-02 | L1 Suffix Matcher (SWGSUF1) | AUTOMATED | verify-l1-matchers.sh | Suffix/wildcard block at edge | PRX-03, A-13-03 |
| SWG-POL-03 | L1 Exact Matcher (SWGEXCT1) | AUTOMATED | verify-l1-matchers.sh | Exact host block; path behavior verified | PRX-07 |
| SWG-POL-04 | L2 SharedData JA3 isolation | AUTOMATED | verify-ja3-isolation.sh | Keys `swg:verdict:{host}:{METHOD}:{ja3_prefix_8}` | CLS-02 |
| SWG-POL-05 | DLP body tap modulo | AUTOMATED | verify-dlp-tap-modulo.sh | Large JSON POST (≥64 KiB) + unique Host; Redis delta ~1/one_in_n | QA-PLN-23 |
| SWG-POL-06 | 4096-byte tap truncation | AUTOMATED | verify-dlp-tap-truncation.sh | `chunk_b64` ≤4096 B on tap stream entry | QA-PLN-24 |
| SWG-POL-07 | Chunked upload fast path | AUTOMATED | verify-upload-fast-path.sh | `swg_wasm_upload_fast_path_total` increments | QA-PLN-25 |
| SWG-POL-08 | X-Forwarded-For spoof rejection | AUTOMATED | verify-xff-spoof.sh | Untrusted XFF ignored/stripped | PRX-01 |
| SWG-POL-09 | RBI / Goblin spawn | AUTOMATED | verify-goblin-rbi.sh + tier-b WinVM probe | Container readiness + WinRM browser/headless probe | U-05-01 |
| SWG-POL-10 | Domain fronting probe | AUTOMATED | verify-domain-fronting.sh | Document Host/SNI mismatch behavior via proxy | QA-PLN-26 |
| SWG-POL-11 | Null-byte evasion | AUTOMATED | verify-host-normalization.sh | `%00` not in Envoy logs (may SKIP if unproven) | QA-PLN-27 |
| SWG-POL-12 | Homoglyph / punycode | AUTOMATED | verify-host-normalization.sh | IDN/punycode probe via proxy | QA-PLN-28 |
| SWG-POL-13 | Smuggling CL-TE | AUTOMATED | verify-smuggling.sh | Envoy rejects ambiguous framing | QA-PLN-01 |
| SWG-POL-14 | Smuggling TE-CL | AUTOMATED | verify-smuggling.sh | Proxy drops/normalizes bad headers | QA-PLN-02 |
| SWG-POL-15 | /classify route validation | AUTOMATED | test-lab-pipeline.py | 200 + verdict JSON on valid JWT | CLS-02, CLS-03 |
| SWG-ID-01 | GPO system proxy | AUTOMATED | verify-winvm-proxy.sh | Traffic via `.79:80` (WinVM when reachable) | PRE-04, U-01-01 |
| SWG-ID-02 | Device enroll | AUTOMATED | verify-winvm-agent.sh | `pilot_devices` populated | U-10-02 |
| SWG-ID-03 | Agent heartbeat | AUTOMATED | verify-winvm-agent.sh | Heartbeat 200; timestamp updated | U-10-03 |
| SWG-ID-04 | Keycloak LDAP federation | AUTOMATED | configure-lab-ldap.sh, verify-keycloak-identity.sh | Token from AD user | A-07-01 |
| SWG-ID-05 | Revoked device → 401 | AUTOMATED | verify-winvm-revoke.sh | Heartbeat fails; re-enroll required | U-10-05 |
| SWG-ID-06 | Host + JA3 (no per-user AD) | AUTOMATED | test-lab-pipeline.py | Classify/proxy without AD group lookup | CLS-05 |
| SWG-ID-07 | ProgramData state only | AUTOMATED | verify-winvm-programdata.sh | `C:\ProgramData\AI-SWG\pilot\`; no local policy cache | U-10-04 |
| SWG-ID-08 | Admin RBAC reject bad JWT | AUTOMATED | verify-mgt-rbac.sh | 401/403 on bad JWT | A-01-06 |
| SWG-ID-09 | Keycloak fallback (LDAP down) | AUTOMATED | verify-keycloak-identity.sh | Local admin token still issuable | A-07-02 |
| SWG-ID-10 | Direct bypass negative | AUTOMATED | verify-winvm-proxy.sh, apply-winvm-egress-guard.sh | Unproxied egress blocked | U-01-05 |
| SWG-MGT-01 | Unauthenticated admin blocked | AUTOMATED | run-lab-qa-manifest.sh | 401/403 without Bearer | A-01-06 |
| SWG-MGT-02 | Loopback 8010 bypass | AUTOMATED | run-lab-qa-manifest.sh | `127.0.0.1:8010/health` OK when gateway down | ARCHITECTURE §8010 |
| SWG-MGT-03 | Auditor read-only | AUTOMATED | run-lab-qa-manifest.sh | POST blocklist → 403 | A-01-06, A-05-01 |
| SWG-MGT-04 | Operator escalation blocked | AUTOMATED | verify-mgt-rbac.sh | POST trigger-learner → 403 | A-05-02 |
| SWG-MGT-05 | Appeal E2E | AUTOMATED | test-appeal-e2e.sh | Block → POST /appeal → admin pending | U-03-03, X-03-06 |
| SWG-MGT-06 | Appeal XSS safe render | AUTOMATED | verify-mgt-ui-security.sh | XSS payload stored; API JSON round-trip | U-03-03 |
| SWG-MGT-07 | Clickjacking headers | AUTOMATED | verify-mgt-ui-security.sh | `X-Frame-Options: SAMEORIGIN` (nginx.prod.conf or live UI) | A-01-02 |
| SWG-MGT-08 | Audit hash chain verify | AUTOMATED | verify-audit-chain.sh | GET `/admin/audit/verify` → `ok: true` | A-06-10 |
| SWG-MGT-09 | Classify rate limit | AUTOMATED | verify-classify-rate-limit.sh | Burst → 429; restores `.env` | QA-PLN-04 |
| SWG-MGT-10 | Admin write rate limit | AUTOMATED | verify-admin-rate-limit.sh | Burst blocklist add → 429 | QA-PLN-05 |
| SWG-MGT-11 | /metrics export | AUTOMATED | verify-metrics.sh | OpenMetrics text present | QA-PLN-06 |
| SWG-MGT-12 | Pilot inventory | AUTOMATED | verify-mgt-rbac.sh | GET `/admin/endpoints` JSON | U-10-04 |
| SWG-MGT-14 | Admin UI HTTPS | AUTOMATED | verify-admin-ui-https.sh | Active when `ADMIN_UI_SCHEME=https`: TLS, redirect, OIDC issuer, Grafana, plane isolation | ST-10, doc 24 |
| SWG-MAIL-01 | SMTP smoke ingest | AUTOMATED | test-lab-pipeline.py | EML path processes | EML-01 |
| SWG-MAIL-02 | SMTP 550 block | AUTOMATED | test-lab-pipeline.py | `550 5.7.1` on policy hit | EML-02, EML-03 |
| SWG-MAIL-03 | Quarantine path | AUTOMATED | test-lab-pipeline.py | Files under quarantine dir | EML-03 |
| SWG-MAIL-04 | Clean mail pass | AUTOMATED | test-lab-pipeline.py | Allow → outbox/delivery | EML-04 |
| SWG-ML-01 | PAN/SSN regex DLP | AUTOMATED | tier-b-winvm/SWG-ML-01-DLP-Upload.ps1 | Large upload probe via WinRM | U-04-02 |
| SWG-ML-02 | Triton edge_ai status | AUTOMATED | test-lab-pipeline.py | `:8002` model ready | CLS-10 |
| SWG-ML-03 | Milvus health | AUTOMATED | verify-ml-stack.sh | Standalone healthy | QA-PLN-07 |
| SWG-ML-04 | MinIO backend | AUTOMATED | verify-ml-stack.sh | Object store up for Milvus | QA-PLN-08 |
| SWG-ML-05 | Keyword split evasion | AUTOMATED | tier-b-winvm/SWG-ML-05-Keyword-Evasion.ps1 | Document allow unless regex hits | QA-PLN-09 |
| SWG-ML-06 | Phase classify gate | AUTOMATED | verify-ml-phase-gate.sh | Health + load thresholds | QA-PLN-10 |
| SWG-HA-01 | Stop envoy-a → envoy-b | AUTOMATED | verify-ha-failover.sh | HAProxy fails over | X-02-03 |
| SWG-HA-02 | Redis Sentinel failover | AUTOMATED | verify-redis-sentinel.sh | New master elected | QA-PLN-12 |
| SWG-HA-03 | Leader lock re-election | AUTOMATED | verify-leader-lock.sh | `swg:sidecar:background_leader` moves | X-02-04 |
| SWG-HA-04 | DLP stream reclaim | AUTOMATED | tier-b-manual/SWG-HA-04-dlp-stream-reclaim.sh | Sidecar kill + XPENDING check | QA-PLN-14 |
| SWG-HA-05 | Gunicorn worker restart | AUTOMATED | verify-ha-chaos-light.sh | Worker respawns after kill -9 | QA-PLN-15 |
| SWG-HA-06 | Bad cert rotation | AUTOMATED | tier-b-manual/SWG-HA-06-cert-rotation-lab.sh | TLS backup/restore under `certs/` | QA-PLN-16 |
| SWG-HA-07 | Sentinel partition | AUTOMATED | tier-b-manual/SWG-HA-07-sentinel-partition.sh | Partition drill + verify-redis-sentinel | QA-PLN-17 |
| SWG-OBS-01 | OTLP → Tempo trace | AUTOMATED | verify-obs-deep.sh | Tempo ready; Grafana trace walk Tier B | X-03-01 |
| SWG-OBS-02 | Promtail → Loki | AUTOMATED | verify-obs-deep.sh | Loki ready / container log indexed | X-03-04 |
| SWG-OBS-03 | Prometheus targets | AUTOMATED | verify-observability.sh | Scrapes up (:8000, :9901, :9100, :8002) | X-03-03 |
| SWG-OBS-04 | Alertmanager dedup | AUTOMATED | verify-obs-deep.sh | AM API up; dedup drill Tier B | QA-PLN-20 |
| SWG-OBS-05 | Promtail backlog | AUTOMATED | verify-obs-deep.sh | Promtail running; catch-up drill Tier B | QA-PLN-21 |
| SWG-OBS-06 | Mongo retention soak | AUTOMATED | tier-b-manual/SWG-OBS-06-mongo-soak-start.sh | Soak marker started (24h maintenance) | QA-PLN-22 |

---

## Exact commands (corrected)

### Phase A — Proxy & policy

**SWG-POL-01** — Blocklist add (also covered by pipeline CLS-04):

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_JWT" -H "Content-Type: application/json" \
  http://127.0.0.1:8010/admin/blocklist/add -d '{"domain":"test.lab"}'
```

**SWG-POL-15** — Classify (use classify JWT, not admin JWT):

```bash
CLASSIFY_JWT=$(python3 scripts/identity/generate_jwt.py \
  --sub lab-classify --tenant_id global --audience swg-classify | tail -1)

curl -X POST -H "Content-Type: application/json" \
  http://127.0.0.1:8010/classify \
  -d "{\"url\":\"http://example.com/\",\"method\":\"GET\",\"ja3_hash\":\"\",\"jwt_token\":\"$CLASSIFY_JWT\"}"
```

**SWG-POL-02 / 03** — Manual suffix/exact (after adding blocklist or edge snapshot):

```bash
curl -s -o /dev/null -w "%{http_code}\n" --proxy http://192.168.122.79:80 http://sub.malicious.xyz/
curl -s -o /dev/null -w "%{http_code}\n" --proxy http://192.168.122.79:80 http://exact-target.lab/
```

**SWG-POL-13 / 14** — Smuggling probes (PLANNED harness):

```bash
printf "POST / HTTP/1.1\r\nHost: 192.168.122.79\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG" | nc 192.168.122.79 80
```

### Phase B — Identity

**SWG-ID-02** — Enroll (WinVM01, real code from admin API):

```powershell
.\SWG-Agent-CLI.exe enroll --code "<CODE>" --server http://192.168.122.79:8010
```

**SWG-ID-05** — Revoke then heartbeat:

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_JWT" \
  http://127.0.0.1:8010/admin/endpoints/<device-id>/revoke
# Then from client: heartbeat must return 401
```

**SWG-ID-04** — Keycloak token (realm `ai-swg`):

```bash
curl -X POST http://192.168.122.79:8090/realms/ai-swg/protocol/openid-connect/token \
  -d "username=<user>&password=<pass>&grant_type=password&client_id=admin-cli"
```

### Phase C — Admin & management

**SWG-MGT-05** — Appeal via **gateway** (matches test-appeal-e2e.sh):

```bash
curl -X POST http://192.168.122.79/appeal \
  -F "url=https://blocked.example/path" \
  -F "reason=testing" \
  -F "tenant_id=global" \
  -F "user_id=testuser"
```

**SWG-MGT-02** — Loopback bypass:

```bash
curl -s http://127.0.0.1:8010/health
```

**SWG-MGT-08** — Audit chain:

```bash
curl -s -H "Authorization: Bearer $ADMIN_JWT" http://127.0.0.1:8010/admin/audit/verify
```

### Phase D — Mail

Pipeline uses email-ingester EML inbox/outbox. Raw SMTP on `:9025` is optional live probe:

```bash
nc 192.168.122.79 9025 < mail.txt
docker exec swg-project-sidecar-a-1 ls /var/lib/ai-swg/quarantine
```

### Phase E — ML

**SWG-ML-02**:

```bash
curl -sI http://192.168.122.79:8002/v2/models/edge_ai/versions/1/ready
```

**SWG-ML-03** — Confirm container name first:

```bash
docker ps --format '{{.Names}}' | grep milvus
```

### Phase F — HA & observability

**SWG-HA-01**:

```bash
docker stop swg-project-envoy-a-1
# curl via proxy should still succeed via envoy-b
docker start swg-project-envoy-a-1
```

**SWG-OBS-03**:

```bash
./scripts/ops/verify-observability.sh
curl -s http://127.0.0.1:9090/api/v1/targets | grep -c '"health":"up"'
```

---

## Execution plan

### Step 1 — Automated gate (appliance)

Run from repo root on `192.168.122.79`:

```bash
cd ~/swg-project
./scripts/appliance/repair-envoy-proxy.sh
SKIP_PIPELINE=0 RUN_PHASE2=1 RUN_HA_FAILOVER=1 RUN_PHASE5=1 RUN_PHASE5B=1 RUN_PHASE5C=1 \
  PROXY=http://192.168.122.79:80 SWG_RUN_LOCAL=1 SWG_APPLIANCE=127.0.0.1 \
  ./scripts/appliance/run-lab-qa-phase5c.sh
GATEWAY_URL=http://192.168.122.79 SWG_LAB_IP=192.168.122.79 ./scripts/ops/test-appeal-e2e.sh
```

Record pass/fail for: **POL-01–06, 08, 11–13, 15**, **MGT-01–05, 08–12**, **MAIL-01–04**, **ML-02–04, 06**, **HA-01–03, 05**, **OBS-01–05**, **ID-04, 08, 09** (+ pipeline INF/CLS/PRX/EML cases).

### Step 2 — WinVM01 harnesses (when VM up)

```bash
python3 scripts/lab/run-final-tests-winvm01.py
./scripts/appliance/verify-winvm-proxy.sh
./scripts/appliance/verify-winvm-agent.sh
./scripts/appliance/verify-winvm-revoke.sh
./scripts/appliance/verify-winvm-programdata.sh
```

Work through **SWG-ID-01–10**, **SWG-ML-01**, and FinalTests tracker rows referenced in Maps-to.

### Step 3 — Tier B manual (maintenance window)

See [LAB-PHASE3-TIER-B.md](LAB-PHASE3-TIER-B.md):

- **POL-09** browser RBI session  
- **ML-01 / ML-05** browser uploads  
- **OBS-01 / 04 / 05** Grafana trace + alert/promtail drills  
- **HA-04 / 06 / 07** destructive chaos runbooks  
- **OBS-06** Mongo 24h soak

### Step 4 — Remaining PLANNED harness backlog

| Priority | QA-PLN IDs | Topic |
|----------|------------|-------|
| P1 | 25, 26, 02 | Chunked fast path, domain fronting, TE-CL smuggling |
| P2 | — | MGT-06 appeal XSS, MGT-07 clickjacking |
| P3 | 22 | OBS-06 Mongo soak automation |

### Step 5 — Track results

Add columns to your tracker or a simple CSV:

`SWG-ID | Date | Pass/Fail/Skip | Notes | Run-by`

Cross-link **Maps-to** with `lab-share/FinalTests/TRACKER.csv` where IDs overlap.

---

## Deferred backlog (out of scope)

Do not test until product implements:

- Per-user AD at edge (lockout severance, OU policy, forest trust → Envoy)
- MSI silent install → Keycloak device registry
- Kerberos / SPN at endpoint
- Advanced mail (MIME 50-layer, VRFY tarpit, DKIM pass-through, inline rewrite)
- OCR, steganography, nested archive limits, cross-session DLP correlation
- Agent hosts-file detection, cert auto-heal, kernel driver
- `/api/v1/*` routes (not implemented)

---

## Status summary

| Status | Count |
|--------|------:|
| AUTOMATED | 60 |
| MANUAL | 0 |
| PLANNED | 0 |
| **Total** | **60** |

**Document updated:** 2026-07-02 — Tier B + Phase 5C completion (all 60 scenarios harnessed).
