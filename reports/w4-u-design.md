# W4-U design — signed offline appliance update & rollback (round 1)

STATUS: DONE_WITH_CONCERNS

**Branch / base:** `w4/u` from `w4b/base` @ `fba3511a8`  
**Files changed:** `reports/w4-u-design.md` only — no product code.  
**Model:** grok.  
**Sources:** `briefs/w4-u.md`, triage C08 / UX §5 row 6–7, plan §5 exit gate, W4-S signing, W4-B backup, D-3 host tasks (`briefs/w4-tasks.md`).

---

## Verdict (path for CTO ruling)

Ship **one offline update bundle** that reuses W4-S cosign blob verify + SBOM emit/parse and W4-S `export-images` digest layout. Apply is a **host Long task** (`kind=update` / `kind=rollback`) written under D-3 paths; the Admin UI Surfaces it via W4-TASKS once that lands. **No A/B root partition flip** in round 2 — keep previous container images + previous `release.env` / compose pin snapshot and restore those on rollback. Data-plane migrations today are almost all **idempotent index ensures**; anything irreversible must be marked forward-only and then rollback = **restore the W4-B safety backup**, said plainly in UI copy.

Agent package bytes may ride in the bundle for Community, but **applying** a new Windows/Linux agent is **founder-gated and out of round-2 apply** (Windows frozen baseline lock).

---

## What exists today (re-read; not an update path)

| Fact | Citation |
|---|---|
| Setup apply snapshot kinds are host settings only (`file` / `hostname` / `timezone` / `ntp` / `network`) | `appliance-cli/internal/priv/snapshot_kinds.go:4-10` |
| Writable snapshot paths: `/etc/hostname`, `/etc/timezone`, `/etc/amastan/runtime.env`, chrony sources, `/etc/netplan/*.yaml` — **not** product image versions | `appliance-cli/internal/priv/snapshot_manifest.go:43-55` |
| Snapshot dir live path | `appliance-cli/internal/priv/livepaths.go:59` (`…/var/lib/amastan/apply-snapshot`) |
| Priv verbs `netplan-rollback` / `apply-rollback` | `appliance-cli/internal/priv/verbs.go:23,29`; apply-rollback arg check `verbs.go:172-174`; netplan path check `verbs.go:142-144` |
| `VerifyApplyRollback` restores host state only | `appliance-cli/internal/priv/rollback_verify.go:11-12` |
| Compose 2.40.3 pin | `packaging/image/docker-engine-versions.env:6` |
| Goblin image pins | `config/goblin/IMAGE:2-4` |
| Lite/standard: one Envoy (`envoy-a` only); `envoy-b` profile `ha-only` | `compose/layout/standard.yml:98-105` |
| Lab HA layout = multi-file compose + profiles (not a separate “update” path) | `scripts/appliance/deploy-lab-appliance-ha.sh:17-19` |
| HA data overlay (Sentinel / Mongo RS) | `compose/archive/docker-compose.ha-data.yml:1-12` |
| Release image export writes digest manifest (`git_ref`, `images[]`, `bundle_format: 2`) | `scripts/release/export-images.sh:204-250` |
| Cosign verify (public key; no private key; refuse missing) | `scripts/release/verify-release-signature.sh:1-51`; docs `docs/ops/supply-chain-signing.md:42-54` |
| Sign script refuses CI release key / `/run` keys | `scripts/release/sign-release-blob.sh:41-71` |
| SBOM CycloneDX/SPDX from image digest list | `scripts/release/emit-release-sbom.py:1-8,54-66` |
| Product version on box: `/etc/amastan/release.env` → `AMASTAN_PRODUCT_IMAGE_TAG` | `appliance-cli/internal/stackenv/release_env.go:12-28,49-51` |
| About / Health show that tag | `sidecar/app/licensing/routes.py:303-328`; `sidecar/app/metrics_api.py:2379-2441`; UI `admin-ui/src/features/system/health/HealthPage.jsx:314-337` |
| Stack restart = `systemctl restart amastan-stack.service` | `appliance-cli/internal/priv/verbs.go:40-41`; `appliance-cli/cmd/amastan-priv/admin_name_live.go:56-61` |
| Process health ≠ dataplane ready | `sidecar/app/main.py:744-750` (`/health`); operator board `GET /api/dashboard/system-health` + `edge_ready` `sidecar/app/metrics_api.py:2004-2016,2307-2348` |
| Config backup (not image backup); integrity SHA-256; update called out as W4-U | `sidecar/app/backup_api.py:1-12,176-178,264-289,599-600,785-791,896-897` |
| Last backup timestamp fact for Health | `sidecar/app/metrics_api.py:2393-2441` |
| Disk used % via `Statfs("/")` in console status | `appliance-cli/internal/status/status.go:329-331` |
| Licence ACTIVE/GRACE gate | `sidecar/app/licensing/routes.py:135-138`; schema `sidecar/app/licensing/schema.go` → `sidecar/app/licensing/schema.py:37-38,108` |
| Agent bundle honesty (`no_bundle` on Lite) | `sidecar/app/pilot/agent_package.py:114-136` |
| Agent paths allowlisted for bake (W4-S) | `packaging/image/amastan-source-paths.txt:55-60` |
| Wasm committed artifact | `config/my_wasm_filter.wasm` (present); gate `docs/ops/supply-chain-signing.md:56-66` |
| Mongo “migration” today = sidecar `init_mongo` index ensures; workers explicitly do **no** migration | `sidecar/app/database.py:280-314` |
| Redis policy generation (incrable; restore refuses non-int) | `sidecar/app/backup_api.py:407` (`_assert_generation_incrable`); whitelist gen key `sidecar/app/whitelist_local.py:60-64` |
| Admin UI System routes: Health, Backup, … — **no Updates page** | `admin-ui/src/app/routes/system.jsx:6-16` |
| UX already specified update/rollback Long task steps; “not built” | handoff `reports/w4-ux-design-spec-AB.md` §5 rows 6–7 (~1353–1354); kinds §4.4 (~1281–1282); contract §4.6 (~1300–1337) |
| D-3 host task path | `briefs/w4-tasks.md:28-30` → `/var/lib/amastan/tasks/<id>.json` |
| **No customer update path** on this base: no `sidecar/app/tasks/**`, no Updates feature, no update priv verb | tree check on `w4b/base` @ `fba3511a8` |

---

## 1. Bundle

### 1.1 Format (proposed)

Single offline artifact directory (or `.tar.zst` of that directory) named e.g. `amastan-update-<edition>-<version>.d/`:

| Member | Role |
|---|---|
| `manifest.json` | Signed payload identity: `release_version` (monotonic semver or `r1.1.0+N`), `git_ref`, `edition` (`lite`\|`community`), `layout`, `created_at`, `min_from_version`, `images[]` `{name,digest,bundle}`, `config_paths[]`, `wasm.sha256`, `sbom[]`, `migrations[]`, `agent_package` optional `{present,sha256}`, `size_bytes` |
| `images/*.tar.zst` | Same bundles `export-images.sh` already writes (`export-images.sh:204-250`, `bundle_format: 2`) |
| `config/` | Digest-pinned compose overlays / SKU env snippets required to run the new tag (not a full git tree) |
| `wasm/my_wasm_filter.wasm` | Byte-identical to release Wasm (W4-S gate) |
| `sbom/cyclonedx.json`, `sbom/spdx.json` | From `emit-release-sbom.py` |
| `migrations/manifest.json` | Ordered list of named steps with `reversible: true|false` (see §3.4) |
| `agent/` (optional) | Windows/Linux package tree when founder allows bake; apply still gated (§6) |
| `manifest.json.sig` (+ optional cosign bundle) | Cosign key-based blob signature of **canonical `manifest.json` bytes** |
| `RELEASE.pub` fingerprint file | Records which public key id signed it (appliance still verifies against **pinned** on-box key) |

Outer tarball (if used) is also signed **or** the inner `manifest.json` signature covers digests of every member (prefer **manifest-of-digests + one cosign**, so partial extract cannot skip verify).

### 1.2 Verify-before-write (hard)

Order, fail-closed, **nothing written under `/var/lib/amastan/update/` or Docker image store until all pass**:

1. Free-space pre-check (§2) against `manifest.size_bytes` (+ staging headroom).
2. Cosign verify of `manifest.json` with the **appliance-pinned release public key** via existing `scripts/release/verify-release-signature.sh` (`verify-release-signature.sh:17-50`). Missing key, missing sig, wrong key, or tamper → refuse. Never “verify later” (`docs/ops/supply-chain-signing.md:53-54`).
3. Recompute member digests; refuse on mismatch.
4. Parse SBOM; refuse if empty/unparseable or image digests in SBOM ≠ manifest (`emit-release-sbom.py` contract; CI fixture pattern `tests/productization/image/test_emit_release_sbom.sh`).
5. Monotonic version / replay refusal (§1.3).
6. Only then stage under `/var/lib/amastan/update/staging/<id>/` and proceed to load.

**Pinned public key on appliance (CTO confirm):** propose `/etc/amastan/release/cosign.pub` baked by W4-OS/W4-S image build from the published release pubkey — never the stub (`tests/fixtures/supply-chain/cosign-stub.pub`). CI continues to use stub only (`sign-release-blob.sh:41-44`, `docs/ops/supply-chain-signing.md:9-15`).

### 1.3 Downgrade and replay refusal

- Compare `manifest.release_version` to installed `AMASTAN_PRODUCT_IMAGE_TAG` / a new `AMASTAN_RELEASE_VERSION` in `/etc/amastan/release.env` (`release_env.go:12-28`).
- Refuse if `release_version <= installed` (downgrade) unless explicit **rollback** task with the **retained previous** slot (not an arbitrary older USB stick).
- Refuse replay: record last successful `(release_version, manifest_sha256)` under `/var/lib/amastan/update/state.json`; same sha after success → refuse “already applied”.
- Signature covers version fields → cannot forge a higher version without the release key (CI never holds it).

### 1.4 Size / free-space

- Manifest carries `size_bytes` (sum of members).
- Pre-check: free bytes on `/` and on the Docker data root ≥ `size_bytes + max(images uncompressed estimate, size_bytes) + reserve` (propose reserve **10 GiB** or W4-HW-d hard minimum when that lands — conflict §8).
- Reuse `Statfs` pattern already used for console status (`status.go:329-331`).

---

## 2. Pre-checks that refuse to start

All checks run **before** image load. Any failure → task `failed`, audit row, **no writes**.

| Check | Source of truth | Refuse when |
|---|---|---|
| Disk space | host `Statfs` (§1.4) | free < required |
| Health green | `edge_ready` from system-health (`metrics_api.py:2307-2348`) plus `/health` Redis+Mongo (`main.py:744-786`) | `edge_ready` false or `/health` 503 |
| Safety backup age | newest `backups_meta_collection.created_at` (`metrics_api.py:2393-2411`; create API `backup_api.py:599-650`) | no backup, or older than **N = 30 minutes** (CTO: confirm N). Update flow may offer “Back up now” (W4-B `POST /backup/create`) then re-check |
| CA state | same gate as agent package (`agent_package.py:105-111` / `appliance_ca_bytes`) | CA missing/unreadable |
| Licence | `LicenseStatus.ACTIVE` or `GRACE` (`licensing/routes.py:135-138`, `schema.py:37-38,108`) | other statuses |
| HA peer state | if `SWG_LAYOUT` / compose profile is HA (`deploy-lab-appliance-ha.sh:19`; layout field `status.go:127`): require peer Envoy `/ready` via `DASHBOARD_ENVOY_B_ADMIN` (`metrics_api.py:2025-2026`) and peer sidecar health | peer down → refuse node update (peer must carry traffic) |
| Edition match | manifest `edition` vs `SWG_SKU` / pack (`config.py:872-880`, `effective_config.py:49-80`) | mismatch |
| No concurrent update/rollback | host task store / lock file under `/var/lib/amastan/update/lock` | lock held |

**Lite:** HA peer check is N/A (single Envoy — `compose/layout/standard.yml:98-105`).

---

## 3. Apply

### 3.1 Service order (proposed)

Host priv path (new verbs owned by W4-U round 2 — see §8), not Setup `apply-rollback`:

1. **Pre-checks** (§2) — measured as checks n of m when listed.
2. **Safety snapshot of rollback slot:** copy current `release.env`, rendered compose pin list, and `docker image` digests for running services into `/var/lib/amastan/update/previous/`.
3. **Load images** — `docker load` each `images/*.tar.zst` (n of m; bytes if sizes known from manifest).
4. **Install config + Wasm** — atomic replace of pinned paths; Wasm to the path Envoy mounts (`config/my_wasm_filter.wasm` tree on appliance).
5. **Run reversible migrations** only (§3.4).
6. **Write new `/etc/amastan/release.env`** (`AMASTAN_PRODUCT_IMAGE_TAG` = bundle `git_ref`).
7. **Restart stack** — `systemctl restart amastan-stack.service` (`verbs.go:40-41`, `admin_name_live.go:56-61`), which re-runs compose up and recreates services whose image/env changed.
8. **Health wait** — poll until `edge_ready` true within **T** (§4), else auto-rollback.

Do **not** reuse Setup snapshot kinds for product versions (`snapshot_kinds.go:4-10`, `snapshot_manifest.go:43-55`).

### 3.2 Lite downtime (honest copy)

On Lite/standard (one box, one Envoy): step 7 takes the data plane down for the stack restart window. **Honest EN copy (proposed):**

> “Updating takes the web filter offline for about **5 to 15 minutes** on this appliance while images load and services restart. Do not power off.”

Minutes are an **estimate band**, not a measured promise — UI must not show a fake countdown %. Round 2 measures wall time on proof VMs and tightens the band; until then keep the range.

### 3.3 HA node-by-node

Where lab/Community HA profiles run (`deploy-lab-appliance-ha.sh:17-19`, `envoy-a`/`envoy-b` in `docker-compose.lab-appliance.yml:25-30`):

1. Confirm peer healthy (§2).
2. Update **this** node only (images + release.env + local stack restart).
3. Wait for local `edge_ready`.
4. Operator updates the **peer** in a second task (UI copy: “Update the other node next; traffic stays on the peer while this node restarts” — **only** when peer probe was green; never claim traffic stays up if peer was skipped).

**Concern:** true hitless failover under update is **not proven** in this design pass (no live HA drill here). Round 2 must not claim zero downtime; say “peer carries traffic **if** HA is healthy”.

### 3.4 Data migrations — inventory

There is **no** separate versioned Mongo/Redis migration runner in product code today. Existing paths:

| Path | Behaviour | Reversible? |
|---|---|---|
| Sidecar `init_mongo` `create_index` / `ensure_ttl_index` | Idempotent index ensure on startup | Yes (indexes may remain after rollback of images; harmless) — `database.py:295-366` |
| Content workers `init_mongo_worker` | Explicitly **no** index / **no** migration | N/A — `database.py:280-292` |
| Redis `swg:policy_generation` + policy sets | Runtime state; backup/restore atomic swap | Reversible **via W4-B restore** — `backup_api.py:407,896+` |
| Goblin control SQLite `_migrate` | Third-party Goblin DB migrations | Treat as **forward-only** for appliance rollback unless Goblin documents reverse — `third_party/goblin/control/db.py:55-65` (out of W4-U ownership; list in bundle `migrations[]` as external) |
| SIEM / CSV `schema_version` constants | Emit-only version stamps | N/A — `sidecar/app/workers/siem_forwarder.py` schema_version fields |
| Agent `pilot-connector/.../migrate.go` | Endpoint agent local state | **Out of round-2 appliance apply** (founder-gated agent) |

**Rule for round 2:** bundle `migrations[]` may only list steps that are (a) idempotent ensure, or (b) marked `reversible:false` with UI consequence “Rollback restores the safety backup; it does not undo this data change.” Prefer **zero** irreversible steps in the first customer update train.

---

## 4. Rollback

### 4.1 What is kept

| Artifact | Location (proposed) | Retention |
|---|---|---|
| Previous `release.env` + image digest list | `/var/lib/amastan/update/previous/` | **One** previous successful version until the next successful update (CTO: or 7 days — prefer one slot for disk) |
| Previous image blobs | Docker image store (digests still present; do not `rmi` until next success + GC) | Same |
| Safety config backup | W4-B `BACKUP_DIRECTORY` (`config.py:755`, default `/var/lib/swg-backups`) | Existing backup retention |
| Task / audit history | D-3 tasks + admin audit | Existing TTL (Tasks: 30 days per `briefs/w4-tasks.md:22-23`) |

### 4.2 What cannot roll back

Any `reversible:false` migration → UI and CLI must say:

> “This update changed stored data in a way that cannot be undone by reloading the previous software. Rollback will restore your last safety backup and the previous software images.”

If no irreversible migration ran, rollback = reload previous images + restore previous `release.env` + stack restart + health wait (**no** backup restore required).

### 4.3 Automatic rollback

After apply step 7: if `edge_ready` is not true within **T = 10 minutes** (CTO confirm), host writer starts `kind=rollback` automatically, same as manual, with `error.next` pointing at Health logs (`/var/log/amastan/priv.log` and stack journal).

### 4.4 Manual verb

- CLI: `amastan update rollback` (superadmin / console) → priv verb e.g. `update-rollback` (new; **not** `apply-rollback` which is Setup-only — `verbs.go:29,172-174`).
- Admin UI: button on Updates page / failed update Long task (“Roll back to {{previous_version}}”).
- Console Setup menu entry mirroring CLI (tty).

---

## 5. Long task (spec A+B + D-3)

Follow UX §5 rows 6–7 and §4.6 exactly (`w4-ux-design-spec-AB.md`).

### 5.1 `update` steps

1. Download / read bundle (measured: **bytes**, total from manifest)  
2. Check the signature (indeterminate)  
3. Load images (measured: **images** n of m; optional bytes)  
4. Restart services (measured: **services** healthy n of m when probes exist; else indeterminate)  
5. Health check (indeterminate)

`leave`: `["page_ok", "no_power_off"]` during steps 3–4 (`leave` values `w4-ux-design-spec-AB.md` §4.6 ~1333; copy `leave.noPowerOff` ~1028).

### 5.2 `rollback` steps

1. Pick the previous version  
2. Load images (n of m)  
3. Restart services  
4. Health check  

`leave`: `["page_ok", "no_power_off"]`.

### 5.3 Host task records (D-3)

- Writer: `amastan-priv` / appliance-cli update runner writes `/var/lib/amastan/tasks/<id>.json` (0640, root-owned, atomic) — `briefs/w4-tasks.md:28-30`.
- Shape: §4.6 record (`w4-ux-design-spec-AB.md` ~1303–1328).
- Sidecar imports read-only (W4-TASKS). On this base Tasks is **not merged** yet → round 2 either waits for W4-TASKS merge or ships host files + CLI follow only until import exists (**CTO: prefer wait / stack after TASKS**).

Progress rules: never compute % from time; no 100 unless `state=done` (`briefs/w4-tasks.md:14-15`).

---

## 6. Console, CLI, Admin UI — entry points, audit, copy

### 6.1 Roles

**Superadmin only** to start update/rollback/upload (same bar as backup upload — `backup_api.py:785-791`). Auditor/NOC may **view** tasks per role visibility once W4-TASKS/W4-R land (UX §4.3).

### 6.2 Entry points

| Surface | Entry |
|---|---|
| Admin UI | New **System › Updates** route (C08); rail entry; page hosts upload + current version (`GET /admin/about` version — `licensing/routes.py:308-328`) + Long task Page |
| CLI | `amastan update status \| verify \<path\> \| apply \<path\> \| rollback` + `--json`; `amastan tasks follow` once TASKS lands |
| Console | Mirror of CLI apply/rollback with Long task panel marks (`ui.StepFailed` / `ui.StepWaiting` per TASKS brief) |

### 6.3 Audit

Every start/end through `guarded_admin_change` (pattern in `backup_api.py:35,659+`) for API-triggered work; host path appends to `/var/log/amastan/priv.log` and task `error.log_path`.

### 6.4 Exact honest EN copy (proposed)

| Key | EN |
|---|---|
| `update.pageTitle` | Updates |
| `update.current` | This appliance is on version {{version}}. |
| `update.intro` | Install a signed update file from Amastan. The file is checked before anything is changed. |
| `update.downtimeLite` | Updating takes the web filter offline for about 5 to 15 minutes on this appliance while images load and services restart. |
| `update.noPowerOff` | Do not power off or restart the appliance. |
| `update.refuseUnverified` | This update file could not be verified. Nothing was changed. |
| `update.refuseDowngrade` | This file is not newer than the software on this appliance. Nothing was changed. |
| `update.refuseNoBackup` | Make a configuration backup first (or one taken in the last {{n}} minutes). Nothing was changed. |
| `update.refuseHealth` | The appliance is not healthy enough to update. Open Health, fix the faults, then try again. |
| `update.rollbackOffer` | Roll back to {{previous_version}}. |
| `update.rollbackForwardOnly` | This update changed stored data that cannot be undone by software alone. Rollback restores your last safety backup and the previous software. |
| `update.agentDeferred` | A newer PC agent may be included in this file. Installing it on PCs is a separate, approved step — this update does not change agents on your PCs. |

FR/AR via i18n keys only (D-4); no server prose except `error.detail` (redacted).

Windows agent apply: **founder-gated, separate** — honesty line `update.agentDeferred` (locks in brief; agent bake honesty `agent_package.py:114-136`).

---

## 7. Tests and release-proof drill

### 7.1 Automated (round 2; local stubs / fixtures)

1. **Verify OK** — stub-sign fixture bundle → verify passes (extend `tests/productization/image/test_sign_verify_release_blob.sh` pattern).  
2. **Refuse tampered** — flip one byte in image blob or manifest → verify fails, staging empty.  
3. **Refuse downgrade / replay** — version ≤ installed; second apply of same sha.  
4. **Refuse free-space** — stub `Statfs` below threshold.  
5. **Refuse stale/missing backup** — no meta row / old `created_at`.  
6. **Refuse bad licence / missing CA** — unit doubles.  
7. **Long task measure** — bytes/images totals; no % without total; `no_power_off` present while running steps 3–4.  
8. **Auto-rollback trigger** — fake health never green → rollback verb invoked (unit with fake clock).  
9. **Edition matrix** — lite + community manifest fixtures.

### 7.2 Release-proof drill (CTO host / QA; list under Not run from cloud)

Exact commands to run on proof VMs (both editions):

```bash
# 1) n → n+1 happy path
amastan update verify /media/amastan-update-… && amastan update apply /media/amastan-update-…
amastan update status   # expect done; Health version == bundle git_ref

# 2) refuse tampered
amastan update verify /media/amastan-update-TAMPERED   # expect non-zero; no docker images added

# 3) refuse downgrade
amastan update apply /media/older-bundle   # expect refuse

# 4) power loss mid-apply (VM reset during Load images)
#    after reboot: task failed or resume-safe; stack either previous or new+healthy — never half-pinned release.env without images

# 5) rollback after failed health
#    inject health failure post-restart → automatic rollback → edge_ready on previous version

# 6) both editions
#    repeat 1–5 on Lite proof and Community proof (--proof-build)
```

Also plan exit gate items: “offline update & rollback drill”, “signed bundle verification” (`briefs/w4-plan.md` §5 ~89).

---

## 8. Round-2 file ownership and conflicts

### 8.1 Proposed ownership (exclusive)

| Path | Notes |
|---|---|
| `appliance-cli/internal/update/**` (+ tests) | verify, apply, rollback, free-space, version compare |
| New priv verbs in `appliance-cli/internal/priv/verbs.go` + implementations | e.g. `update-stage`, `update-apply`, `update-rollback` — **do not** overload `apply-rollback` |
| `scripts/release/build-update-bundle.sh` (or under `scripts/update/`) | Assemble offline bundle from export-images + SBOM + cosign (sign = offline host only) |
| `sidecar/app/update_api.py` (optional thin API) | status / start if UI talks HTTP; or UI only follows tasks |
| `admin-ui/src/features/system/updates/**` + `routes/system.jsx` wiring | Updates page |
| `admin-ui/src/i18n/locales/*/system.json` keys `update.*` | All eight locales |
| Host task writes for kinds `update` / `rollback` | Via W4-TASKS adapter hooks or CLI writer |
| Tests under `tests/productization/update/`, `appliance-cli` update tests, admin-ui vitest | |

**Not owned:** `scripts/release/sign-release-blob.sh` / `verify-release-signature.sh` / `emit-release-sbom.py` (call only — **W4-S**); Packer/`packaging/image/**` (**W4-OS** / later **W4-HW-b**); disk encrypt / grow thresholds (**W4-HW-d**); Tasks store/UI core (**W4-TASKS**); backup create/verify (**W4-B** — call APIs); `pilot-connector/**` (frozen baseline).

### 8.2 Conflicts

| Task | Conflict | Resolution |
|---|---|---|
| **W4-S** | Signing, SBOM, Wasm gate, pubkey custody | Reuse scripts; add on-box pubkey path by agreement; never put release key in CI |
| **W4-OS** | Image preload layout / `release.env` baking | Update must write the same `release.env` contract (`release_env.go:12-28`); coordinate preload GC so previous digests remain for rollback |
| **W4-HW-d** | Disk minimum / grow / usage alerts | Free-space pre-check must consume HW-d constants when present; until then use proposed 10 GiB reserve |
| **W4-TASKS** | Long task part + `/var/lib/amastan/tasks` | **Hard dependency** for Admin UI progress. Pattern is **pending on `w4b/base`** (no `sidecar/app/tasks` in tree). Round 2 should land **after** TASKS merge, or ship CLI/console-only first |
| **W4-B** | Safety backup age gate | Call existing create/list; do not fork backup format |
| **W4-HW-b** | OVA/VHDX delivery of bundles | Out of band; USB/file upload path is enough for U |

---

## CTO rulings requested

1. **N** (backup max age): propose **30 minutes**.  
2. **T** (health window before auto-rollback): propose **10 minutes**.  
3. **Rollback retention**: propose **one previous slot** (not time-based).  
4. **On-box cosign public key path**: propose `/etc/amastan/release/cosign.pub`.  
5. **Round-2 sequencing**: require W4-TASKS merged before Admin UI Updates page, or accept CLI-first slice.  
6. **HA copy**: allow “peer carries traffic if healthy” without zero-downtime claim until proof drill.  
7. **Agent package**: confirm **not applied** by appliance update in round 2 (bundle may still carry bytes for later founder-gated roll-out).

---

## Not run / could not verify

- Live Lite/Community proof VM update drill (no lab SSH; rule: no `192.168.122.x`).  
- Real hardware-token cosign ceremony (`docs/ops/supply-chain-signing.md:19-39`).  
- Measured Lite downtime minutes and HA hitless behaviour under update.  
- Whether W4-TASKS (`w4/tasks` @ `e56b1f123` in handoff reports) merges before round 2 — **absent on this base**.  
- W4-HW-d final free-space constants (brief exists; not assumed merged).  
- Full image export size on this worker (multi-GB); design uses fixtures + `manifest.size_bytes`.  
- Goblin `_migrate` reverse safety on appliance volumes.  
- SUPERVISOR.md full D-3 text (only `briefs/w4-tasks.md` + UX spec available here).

---

## Release notes (when round 2 ships — draft)

- Administrators can install a **signed offline update** from System › Updates or the CLI.  
- The appliance **checks the signature and SBOM before changing anything**.  
- Tampered or older files are **refused**.  
- On a single appliance, filtering is **offline for several minutes** during the update.  
- If the appliance does not become healthy in time, it **rolls back** to the previous software.  
- PC agents are **not** silently upgraded by this update.
