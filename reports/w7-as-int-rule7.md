# W7 rule 7: endpoint activity wipe, trail and retention failures are never silent

Brief: `team/briefs/w7-as-int-rule7.md` (RULING (CTO) W7 RULE 7 SELF-CHECK, items 1 and 2).
Branch `feat/w7-as-integration`, base `916df4e99`. Not pushed.

## Commits

| Commit | What |
|---|---|
| `c7224ea7f` | test: `sidecar/tests/test_w7_activity_rule7.py` (25 tests) and the promtool case `tests/prometheus/alert-rules-w7-activity.test.yml` (red) |
| `793c49893` | fix: signals module, off paths, save path, Service status row, bell guidance and categories, rule plus `rule_files`, en/fr/ar strings, runbook line, consequent pins |
| `804d45549` | fix (consequent): the gauge added to the closed W9-2 export profiles in `sidecar/app/metrics_profiles.py` |
| `6053ffe8a` | this report, first version |
| `4817f2bf4` | test (ruling A, red): the sidecar wipe bell, one bell row on HA, the layout split, the bell page paths; `admin-ui/.../healthEndpointActivity.test.js` |
| `8544cf22c` | fix (ruling A): the sidecar wipe bell, `inbox.SIDECAR_BELL_ALERTS`, rule mounted in docker-compose.yml only, prometheus-standard.yml back to the base, update list, strings, runbook |
| `de036e526` | chore: Zabbix templates and the W9-2 pack, from the generators only |
| `2f579943f` | feat: the Endpoint activity row on Service status (healthPlainGroups.js, healthRowNote) |
| next commit | this report, with "Out-of-path steps (ruling A)" |

## What changed

- `sidecar/app/endpoint_activity/signals.py` (new):
  - `GRACE_SECONDS = 600` (20 retries at 30 s).
  - Gauge `swg_endpoint_activity_wipe_pending_oldest_seconds` (livemax across workers). It reads 0 when nothing is pending and at least 1 while something is.
  - Counters `swg_endpoint_activity_trail_lost_total` and `swg_endpoint_activity_retention_drop_failures_total`.
  - `health_row()`: fields `wipe_pending`, `wipe_oldest_pending_seconds`, `grace_seconds`, `trail_lost_total`, `trail_lost_last_at`, `retention_drop_failures_total` and `retention_drop_last_failure_at`. It also carries `state` (ok/off/warn/fail), `reason`, `detail` and `honesty`.
  - Bell rows `endpoint_activity:trail_lost` and `endpoint_activity:retention_failing`. Each write has a 5 s limit and is logged when it fails.
- `off_paths.py`:
  - Pending tenants and the install wipe now record when they went pending (`_pending_since`, `_install_wipe_since`, `pending_since()`).
  - The gauge is refreshed on every mark, every clear and every retry tick.
  - A lost trail row (`_row`, formerly only the `logger.error` near line 50) now calls `signals.trail_row_lost`.
  - At start, a retention index that cannot be moved, or a saved value that cannot be read, is counted. A later success clears it.
- `retention_settings.py` (`put_retention`): the save path counts a failure and clears it once the retention is applied.
- `metrics_api.py`: the row is added to `dashboard_system_health`. Line 2649 is edited in place and the builder `_endpoint_activity_health_row` sits at the end of the file, so the console cites at :2347, :2722 and :2955 do not move. The row is in group `sensor`, so it never gates `edge_ready`. Its status uses only the existing vocabulary (healthy / not_configured / unhealthy), so Nagios and Zabbix read it as before.
- `notifications/inbox.py`: GUIDANCE entries are added at the end of the file (the cite at :559 is kept) for `endpoint_activity.wipe_overdue` (first `EndpointActivityWipePending`; ruling A moved it), `endpoint_activity.trail_lost` and `endpoint_activity.retention_failing`. `preferences.py` puts all three in category `system`.
- `monitoring/prometheus/alert-rules-w7-activity.yml`: `EndpointActivityWipePending`, `max without (pid) (gauge) > 0`, `for: 10m`, critical. It is listed in `prometheus.yml` and `prometheus-ha.yml`. Under ruling A it is no longer in `prometheus-standard.yml`, which Lite reads.
- admin-ui `system.json` (en/fr/ar): `healthPage.components.endpoint_activity` and `healthPage.endpointActivity.{ok, offInstall, offBox, wipePending, wipeOverdue, trailLost, retentionFailing, bell.{wipePending, trailLost, retentionFailing}.{title, todo}}`.
- `docs/ops/PILOT-ALERTS.md`: one line for the alert.

### Design choices to review

1. **Superseded by ruling A (see "Out-of-path steps (ruling A)").** My first version made the Alertmanager alert the wipe's bell row. The Community boxes run the Lite layout, whose Prometheus does not load the rule, so the sidecar now opens the wipe bell row itself.
2. **The bell family is three entries, one per failure, not one shared entry.** Each clears differently:
   - the wipe clears when the rows are deleted;
   - a lost trail row never clears by itself (the admin closes it);
   - the retention clears at the next start or save that applies it.

   All three share the "Endpoint activity" wording and category `system`.
3. **`status` keeps the existing vocabulary; the brief's ok/warn/fail is in `state`.** A new status value would read as "not verified" in the W9-3 Nagios and Zabbix checks.
4. **State is per process, as the brief says.**
   - Every worker does the install wipe at start, so all workers agree on it.
   - A box or group off is pending only in the worker that served the request, so another worker can show the row without it.
   - The row says so in its `honesty` text, and the alert covers every process.
   - A restart starts the age again; this is pinned by a test.
5. **"Never enabled" says so.** The row is `not_configured` with reason `off_install` when the install flag is 0, or `off_box` when the box switch is off or was never set. A switch store that cannot be read is never reported as off.
6. **A lost trail row keeps the row at `warn` until the process restarts**, because the row is lost for good. A retention failure keeps it at `warn` until the retention is applied. The totals stay.

## Red, then green

- Red (`logs/01-red.log`; test commit over base code): 26 tests, 6 failed and 19 errors, each by name. The errors are a `ModuleNotFoundError` for `signals` in the fixture. The promtool case failed with "rule file 'alert-rules-w7-activity.yml' not found". The 1 pass is `test_the_rule_has_a_promtool_case`, which only checks that the case file exists.
- Green at `804d45549`: 24 of 25 in my file pass. The promtool case passes. The neighbour set was 811 passed; the 11 reds then outside my paths are fixed by the out-of-path steps below.
- I corrected two of my own new tests in the fix commit; no existing assertion changed:
  - the fake DB now also has the collections the retention page reads;
  - `test_the_retry_that_succeeds_clears_health_and_the_gauge` now expects `retention_failing`. With the store down at start, the same start also could not move the expiry index, and that is correctly still reported.
- The scoped sets run are listed below. Logs are in `/home/odinzero/vm-work/team/tmp/w7-rule7/logs/`.
  - pytest:
    - activity: off_trail, off_retry_deferred_start, retention_cache, ingest, desired_state_p95, endpoint_activity_*, w7_as10;
    - health and notifications: system_health, w5_sso_off_surface, notifications_enterprise, w8c_bell, w8_guidance_nav_labels, w9_5b, w6f_*, w6r, w11_s05b;
    - export and monitoring: w9_2_*, w9_3_*, error_codes;
    - other: hunt_p1_*, w6f_console_metrics_cites, w11_a35_role_table*;
    - `tests/scripts/test_w3_k_r2_compose_overlays.py` and `tests/scripts/test_alert_rules_promtool_live.py` (all cases).
  - Admin UI vitest: the 12 i18n and Health test files (320 passed) and `team/tmp/w7-as-int/ui-cites.sh` (19 files, 338 passed).
  - The full suite was not run.

## Mutation proof (`logs/14-mutate.log`; all killed, tree restored)

| Mutation | Fails |
|---|---|
| M1 a pending tenant's start not recorded (`_pending_since[...]` dropped) | `test_a_pending_group_deletion_shows_on_health_with_its_age`, `test_two_pending_scopes_...` |
| M2 pending state not reported (`pending_since` returns `[]`) | `test_a_pending_install_wipe_shows_on_health_with_its_age`, `test_a_wipe_pending_past_the_grace_is_fail_and_not_before` |
| M3 gauge always 0 | `test_the_gauge_follows_the_oldest_pending_wipe_past_the_grace`, `test_the_retry_that_succeeds_clears_health_and_the_gauge` |
| M4 lost trail row not signalled | `test_a_lost_trail_row_moves_its_counter_shows_on_health_and_rings_the_bell` |
| M5 retention failure at start not signalled | `test_a_retention_drop_failing_at_start_moves_its_counter_and_rings_the_bell` |
| M6 rule `for: 5m` | `test_the_grace_is_10_minutes_...` and the promtool case |
| M7 box off reported as ok | `test_box_switch_never_turned_on_says_off`, `test_box_switched_off_says_off` |

## promtool

The pinned image `prom/prometheus:latest@sha256:e4254400…` is present locally. It was run with `--network none --pull never`, the same way as `tests/scripts/test_alert_rules_promtool_live.py`.

- `promtool check rules alert-rules-w7-activity.yml`: `SUCCESS: 1 rules found`
- `promtool test rules alert-rules-w7-activity.test.yml`: `SUCCESS`. The cases are: fires at 11m, quiet at 9m, quiet at 0, quiet when done inside the grace, clears after the retry.
- Control check: a wrong expected age (11m instead of 12m) makes promtool report FAILED with rc=1, so the case really evaluates.

## Rule-7 table

| Surface | This change |
|---|---|
| Health | Service status row `endpoint_activity` (sensor), shown in the extras group with the console's own words. Its states are off, ok, warn (pending, trail lost, retention failing) and fail (pending past 10 min). |
| Metric | `swg_endpoint_activity_wipe_pending_oldest_seconds`, `swg_endpoint_activity_trail_lost_total`, `swg_endpoint_activity_retention_drop_failures_total`; `swg_system_health_up{component="endpoint_activity"}`. The gauge is in the operations export profile. |
| Alert / bell | The sidecar opens all three bell rows on every pack: `endpoint_activity.wipe_overdue` (critical), `endpoint_activity.trail_lost` and `endpoint_activity.retention_failing` (warning). All three are category `system`, which reaches chat. On HA, `EndpointActivityWipePending` (critical, `for: 10m`) pages through Alertmanager and adds no bell row. |
| Dashboard | none (after the cut) |
| Loki | The existing log lines stay (counts and type names only; `test_endpoint_activity_never_exported` is green). |
| SIEM | none |
| Backup / update | No new state on disk; the counters are in memory per process. The `endpoint_activity` store is still never backed up. |
| Packs | Every pack (Community, Business, Company): the row and the three bell rows come from the sidecar. The Prometheus rule loads only on the lab `ha` layout and the obs-lite `prometheus`; every Lite-layout box, which includes every Community pack, runs without it. |
| Runbook | `docs/ops/PILOT-ALERTS.md`, last line |

## Consequent changes (add only)

- `sidecar/tests/test_system_health.py` and `sidecar/tests/test_w5_sso_off_surface.py`: `endpoint_activity` added to the pinned component ids.
- `sidecar/tests/fixtures/w9_2_export_table.json`: regenerated with `python -m sidecar.tests.w9_2_export_table --write`. The diff is 26 added lines and nothing removed.
- `sidecar/app/metrics_profiles.py`: the gauge added to the operations push profile, the operations pull profile and the label table.
- `sidecar/tests/conftest.py`: an autouse reset of the per-process counters.

No existing assertion was loosened. No route was added, so the role table is untouched; `test_w11_a35_role_table*` is green.

## Lead's text fix (CTO, found by W8)

The page is now named the real way:

- Rule annotation and promtool case: "Check System › Service status" (was "System › Health").
- Bell guidance: "System › Service status".
- Runbook: "System › Service status".
- Console strings: in that first fix they named "the Service status page" without a menu path. Ruling A replaced them with the menu path, registered in `navPathCopy.js` (see below).
- My own comments and docstrings no longer say "Health".

After the fix, promtool, the i18n tests and the guidance-label test were run again and are green.

## Out-of-path steps (ruling A)

RULING (CTO) W7 WIPE ALERT PATH (option A) and W7 RULE 7 EXTRA FILES. Test commit `4817f2bf4` (red) comes before `8544cf22c`, `de036e526` and `2f579943f`.

### History: the first attempt stopped at LITE-PIN

My first attempt added the mount to `compose/layout/standard.yml`. That attempt was never committed. Every Lite argv reads that file, so `test_the_lite_render_is_the_bases[lite]` and `[lab-lite]` failed, each with 7 changed lines (the new mount). I stopped and reported it, and the CTO ruled option A.

### The wipe bell (sidecar, every pack)

`signals.wipe_progress()` runs after every retry (`off_paths.retry_tick`, the 30 s loop body) and once at start. It works like this:

- A wipe pending at least `GRACE_SECONDS` (600) opens `endpoint_activity:wipe_overdue` once. The row is critical, has category `system`, links to `/health` and carries the label `pending`.
- It never opens before the grace. The retries do not write it again.
- If the bell write fails, the next tick tries again, and the loop keeps running until the row is settled.
- The row is cleared once nothing is pending. At start, with nothing pending, a row that an earlier process left open is cleared.
- No Prometheus or Alertmanager is involved.

Bell text, verbatim:

- Server row (inbox GUIDANCE, English, the text the bell shows today):
  - title: "Endpoint activity that was turned off is still stored"
  - what to do: "An admin turned endpoint activity off (or this appliance was installed with it off) and the collected rows were to be deleted, but the deletion has waited more than 10 minutes: the database or the switch store does not answer. Until it is done, the rows the admin turned off are still kept on the appliance. The appliance retries by itself every 30 seconds. Check System › Service status: the database must be working. This clears by itself once the rows are deleted."
  - summary: "1 endpoint activity deletion has waited more than 10 minutes: the rows an admin turned off are still stored."
- Console strings, `healthPage.endpointActivity.bell.wipeOverdue`:
  - en-US
    - title: "Endpoint activity that was turned off is still stored"
    - todo: "The deletion has waited more than 10 minutes because the database or the switch store does not answer. The appliance retries by itself every 30 seconds. Check System › Service status: the database must be working. This clears by itself once the rows are deleted."
  - fr-FR
    - title: « Des données d’activité désactivées sont toujours conservées »
    - todo: « Leur suppression attend depuis plus de 10 minutes, car la base de données ou le stockage des réglages ne répond pas. L’appareil réessaie de lui-même toutes les 30 secondes. Vérifiez Système › État des services : la base de données doit fonctionner. Cette alerte disparaît d’elle-même une fois les données supprimées. »
  - ar-SA
    - title: «ما زال نشاط الحواسيب الذي أُوقف محفوظًا»
    - todo: «ينتظر الحذف منذ أكثر من 10 دقائق لأن قاعدة البيانات أو مخزن الإعدادات لا يستجيب. يعيد الجهاز المحاولة تلقائيًا كل 30 ثانية. تحقّق من النظام › صحة الخدمة: يجب أن تعمل قاعدة البيانات. يزول هذا التنبيه تلقائيًا بعد حذف البيانات.»
- Menu names: the System menu is `common.nav2.system` (System / Système / النظام) and the page is `common.nav2.status` (Service status / État des services / صحة الخدمة).
- The trail-lost and retention todos now name the same path.
- All three todo strings are registered in `admin-ui/src/i18n/navPathCopy.js`, added only and kept in sorted order. This file is outside the brief's listed paths, but `nav-path-copy.test.js` requires every " › " string to be registered there.
- The fr and ar bell strings have no consumer yet: the bell shows the server's English text, like every inbox row.

### One event, one bell row on HA

- My choice: keep `EndpointActivityWipePending` out of the bell.
  - `inbox.SIDECAR_BELL_ALERTS` lists it, and `sync_alertmanager` skips it. The loop line is edited in place, so no line cite moves.
  - Alertmanager still pages the alert to its own receivers.
- Why not share one key:
  - The sidecar row must exist without Alertmanager (Lite).
  - A shared key needs two writers on one row, which is the edge-trim "parts" pattern (two flags and a resolve only when both are clear). Two writers on the same row could also clear each other's state.
  - A row of that alert left by an earlier sync is resolved, because the alert is no longer counted as firing.
- Proof: `test_on_ha_a_wipe_overdue_with_the_alert_firing_gives_exactly_one_bell_row`. The sidecar's row stays open, and three Alertmanager syncs list the firing alert plus one other alert. The result is exactly one open row for the event, `endpoint_activity:wipe_overdue`. The other alert's row exists, which proves the sync ran.
- Mutation M11 (the alert allowed back into the bell) makes this test fail.
- Not tested: on HA the sidecar's chat dispatch of this row and an Alertmanager receiver pointed at the same chat could both post.

### Which Prometheus config each layout reads (rendered with the repository's own argv builders)

| Config file | Service and layout | Lists the rule |
|---|---|---|
| `prometheus.yml` | docker-compose.yml `prometheus`, profile `obs-lite` (laptop/OSS) | yes, and mounts it |
| `prometheus-ha.yml` | docker-compose.yml `prometheus_ha`, lab `ha` layout only | yes, and mounts it |
| `prometheus-standard.yml` | `prometheus_ha` with its mounts replaced by `compose/layout/standard.yml` (`volumes: !override`): lab `standard`, lab `lite` and every Community pack (`scripts/release/lib-community-compose.sh` stacks standard.yml, lite.yml and the pack) | no; byte-equal to origin/programme/r1.1.0 |

HA render, the lab `ha` argv through `compose_config_test.deploy_print_compose_argv`, rendering only (`logs/39-evidence.log`). The `prometheus_ha` volumes are:

```
prometheus_ha_data -> /prometheus
prometheus-ha.yml -> /etc/prometheus/prometheus.yml (ro)
alert-rules.yml -> /etc/prometheus/alert-rules.yml (ro)
alert-rules-w3k-ca.yml -> /etc/prometheus/alert-rules-w3k-ca.yml (ro)
alert-rules-w3p-redis.yml -> /etc/prometheus/alert-rules-w3p-redis.yml (ro)
alert-rules-w6r-cert.yml -> /etc/prometheus/alert-rules-w6r-cert.yml (ro)
alert-rules-w6f-outage.yml -> /etc/prometheus/alert-rules-w6f-outage.yml (ro)
alert-rules-w7-activity.yml -> /etc/prometheus/alert-rules-w7-activity.yml (ro)
secrets -> /etc/prometheus/secrets (ro)
```

The lite and lab-lite renders, through `tests/scripts/w9_5_lite_render.py`, show 0 changed lines against base 94ec21a04. Their `prometheus_ha` reads `prometheus-standard.yml` and the six base rule files; it does not mount the w7 file.

### Files Lite reads, compared byte for byte

- Scope: the compose files of the Lite argvs plus every bind-mount source of the two Lite renders (1016 tracked files), compared with origin/programme/r1.1.0.
- 1007 are byte-equal.
- My changes touch two of the others, both deliberately:
  - `docker-compose.yml`: two lines, in services that the Lite layout replaces (proved by the render identity).
  - `scripts/release/build-update-bundle.sh`: one line in `UPDATE_CONFIG_PATHS` (the non-Lite list).
- `scripts/retrain_edge.py` shows as different only because it is a symlink and my compare read its target; it is unchanged.
- Six other files differ because of earlier W7 commits that are not mine: `a01c5a4c9`, `928bca67d`, `bfd9c192e`, `0000043aa`.
- `prometheus-standard.yml`, `compose/layout/standard.yml`, `compose/layout/lite.yml` and `compose/packs/*` are byte-equal.

### LITE-PIN

The LITE-PIN checks come from `grep -rln "LITE-PIN\|LITE_PIN" tests sidecar/tests scripts`. All are green:

- `test_w9_5_pagerduty_compose.py`, including `test_the_lite_render_is_the_bases[lite]` and `[lab-lite]`
- `test_w9_6_compose.py`
- `test_w9_5b_alertmanager_mgmt_egress.py`
- `test_w7_as10_activity_flag_layouts.py`
- `test_w9_4_keycloak_mgmt_egress.py`

### Update bundle list

`python3 -I scripts/release/update_config_paths.py --write` returned rc 0, then `--check` returned rc 0.

```
@@ -76,6 +76,7 @@ UPDATE_CONFIG_PATHS=(
   monitoring/prometheus/alert-rules-w3p-redis.yml
   monitoring/prometheus/alert-rules-w6f-outage.yml
   monitoring/prometheus/alert-rules-w6r-cert.yml
+  monitoring/prometheus/alert-rules-w7-activity.yml
   monitoring/prometheus/alert-rules.yml
```

- `UPDATE_CONFIG_PATHS_LITE` (61 lines) is byte-equal to origin/programme/r1.1.0.
- `tests/scripts/test_w9_7_update_config_derived.py` is green.
- Image file list: `packaging/image/amastan-source-paths.txt` ships `monitoring/` whole (line 44), so the rule file is in the image without a change. packaging/ is not touched.

### Generators (no hand edit; W10 re-runs the same)

From the repository root:

```
PYTHONDONTWRITEBYTECODE=1 /home/odinzero/vm-work/ci/sidecar-venv/bin/python scripts/integrations/gen_zabbix_template.py
PYTHONDONTWRITEBYTECODE=1 /home/odinzero/vm-work/ci/sidecar-venv/bin/python scripts/integrations/gen_metrics_packs.py
```

They changed five files:

- `monitoring/integrations/zabbix/amastan-template-{6.0,7.0}.yaml`: 57 rule triggers. The only line removed is the "56 rules" header.
- `monitoring/integrations/prometheus-rules/amastan-rules.yml`: +10 lines.
- `host-agent/swg_host_agent/metrics_push_profiles.json` and `appliance-cli/internal/agent/metrics_push_profiles.json`: +5 lines each.

The Grafana dashboards and the README were rewritten byte-identically.

### Service status row in the console

- `healthPlainGroups.js` puts `endpoint_activity` in the extras group, next to `optional_sensors`, and exports `endpointActivityNote`, which maps the seven reasons to `healthPage.endpointActivity.*`.
- Two lines in `healthComponentLabel.js` `healthRowNote` call it. That file is outside the named file, but without it the reasons are never shown.
- A row with status unknown keeps the generic "cannot tell" note.
- Test: `admin-ui/src/features/system/lib/healthEndpointActivity.test.js`, 17 cases:
  - the row is in extras for each of the seven reasons;
  - each reason has its en-US words, never the server detail;
  - ok, off, warn and fail each have their own words;
  - en, fr and ar have the same keys, and each locale's note is its own string;
  - an unknown row still says why.

### Test counts (all under capped with w7-test-env.sh sourced)

- **Red** (`4817f2bf4` over the old code):
  - sidecar: 15 failed, 17 passed (`logs/30-redA.log`);
  - Admin UI: 16 failed, 1 passed (`logs/31-redA-ui.log`).
- **pytest, full scoped set** (`logs/34-setA.log`): 1288 passed, 3 skipped, 2 failed, 9 errors. The set is:
  - my set of 375 tests;
  - the role-table files: `role_table.py`, its snapshot, `test_w11_a35_role_table.py` and `test_w11_a35_role_table_shapes.py`;
  - the touched tests/scripts files: update list, LITE-PIN, compose layouts, promtool live.
- **The 11 non-passes** (2 failed, 9 errors) were "go required … cannot verify", because the test env PATH has no Go. Both files were re-run with the host's installed Go: `/home/odinzero/.local/go/bin`, `GOPROXY=off`, `GOTOOLCHAIN=local`, nothing downloaded. Result: `test_w9_7_r2_update_modes_units_lite.py` and `test_w9_update_compose_set.py`, 42 passed (`logs/38-go.log`).
- **Admin UI vitest:**
  - touched files: 22 files, 457 passed (`logs/35-ui.log`);
  - `team/tmp/w7-as-int/ui-cites.sh`: 20 files, 355 passed (`logs/36-ui-cites.log`).
- **promtool**, pinned image `--network none --pull never` (`logs/37-promtool.log`):
  - `check rules`: SUCCESS, 1 rule found;
  - `test rules`: SUCCESS.
- **Planted faults**, all killed with the tree restored (`logs/40-mutate.log`, `logs/41-ui-mutate.log`):
  - M1–M7 as before;
  - M8, no bell past the grace: 3 tests fail;
  - M9, the bell written again on every retry: `test_the_wipe_bell_is_one_row_never_raised_again_by_the_retries` fails;
  - M10, the bell never cleared: 3 tests fail;
  - M11, the alert back in the bell: the HA one-row test fails;
  - M12, a failed write never retried: 1 test fails;
  - U1, the row in no group: 7 tests fail;
  - U2, reasons not mapped: 9 tests fail.

### Test changes after the first red commit (mine, ruling A)

- The two Alertmanager-bell tests were replaced by the sidecar-bell tests and the one-row test.
- The config test now requires prometheus-standard.yml **not** to list the rule.
- The compose test now requires exactly docker-compose.yml `prometheus` and `prometheus_ha` to mount it.
- The bell key `bell.wipePending` became `bell.wipeOverdue`.
- The honesty check now looks for "bell".
- No assertion from before this brief was changed.

## Test-order leak

**Kind: (a) test isolation, not a product bug.** On a box, the retry loop lives as long as the process; here an earlier test's loop closed and left the state behind.

- **Symptom** (lead's scoped run at e3b9ab71b): `test_pf2_keycloak_health_sso.py::test_sso_off_keycloak_is_not_a_failed_component` and `test_sso_on_keycloak_starting[500]` / `[refused]` saw `endpoint_activity` "unhealthy". They passed alone and at 916df4e99.
- **How I found the test:** one instrumented run of the lead's order up to pf2 (248 files). A read-only pytest plugin recorded the `off_paths` and `signals` state after each test (`logs/50-probe.jsonl`). It reproduced the 3 failures.
- **The leaking test:** `test_admin_audit_rbac.py::test_auditor_forbidden_on_policy_post`.
  - Confirmed: that test plus pf2 alone gives the same 3 failures (`logs/51-pair.log`).
  - Earlier in the order, `test_activity_one_row_per_request.py::test_one_classified_request_is_one_row_with_dup_count_one` leaks the same state too.
- **How it leaks:**
  - The test starts the full app (TestClient lifespan) with `AMASTAN_ACTIVITY_SENSOR_ALLOWED` at its code default 0 and no activity store.
  - `at_start` therefore marks the install wipe pending: `off_paths._install_wipe_pending=True`, `_install_wipe_since` set.
  - Its retry task dies when the test's event loop closes.
  - The module globals stay. Before this brief nothing read them on Service status; my row does, so later tests saw "wipe pending".
- **Fix** (`sidecar/tests/conftest.py`): the autouse `_endpoint_activity_signals_fresh` now resets every per-process endpoint activity state before and after each test:
  - `signals.reset()`;
  - `off_paths._pending_tenants` and `_pending_since` cleared;
  - `_install_wipe_pending=False` and `_install_wipe_since=0.0`;
  - a finished `_retry_task` dropped. A live one is left alone.

  The pf2 assertion is unchanged.
- **Red then green:** `test_state_leak_probe_1_…` leaves the state exactly as such a start does, and `test_state_leak_probe_2_…`, which runs next in file order, must start clean.
  - Red at `1249216c7`: probe 2 failed with "the previous test's pending install wipe leaked into this one" (`logs/52-leak-red.log`).
  - Green with the fix: my file, the leaking test and pf2 give 59 passed (`logs/53-leak-green.log`).
- **Scoped-order run** (`logs/54-union.log`): **4268 passed, 51 skipped, 9 xfailed, 0 failed (exit 0).** It ran under capped with w7-test-env.sh sourced and the host's Go (`GOPROXY=off`).
  - Order: the lead's scoped order up to and including pf2 (248 files, so the leaking test runs before pf2), then my full set in the same order (43 more files).
  - That set includes the role-table files, `test_system_health.py`, `test_w5_sso_off_surface.py`, the update-list, LITE-PIN and compose-layout tests, and promtool live.
  - The probe still sees the pending state set inside the leaking tests, and it never carries into the next test.
  - The "Queue … bound to a different event loop" traceback at exit comes from `classifier_io._mongo_flusher_loop`. It is not mine, and it is also in the lead's log (30 times) and in my run before the fix.

## Still open

- **Per process.** Each worker opens and clears the row for its own wipe. If the same tenant is pending in two workers, the first to finish clears the shared row while the second still waits. The second's next overdue event opens it again; within one event the row stays cleared. The row's honesty text says it is per process.
- **k8s.** `deploy/k8s/config/prometheus-k8s.yaml` does not load the rule (unchanged). The sidecar bell covers k8s too.
- **Not run.** Lab deploy and the QA manifest were not run, because nothing is deployed. The full sidecar suite was not run.
