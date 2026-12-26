"""FastAPI application entrypoint: lifespan, routers, health, and Prometheus metrics."""

from contextlib import asynccontextmanager
import asyncio
import contextlib
import httpx
import logging
from fastapi import Depends, FastAPI, Response, HTTPException
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST
from redis import exceptions as redis_exceptions
from starlette.requests import Request

from . import blocklist_local, config, database, tracing, classifier, whitelist_local
from .async_runtime import (
    cancel_tracked_tasks,
    cancel_tracked_tasks_named,
    collect_psutil_hardware_metrics,
    create_tracked_task,
    prometheus_metrics_payload,
    run_blocking,
)
from .admin_identity import get_admin_identity
from .metrics_scrape_auth import require_metrics_reader
from .redis_call import RedisCircuitOpenError, RedisUnavailableError
from .redis_startup import RedisStartup
from .admin_session import AdminSessionMiddleware
from .data_plane_guard import DataPlaneGuard
from .enrol_jwt_guard import EnrolJwtGuard
from .validation_errors import register_validation_error_handler
from .effective_config import router as effective_config_router
from .sidecar_role import current_role, include_routers, mounts_group, runs_leader_jobs
from .auth import get_tenant_key
from .admin import router as admin_router
from .admin_whitelist import router as admin_whitelist_router
from .admin_network import router as admin_network_router
from .admin_network_dns import router as admin_network_dns_router
from .admin_network_host import router as admin_network_host_router
from .admin_email import router as admin_email_router
from .admin_keycloak_ldap import router as admin_keycloak_ldap_router
from .admin_keycloak_broker import router as admin_keycloak_broker_router
from .admin_keycloak_kerberos import router as admin_keycloak_kerberos_router
from .admin_directory_users import router as admin_directory_users_router
from .admin_directory_computers import router as admin_directory_computers_router
from .directory_sync.routes import router as directory_sync_router
from .appeals import router as appeals_router
from .admin_appeals import router as admin_appeals_router
from .admin_rbi import router as admin_rbi_router
from .user_rbi import router as user_rbi_router
from .admin_wildcards import router as admin_wildcards_router
from .admin_scripts import router as admin_scripts_router
from .admin_ops_api import router as admin_ops_router
from .admin_models_api import router as admin_models_router
from .auth_login import router as auth_login_router
from .backup_api import router as backup_router
from .update_api import router as update_router
from .metrics_api import router as dashboard_metrics_router
from .dashboard_trends import router as dashboard_trends_router
from .search_api import router as search_router
from .logs_api import router as logs_router
from .user_prefs import router as user_prefs_router
from .role_table import router as role_table_router
from .dashboard.routes import router as dashboard_layout_router
from .console_switch import ConsoleW8OffGate, router as console_switch_router
from .classifier import router as classifier_router
from .dlp_tap_routes import router as dlp_tap_router
from .scan import router as scan_router
from .scan import admin_router as scan_admin_router
from .dns import router as dns_router
from .dns import admin_router as dns_admin_router
from .intel import router as intel_router
from .intel import api_v1_router as intel_api_v1_router
from .correlation import router as correlation_router
from .correlation import correlator_task
from .phish.routes import router as phish_router
from .phish.routes import api_v1_router as phish_api_v1_router
from .ztna import router as ztna_router
from .access import router as access_router
from .saas_posture.routes import router as saas_posture_router
from .m3 import router as m3_router
from .honesty import router as honesty_router
from .proxy_compliance.routes import router as proxy_compliance_router
from .identity.team_rules import router as identity_team_rules_router
from .identity.console_role_map import router as identity_console_role_map_router
from .identity.timed_exceptions import router as identity_timed_exceptions_router
from .identity.rules import router as identity_rules_router
from .retention_settings import router as retention_settings_router
from .runbooks.routes import router as runbooks_router
from .reporting.routes import router as reporting_router
from .reporting.scheduler import report_scheduler_task
from .lab_benchmark_routes import router as lab_benchmark_router
from .redaction import set_redaction_config
from .workers.learner import learner_task, janitor_task
from .workers.offline import offline_heavy_worker, init_offline_heavy_stream_group
from .intel.scheduler import intel_sync_task
from .workers.whitelist_feed import whitelist_feed_task
from .workers.domain_blocklist_feed import domain_blocklist_feed_task
from .workers.edge_policy_snapshot import edge_policy_snapshot_task
from .workers.traffic_janitor import traffic_janitor_task
from .workers.rbi_reaper import rbi_reaper_task
from .workers.siem_forwarder import siem_forwarder_task
from .workers.shadow_worker import shadow_it_worker_task
from .workers.dlp_worker import dlp_worker, start_dlp_worker_background
from .workers.dlp_tap_worker import dlp_tap_stream_worker, start_dlp_tap_worker_background
from .routes.dlp import router as dlp_router
from .routes.dlp_events import router as dlp_events_router
from .ai_pack.admin_routes import router as ai_guard_admin_router
from .ai_pack.tasks import ai_pack_task
from .ai_pack.internal_routes import router as ai_guard_internal_router
from .metrics_export import router as metrics_export_router
from .metrics_push import router as metrics_push_router
from .own_monitoring import router as own_monitoring_router
from .routes.dlp_legacy import router as dlp_legacy_router
from .routes.dlp_partner import router as dlp_partner_router
from .routes.dlp_policy_admin import router as dlp_policy_admin_router
from .error_codes.routes import router as error_codes_router
from .licensing.routes import router as licensing_router
from .integrations.routes import router as integrations_router
from .integrations.email_ingest_routes import router as email_ingest_router
from .integrations.soar_inbound_routes import router as soar_inbound_router
from .security_packs.routes import router as security_packs_router
from .pilot.routes import router as pilot_router
from .pilot.admin_routes import router as pilot_admin_router
from .certificates import router as certificates_router
from .tasks.routes import router as tasks_router
from .notifications.routes import router as notifications_router
from .mail.routes import router as mail_engine_router
from .preferences_ssh import router as preferences_ssh_router
from .preferences_admin_ui import router as preferences_admin_ui_router
from .pilot.dlp_routes import router as pilot_dlp_router
from .pilot.desired_state import router as pilot_desired_state_router
from .endpoint_activity.routes import router as endpoint_activity_router
from .pilot.activity_routes import router as pilot_activity_router
from .browser_catalog.routes import admin_router as browsers_admin_router
from .browser_catalog.routes import pilot_router as browsers_pilot_router
from .pilot_saas_seed import load_pilot_saas_seed_domains
from .routes.categories import router as categories_router
from .routes.shadow_it import router as shadow_it_router
from .edge_policy.routes import router as edge_policy_router
from .edge_policy.bundle_route import router as edge_policy_bundle_router
from .edge_policy import suffix_table
from .selftest.loop import selftest_notification_task
from .selftest.routes import router as selftest_router

logger = logging.getLogger(__name__)

# DIAG 10C / F-131: ADMIN_PASSWORD_HASH guard belongs on processes that serve sign-in, not
# on content workers that share app.config. Gunicorn preloads main:app in the master (compose
# command for sidecar / sidecar-a..d), so this runs once before any worker serves. Classify
# and jobs replicas never mount control/admin routes (and classify never receives
# ADMIN_PASSWORD_HASH) — skip the call there; control / all still fail closed. Basic-auth
# guards (B8 / B-018) stay at app.config import for every role.
if mounts_group("control"):
    config.assert_admin_surface_config()


def _log_goblin_hop_configuration() -> None:
    url = (getattr(config, "GOBLIN_HOP_URL", None) or "").strip()
    if not url:
        logger.info("GOBLIN_HOP_URL unset: RBI hop integration disabled until configured")


def _log_appeal_address_problem() -> None:
    """Say once at start when the block page's forms cannot reach this appliance (a missing
    APPEAL_BASE_URL or one the rule in appeal_base refuses: loopback in any spelling, the management
    address, a path, ...; a filter exemption for another host). Called when this module loads:
    gunicorn preloads it in the master, so a sidecar container says it once, not once per worker.
    Only the web sidecar builds those pages; the workers that share its image never load this.
    The sentence names what is wrong, never the value (it may hold a password or a line break)."""
    why = config.appeal_base_problem()
    if why:
        logger.warning(
            "%s. Fix: remove APPEAL_BASE_URL (and APPEAL_BYPASS_HOST) from the appliance settings so the "
            "data address is used, or set APPEAL_BASE_URL to http:// or https://, a gateway name the staff "
            "PCs reach through the proxy and, if needed, a port, with nothing after it (never the "
            "management address); then restart the appliance's services.",
            why,
        )


_log_appeal_address_problem()


def _log_password_list_problem() -> None:
    """Say once at start (module load, preloaded in the gunicorn master) when the common-password
    list cannot be read (F-016 / W2-PF6). The sidecar still starts: a password file must not take
    the classify hop down. Every password set/change answers 422 meanwhile, and the inbox carries a
    critical item (notifications.inbox.sync_password_list)."""
    from .password_policy import common_password_list_problem

    why = common_password_list_problem()
    if why:
        logger.error("Password checks cannot run: %s. Reinstall the sidecar image to restore it.", why)


_log_password_list_problem()


def _log_audit_signing_key_problem() -> None:
    """Say once at start (module load, preloaded in the gunicorn master) when the admin trail has no
    usable signing key (W6-R, founder ruling 2026-12-20, L3141). The sidecar still starts; Health shows
    "Admin trail signing" red and the inbox carries a critical item. Names the case, never the key."""
    from .audit_chain import SHORT_KEY_GUIDANCE, SIGNING_KEY_MIN_LENGTH, signing_key_problem

    problem = signing_key_problem()
    if problem is None:
        return
    # The appliance start (amastan-stack.service -> stack prepare) adds a missing key and never changes a set
    # one. A release image has no shell and the SSH gate refuses stack-restart, so name only the appliance restart.
    if problem == "missing":
        why = "missing"
        fix = "Restart the appliance: on start it adds a missing signing key by itself."
    else:
        why = f"shorter than {SIGNING_KEY_MIN_LENGTH} characters"
        fix = SHORT_KEY_GUIDANCE  # a restart keeps it; never "support replaces it"
    logger.critical(
        "AUDIT_CHAIN_SIGNING_KEY is %s: admin changes are recorded but not signed, so nobody can prove "
        "they were not edited. %s",
        why,
        fix,
    )


_log_audit_signing_key_problem()

# Tracked task names started only while this worker holds the background leader lock.
_LEADER_BACKGROUND_TASK_NAMES = frozenset(
    {
        "leader_lock_renew",
        "learner",
        "janitor",
        "offline_heavy",
        "threat_feed",
        "whitelist_feed",
        "domain_blocklist_feed",
        "edge_policy_snapshot",
        "traffic_janitor",
        "shadow_it",
        "dlp_worker",
        "dlp_tap_worker",
        "siem_forwarder",
        "rbi_reaper",
        "directory_drift",
        # W8 slice 3: builds the directory member index after each sync (leader lock).
        "member_index_build",
        "endpoint_reachability",
        "correlator",
        "report_scheduler",
        # notify_dispatch: Mongo lease (N25c-r2 / F-347) — not cancelled on Redis demotion
        "selftest_notify",
        "ai_pack",
        "rule_expiry",
        "licence_clock_tick",
        "identity_rules_d1_sweep",
    }
)


def _on_background_leader_renew_task_done(task: asyncio.Task) -> None:
    """Log and demote when the leader lock renewal task ends unexpectedly."""
    if task.cancelled():
        return
    exc = task.exception()
    if exc is None:
        if not database.background_leader:
            create_tracked_task(_demote_leader_background_workers(), name="leader_demote")
        return
    if isinstance(exc, database.LeaderLockRenewalFailed):
        logger.critical("Background leader lock renewal ended: %s", exc)
        create_tracked_task(_demote_leader_background_workers(), name="leader_demote")
        return
    logger.error("Unexpected failure in background leader lock renewal task", exc_info=exc)
    create_tracked_task(_demote_leader_background_workers(), name="leader_demote")

INITIAL_WHITELIST = [
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "yt3.ggpht.com",
    "youtubei.googleapis.com",
    "youtube-ui.l.google.com",
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "googleusercontent.com",
]


async def seed_data_if_empty():
    """Seed built-in + pilot SaaS domains only when the global whitelist is empty (first boot)."""
    if database.redis_client is None:
        return
    key = get_tenant_key("swg:whitelist", tenant_id="global")
    count = await database.redis_client.scard(key)
    if count and count > 0:
        return
    merged: list[str] = []
    seen: set[str] = set()
    for domain in [*INITIAL_WHITELIST, *load_pilot_saas_seed_domains()]:
        d = (domain or "").strip().lower()
        if not d or d in seen:
            continue
        seen.add(d)
        merged.append(d)
        await database.redis_client.sadd(key, d)
    if merged:
        from .policy.cache_invalidation import invalidate_domain_cache_pattern

        await invalidate_domain_cache_pattern("global", "*")
        if config.EDGE_POLICY_ENABLED:
            from .edge_policy.hooks import schedule_edge_policy_rebuild

            schedule_edge_policy_rebuild("global")
    logger.info("Seeded empty whitelist with %s domains (pilot SaaS pre-seed included)", len(merged))


async def seed_data():
    """Deprecated alias — use ``seed_data_if_empty`` on the background leader only."""
    await seed_data_if_empty()


async def _try_acquire_background_leader() -> bool:
    """Attempt Redis leader lock; on failure, disable background tasks on this worker."""
    try:
        database.background_leader = await database.acquire_background_leader_lock()
    except Exception:
        logger.exception(
            "Failed to acquire background leader lock at startup; background tasks disabled on this worker"
        )
        database.background_leader = False
    return database.background_leader


async def _demote_leader_background_workers() -> None:
    """Stop leader renewal and background workers after lock loss (allows re-election)."""
    database.background_leader = False
    renew = database.background_leader_renew_task
    if renew is not None and not renew.done():
        renew.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await renew
    database.background_leader_renew_task = None
    await cancel_tracked_tasks_named(_LEADER_BACKGROUND_TASK_NAMES)


async def _start_leader_background_workers() -> None:
    """Start renewal loop and leader-only background workers after lock acquisition."""
    if (
        database.background_leader_renew_task is not None
        and not database.background_leader_renew_task.done()
    ):
        return
    logger.info("This worker is background-task leader")
    await seed_data_if_empty()
    database.background_leader_renew_task = create_tracked_task(
        database.renew_background_leader_lock(),
        name="leader_lock_renew",
    )
    database.background_leader_renew_task.add_done_callback(_on_background_leader_renew_task_done)
    create_tracked_task(learner_task(), name="learner")
    create_tracked_task(janitor_task(), name="janitor")
    create_tracked_task(ai_pack_task(), name="ai_pack")
    from .rule_expiry import rule_expiry_task

    create_tracked_task(rule_expiry_task(), name="rule_expiry")
    if config.OFFLINE_HEAVY_ENABLED:
        await init_offline_heavy_stream_group()
        create_tracked_task(offline_heavy_worker(), name="offline_heavy")
    if config.THREAT_FEED_ENABLED or config.FF_INTEL_ENABLED:
        # OPS-06: the full intel sync (ioc:* for phishing / email-link checks + legacy threat:*),
        # same switch as POST /intel/refresh. Name kept: it is in _LEADER_BACKGROUND_TASK_NAMES.
        create_tracked_task(intel_sync_task(), name="threat_feed")
    if config.WHITELIST_TRANCO_AUTO_REFRESH:
        create_tracked_task(whitelist_feed_task(), name="whitelist_feed")
        # Pub/Sub starts on every worker via whitelist_local.start_background_tasks (F-108).
    if config.DOMAIN_BLOCKLIST_FEED_ENABLED:
        create_tracked_task(domain_blocklist_feed_task(), name="domain_blocklist_feed")
    if config.EDGE_POLICY_ENABLED:
        create_tracked_task(edge_policy_snapshot_task(), name="edge_policy_snapshot")
    if config.SHADOW_IT_ENABLED:
        create_tracked_task(shadow_it_worker_task(), name="shadow_it")
    if config.should_start_inprocess_dlp_job_worker():
        await start_dlp_worker_background()
        create_tracked_task(dlp_worker(), name="dlp_worker")
    elif config.DLP_ENABLED and config.DLP_WORKER_EXTERNAL:
        logger.info("DLP_WORKER_EXTERNAL=1: skipping in-process dlp_worker (external container)")
    if config.should_start_inprocess_dlp_tap_worker():
        await start_dlp_tap_worker_background()
        create_tracked_task(dlp_tap_stream_worker(), name="dlp_tap_worker")
    elif config.DLP_ENABLED and config.DLP_TAP_REDIS_STREAM and config.DLP_WORKER_EXTERNAL:
        logger.info("DLP_WORKER_EXTERNAL=1: skipping in-process dlp_tap_worker (external container)")


    create_tracked_task(traffic_janitor_task(), name="traffic_janitor")
    create_tracked_task(rbi_reaper_task(), name="rbi_reaper")
    # Always run: the loop idles until a destination exists — SIEM_WEBHOOK_URL env *or* the Admin UI
    # log-export setting. Gating on the env var made UI-configured SIEM forwarding silently do nothing.
    create_tracked_task(siem_forwarder_task(), name="siem_forwarder")
    if config.FF_CORRELATOR_ENABLED:
        create_tracked_task(correlator_task(), name="correlator")
    if getattr(config, "FF_REPORTS_ENABLED", True):
        create_tracked_task(report_scheduler_task(), name="report_scheduler")
    from .directory_sync.loop import directory_drift_task

    create_tracked_task(directory_drift_task(), name="directory_drift")
    from .identity.member_index import member_index_leader_task

    create_tracked_task(member_index_leader_task(), name="member_index_build")

    from .browser_catalog.reachability import endpoint_reachability_task

    create_tracked_task(endpoint_reachability_task(), name="endpoint_reachability")
    create_tracked_task(selftest_notification_task(), name="selftest_notify")
    from .licensing.clock_guard import licence_clock_tick_task

    create_tracked_task(licence_clock_tick_task(), name="licence_clock_tick")
    from .identity.more_than_group import sweep_task as identity_rules_d1_sweep_task

    # W11 s4 round 2b: D1 expiries and the bell items an inbox outage left pending.
    create_tracked_task(identity_rules_d1_sweep_task(), name="identity_rules_d1_sweep")


async def background_leader_election_loop() -> None:
    """Followers poll Redis and acquire the leader lock when the incumbent releases or expires."""
    interval = max(5, config.BACKGROUND_LEADER_LOCK_TTL_SECONDS // 3)
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        if database.background_leader:
            await asyncio.sleep(interval)
            continue
        try:
            acquired = await database.acquire_background_leader_lock()
            if acquired:
                database.background_leader = True
                if database.shutdown_event is not None:
                    database.shutdown_event.clear()
                await _start_leader_background_workers()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Background leader election attempt failed")
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup: Redis/Mongo/ML/whitelist/leader workers; shutdown: cancel tasks and close clients."""
    _log_goblin_hop_configuration()
    client = httpx.AsyncClient(
        limits=httpx.Limits(max_keepalive_connections=50, max_connections=100),
        timeout=httpx.Timeout(15.0),
        follow_redirects=True,
    )
    classifier.set_http_client(client)
    try:
        from .http_client_ip import validate_trust_proxy_config
        from .policy.deps import set_classifier_facade

        validate_trust_proxy_config()
        set_classifier_facade(classifier)

        if (config.DLP_ENGINE_URL or "").strip():
            from .dlp.engine_auth import validate_internal_token

            try:
                validate_internal_token(config.DLP_ENGINE_INTERNAL_TOKEN)
            except ValueError as exc:
                logger.warning(
                    "DLP_ENGINE_URL is set but internal token is invalid (%s); "
                    "engine calls will fail until DLP_ENGINE_INTERNAL_TOKEN is fixed",
                    exc,
                )

        # Start without Redis when it does not answer (proof33 run 5 / diag18: a raise here made
        # gunicorn exit 3 and Docker restart the sidecar in a loop until Redis was back). The client
        # is kept and reconnects on its own; steps that need Redis go through ``redis_steps``.
        redis_steps = RedisStartup(redis_answered=await database.init_redis(tolerate_outage=True))
        database.reset_shutdown_signal()
        await database.init_mongo()
        from .audit_chain import repair_audit_head_on_startup

        await repair_audit_head_on_startup()
        await database.ensure_bootstrap_admin_user()
        from .licensing.bootstrap import ensure_license_from_env
        from .licensing.guard import log_license_enforce_off_once

        log_license_enforce_off_once()
        await redis_steps.run("licence activation", ensure_license_from_env)
        try:
            from .pilot.store import sweep_stale_endpoints

            swept = await sweep_stale_endpoints()
            if swept:
                logger.info("Pilot stale sweep marked %s endpoints inactive", swept)
        except Exception:
            logger.warning("Pilot stale sweep on startup failed", exc_info=True)
        try:
            from .rbi_service import reconcile_sessions_after_goblin_restart

            ended = await reconcile_sessions_after_goblin_restart()
            if ended:
                logger.info("RBI reconcile ended %s stale sessions after Goblin check", len(ended))
        except Exception:
            logger.warning("RBI Goblin session reconcile on startup failed", exc_info=True)
        if config.SENTENCE_MODEL_EAGER:
            await classifier.init_sentence_model()
        if not config.LAZY_MILVUS_INIT:
            await classifier.init_milvus()
        # Replica loads are one-shots; the poll and Pub/Sub loops start once here either way and
        # wait for Redis themselves. Until a replica loads, classify reloads it per request (F-108).
        await redis_steps.run("whitelist replica load", whitelist_local.bootstrap_from_config)
        whitelist_local.start_background_tasks()
        await redis_steps.run("blocklist replica load", blocklist_local.bootstrap_from_config)
        blocklist_local.start_background_tasks()
        # W8 slice 3: every worker holds the member-index generation in memory (poll + pub/sub swap).
        from .identity import member_index

        await redis_steps.run("member index load", member_index.load_at_start)
        member_index.start_background_tasks()
        # W11 M6 part B: D1 reads a person's directory groups through the member-index adapter, on every worker.
        from .identity import person_groups

        person_groups.set_reader(person_groups.member_index_reader)
        # W2-J: module gauges for Prom alerts from the first scrape (not Health-page gated).
        try:
            from .metrics_api import refresh_edition_module_gauges

            refresh_edition_module_gauges()

            async def _edition_gauge_loop() -> None:
                while True:
                    try:
                        await asyncio.sleep(60.0)
                        refresh_edition_module_gauges()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.warning("edition module gauge refresh failed", exc_info=True)

            create_tracked_task(_edition_gauge_loop(), name="edition_module_gauges")
        except Exception:
            logger.warning("edition module gauge bootstrap failed", exc_info=True)
        # W6F LABA-05: the internet check (Health row, swg_upstream_* gauges). Every worker, no Redis and
        # no leader lock; a file lock keeps one prober per container.
        try:
            from . import upstream_probe

            upstream_probe.start_background_task()
        except Exception:
            logger.warning("upstream probe failed to start", exc_info=True)
        # W6F-LABA-ALERTS (LABA-02): MongoDB / Keycloak reachability for MongoDBDown / KeycloakDown every
        # 15 s from the start (not Health-page gated; no leader lock, so a Redis outage cannot stop it).
        try:
            from .dependency_probe import dependency_probe_loop

            create_tracked_task(dependency_probe_loop(), name="dependency_probe")
        except Exception:
            logger.warning("dependency probe failed to start", exc_info=True)
        # N25c / F-347: pull Alertmanager → Mongo without a console GET. Must not wait on the
        # Redis leader lock — during a Redis outage the lock is unavailable, but AM + Mongo still work.
        try:
            from .notifications.inbox import background_alertmanager_sync_task

            create_tracked_task(background_alertmanager_sync_task(), name="inbox_am_sync")
        except Exception:
            logger.warning("inbox alertmanager background sync failed to start", exc_info=True)
        # N25c-r2 / F-347: mail/chat/SNMP dispatch uses a Mongo lease (not the Redis leader).
        # Started on every worker with the mail engine enabled so a Redis demotion cannot stop delivery.
        try:
            from .mail import client as mail_client

            if mail_client.enabled():
                from .notifications.dispatch import notify_dispatch_task

                create_tracked_task(notify_dispatch_task(), name="notify_dispatch")
        except Exception:
            logger.warning("notification dispatch failed to start", exc_info=True)
        if config.EDGE_POLICY_ENABLED:
            suffix_table.reload_from_disk()
        # BE-01: every tenant; resolved at call time (one entry point for the sync).
        await redis_steps.run(
            "wildcard bases sync", lambda: database.sync_active_wildcard_bases(all_tenants=True)
        )
        from .retention_settings import apply_retention_overlay_at_start

        # BE-02: the sign-in log TTL index follows the value saved in Settings > Retention.
        await redis_steps.run("retention overlay", apply_retention_overlay_at_start)
        set_redaction_config(enabled=config.PII_REDACTION_ENABLED, mask=config.PII_REDACTION_MASK)
        tracing.init_tracing(app)

        role = current_role()
        database.reset_leader_token()
        # W2-PF29 / N25b: keep swg_edge_snapshot_change_lag_seconds ageing on every
        # role worker that can run leader jobs, independent of who holds the lock.
        # Survives LeaderLockRenewalFailed demotion (edge_policy_snapshot_task exits).
        if config.EDGE_POLICY_ENABLED and runs_leader_jobs(role):
            from .edge_policy.snapshot_builder import refresh_change_lag_metric
            from .workers.edge_policy_snapshot import _LAG_REFRESH_SECONDS

            async def _edge_change_lag_loop() -> None:
                while True:
                    try:
                        await asyncio.sleep(_LAG_REFRESH_SECONDS)
                        await refresh_change_lag_metric("global")
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.debug(
                            "edge change lag refresh failed (continuing)",
                            exc_info=True,
                        )

            create_tracked_task(_edge_change_lag_loop(), name="edge_change_lag")
        if runs_leader_jobs(role):
            create_tracked_task(background_leader_election_loop(), name="leader_election")
            if not redis_steps.redis_up:
                # The lock lives in Redis; the election loop above takes it once Redis answers.
                logger.info("Background leader election waits for Redis (will retry)")
            elif await _try_acquire_background_leader():
                database.background_leader = True
                if database.shutdown_event is not None:
                    database.shutdown_event.clear()
                await _start_leader_background_workers()
            else:
                logger.info(
                    "Background leader election active; another worker holds the lock (will retry)"
                )
        else:
            logger.info("Sidecar role=%s: skipping background leader jobs", role)

        redis_steps.start_deferred()
        logger.info(
            "AI-SWG V2 Sidecar started successfully (role=%s, redis=%s)",
            role,
            "ok" if redis_steps.redis_up else "waiting",
        )
        yield
    finally:
        if database.shutdown_event is not None:
            database.shutdown_event.set()

        await cancel_tracked_tasks()

        await _demote_leader_background_workers()
        if database.redis_client is not None:
            await database.release_background_leader_lock(swallow_errors=True)
        await whitelist_local.shutdown_background_tasks()
        await blocklist_local.shutdown_background_tasks()
        from .identity import member_index

        await member_index.shutdown_background_tasks()
        from .identity import person_groups

        person_groups.set_reader(None)
        await classifier.shutdown_milvus()
        await classifier.shutdown_sentence_model()
        if database.redis_client is not None:
            await database.redis_client.aclose()
        if database.mongo_client is not None:
            database.mongo_client.close()
        if hasattr(client, "aclose"):
            await client.aclose()
        logger.info("AI-SWG V2 Sidecar shut down")



# FA-078: Unified /api/v1 namespace (legacy routes remain for backward compatibility)
from fastapi import APIRouter as _APIRouter
api_v1 = _APIRouter(prefix="/api/v1")
api_v1.include_router(intel_api_v1_router)
api_v1.include_router(phish_api_v1_router)

def _api_docs_kwargs() -> dict:
    """F-069: no /docs, /redoc or /openapi.json in production or on the appliance (``:8000`` too).

    ``app.openapi()`` still works in-process for tests and tooling.
    """
    if config.ENVIRONMENT in ("production", "prod") or config.SWG_APPLIANCE_MODE:
        return {"docs_url": None, "redoc_url": None, "openapi_url": None}
    return {}


app = FastAPI(lifespan=lifespan, **_api_docs_kwargs())
register_validation_error_handler(app)
# Added first = innermost: with SWG_CONSOLE_W8 off, W8-only paths reach the router as an unknown path
# (before body parsing and method matching; console_switch.ConsoleW8OffGate).
app.add_middleware(ConsoleW8OffGate)
app.add_middleware(AdminSessionMiddleware)
app.add_middleware(EnrolJwtGuard)
# Added last = outermost: refuse non-agent paths on the data-plane port before anything else runs.
app.add_middleware(DataPlaneGuard)


async def _redis_outage_handler(request: Request, exc: Exception) -> JSONResponse:
    """A route that needs Redis while it is down answers 503 ``redis_unavailable``, not a 500 with a
    traceback per request. Nothing is allowed by this: the Wasm filter turns any non-verdict answer
    from /classify into its fail-closed 503 (FAIL-POLICY.md), as it did with the 500."""
    logger.warning(
        "%s %s: Redis unavailable (%s); answered 503", request.method, request.url.path, type(exc).__name__
    )
    return JSONResponse(status_code=503, content={"detail": "redis_unavailable"}, headers={"Retry-After": "5"})


for _redis_outage_exc in (
    redis_exceptions.ConnectionError,
    redis_exceptions.TimeoutError,
    RedisCircuitOpenError,
    RedisUnavailableError,
):
    app.add_exception_handler(_redis_outage_exc, _redis_outage_handler)


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, HTTPException):
        raise exc
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
            "path": request.url.path,
        },
    )
@api_v1.get("/health")
async def health_v1():
    return {"status": "ok", "version": "2.0", "api": "v1"}

# Phase 4 / X4: mount by SWG_SIDECAR_ROLE (classify | control | jobs | all).
# "classify" = everything Envoy's sidecar_cluster (b/c/d) and the Wasm filter call:
# /classify*, /dlp/tap/*, /audit/tunnel, /edge-policy/bundle, /appeal, /lab/benchmark/*,
# and the download-scan Lua's /scan/file.
# Control replicas mount classify too. Guarded by tests/test_sidecar_route_contract_x4.py.
ROUTER_GROUPS = [
        ("control", api_v1),
        ("classify", appeals_router),
        ("control", admin_appeals_router),
        ("control", admin_rbi_router),
        # F-165: block-page RBI launch is under /appeal/rbi* (Envoy → classify sidecar).
        # group "classify" also mounts on control (control mounts every group but jobs_only).
        ("classify", user_rbi_router),
        ("classify", classifier_router),
        ("classify", dlp_tap_router),
        # BE-03: the download-scan Lua (every Envoy template) posts to sidecar_cluster (b/c/d on HA).
        ("classify", scan_router),
        ("control", scan_admin_router),
        ("control", dns_router),
        ("control", dns_admin_router),
        ("control", intel_router),
        ("control", phish_router),
        ("control", correlation_router),
        ("control", ztna_router),
        ("control", access_router),
        ("control", saas_posture_router),
        ("control", m3_router),
        ("control", honesty_router),
        ("control", proxy_compliance_router),
        ("control", identity_team_rules_router),
        ("control", identity_console_role_map_router),
        ("control", identity_timed_exceptions_router),
        ("control", identity_rules_router),  # W11 s4: person and group web rules (storage + API)
        ("control", retention_settings_router),
        ("control", runbooks_router),
        ("control", reporting_router),
        ("classify", lab_benchmark_router),
        ("control", auth_login_router),
        ("control", user_prefs_router),
        ("control", role_table_router),  # W11 A35: GET /api/user/permissions
        ("control", dashboard_layout_router),
        ("control", console_switch_router),
        ("control", search_router),
        ("control", logs_router),
        ("control", backup_router),
        ("control", update_router),
        ("control", admin_whitelist_router),
        ("control", admin_router),
        ("control", admin_wildcards_router),
        ("control", admin_network_router),
        ("control", admin_network_dns_router),
        ("control", admin_network_host_router),
        ("control", admin_email_router),
        ("control", admin_keycloak_ldap_router),
        ("control", admin_keycloak_kerberos_router),
        ("control", admin_keycloak_broker_router),
        ("control", admin_directory_users_router),
        ("control", admin_directory_computers_router),
        ("control", directory_sync_router),
        ("control", dashboard_metrics_router),
        ("control", dashboard_trends_router),
        ("control", admin_scripts_router),
        ("control", admin_ops_router),
        ("control", admin_models_router),
        ("control", edge_policy_router),
        ("classify", edge_policy_bundle_router),
        ("control", licensing_router),
        ("control", effective_config_router),
        ("control", pilot_router),
        ("control", pilot_admin_router),
        ("control", certificates_router),
        ("control", tasks_router),
        ("control", notifications_router),
        ("control", error_codes_router),
        ("control", selftest_router),
        ("control", mail_engine_router),
        ("control", preferences_ssh_router),
        ("control", preferences_admin_ui_router),
        ("control", pilot_dlp_router),
        ("control", pilot_desired_state_router),
        ("control", endpoint_activity_router),  # W7 AS-1
        ("control", pilot_activity_router),  # W7 AS-2: POST /pilot/activity/events (TLS listener only)
        ("control", browsers_admin_router),
        ("control", browsers_pilot_router),
        ("control", integrations_router),
        ("control", email_ingest_router),
        ("control", soar_inbound_router),
        ("control", security_packs_router),
        ("control", categories_router),
        ("control", shadow_it_router),
        ("control", dlp_router),
        ("control", dlp_events_router),
        ("control", dlp_legacy_router),
        ("control", dlp_partner_router),
        ("control", dlp_policy_admin_router),
        ("control", ai_guard_internal_router),
        ("control", ai_guard_admin_router),
        ("control", metrics_export_router),  # W9-2
        ("control", metrics_push_router),  # W9-2
        ("control", own_monitoring_router),  # W9-6
]
include_routers(app, ROUTER_GROUPS)


def _metrics_route_dependencies(guard=get_admin_identity):
    """Return FastAPI dependencies for metrics routes when auth is required."""
    if config.METRICS_REQUIRE_AUTH:
        return [Depends(guard)]
    return []


@app.get("/hardware-metrics", dependencies=_metrics_route_dependencies())
async def get_hardware_metrics():
    """Return host CPU/memory snapshot (psutil via thread pool).

    Raises:
        HTTPException: 500 when collection fails.
    """
    try:
        hardware = await run_blocking(collect_psutil_hardware_metrics)
        return {
            "status": "success",
            "hardware": hardware,
        }
    except Exception:
        logger.exception("hardware-metrics collection failed")
        raise HTTPException(status_code=500, detail="Internal server error")


# Prometheus' own scrape token or a console operator (metrics_scrape_auth); no other route takes it.
@app.get("/metrics", dependencies=_metrics_route_dependencies(require_metrics_reader))
async def metrics():
    """Prometheus text exposition for scrape targets."""
    global _snapshot_age_refresh_failing
    from .classifier_metrics import refresh_redis_memory_gauges
    from .dlp.metrics import refresh_queue_backpressure_gauge
    from .edge_policy.snapshot_builder import (
        process_uptime_seconds,
        refresh_snapshot_age_at_scrape,
        swg_edge_snapshot_age_seconds,
    )

    await refresh_queue_backpressure_gauge()
    await refresh_redis_memory_gauges()
    if config.EDGE_POLICY_ENABLED:
        # W11 (b): the worker serving the scrape sets min(age of current.json, process uptime), so
        # EdgePolicySnapshotStale fires when builds and heartbeats stop or the age cannot be read (round 3;
        # livemax: a frozen leader value cannot hide it). Never the last value kept.
        try:
            await run_blocking(refresh_snapshot_age_at_scrape)
            _snapshot_age_refresh_failing = False
        except Exception as exc:  # noqa: BLE001 - a belt (the refresh does not raise); the scrape answers 200
            try:
                swg_edge_snapshot_age_seconds.set(process_uptime_seconds())
                fallback = "it reads the process uptime"
            except Exception:  # noqa: BLE001 - named in the warning below
                fallback = "setting the process uptime failed too"
            if not _snapshot_age_refresh_failing:
                _snapshot_age_refresh_failing = True
                logger.warning(
                    "edge_policy_snapshot: swg_edge_snapshot_age_seconds not refreshed at scrape (%s: %.120s); "
                    "%s (logged once until a refresh works)",
                    type(exc).__name__,
                    str(exc),
                    fallback,
                )
    payload = await run_blocking(prometheus_metrics_payload)
    return Response(content=payload, media_type=CONTENT_TYPE_LATEST)


# True while the scrape-time age refresh above fails: one warning per failure, not one per scrape.
_snapshot_age_refresh_failing = False


async def _ai_health_state() -> str:
    """``ok`` / ``down`` / ``off`` for the AI service; never raises (plan WP3)."""
    from .classifier_metrics import swg_ai_available
    from .modules import module_enabled

    # Skip Triton when the AI module is off (doc 24 §B, Amastan Lite) or ML disabled.
    # Do not set swg_ai_available when AI is off — AiClassificationDown is gated on the module gauge.
    if config.SWG_ML_DISABLED or not module_enabled("ai"):
        return "off"
    triton_base = config.TRITON_URL
    if not triton_base.startswith("http://") and not triton_base.startswith("https://"):
        triton_base = f"http://{triton_base}"
    triton_path = "/v2/health/live" if config.TRITON_SOFT_HEALTH else "/v2/health/ready"
    try:
        triton_resp = await asyncio.wait_for(
            classifier.http_client.get(f"{triton_base.rstrip('/')}{triton_path}"), timeout=4.0
        )
        up = triton_resp.status_code < 400
    except Exception:
        up = False
    swg_ai_available.set(1 if up else 0)
    if not up:
        logger.warning("/health: AI service (Triton) is down; rules still decide, unknown sites degrade")
    return "ok" if up else "down"


async def _ping_mongo_for_health() -> None:
    if database.mongo_client is not None:
        await asyncio.wait_for(database.mongo_client.admin.command("ping"), timeout=2.0)
    if database.mongo_collection is not None:
        await asyncio.wait_for(database.mongo_collection.database.command("ping"), timeout=2.0)


async def _health_dependency_state(name: str, ping) -> str:
    """``ok`` or ``down``; one warning line per failed probe (no traceback per healthcheck)."""
    try:
        await ping()
    except Exception as exc:
        logger.warning("/health: %s did not answer (%s)", name, type(exc).__name__)
        return "down"
    return "ok"


@app.get("/health")
async def health():
    """Process dependency liveness — not dataplane ``edge_ready``.

    PINGs Redis and Mongo. A 200 ``{"status":"ok"}`` means those deps answered.
    Envoy/HAProxy readiness is ``GET /api/dashboard/system-health`` (sidecar HTTP
    probe of Envoy admin ``/ready`` on the compose network).

    The AI service (Triton) is reported, not required (plan WP3 / F6): ``"ai"`` is
    ``ok``, ``down`` or ``off``, and ``swg_ai_available`` is set for the alert. A
    503 here marks the container unhealthy, and Envoy waits for a healthy sidecar,
    so an AI failure must not take rules-based filtering down with it. Unknown
    sites still get the degraded verdict on the classify path.

    When Redis or Mongo does not answer: 503 with ``detail`` and each dependency's state
    (``"redis"`` / ``"mongo"``: ``ok`` or ``down``), never the exception text. It keeps
    answering through a Redis outage: the sidecar starts without Redis if it has to
    (proof33 item 2d).
    """
    if database.redis_client is None:
        return JSONResponse(status_code=503, content={"detail": "redis_unavailable", "redis": "down"})
    redis_state = await _health_dependency_state(
        "Redis", lambda: asyncio.wait_for(database.redis_client.ping(), timeout=3.0)
    )
    mongo_state = await _health_dependency_state("MongoDB", _ping_mongo_for_health)
    if redis_state != "ok" or mongo_state != "ok":
        return JSONResponse(
            status_code=503,
            content={"detail": "dependency_unavailable", "redis": redis_state, "mongo": mongo_state},
        )
    try:
        ai_state = await _ai_health_state()
        # Reported, not required (W3-R1 r4 P4): without the key no remote-browser launch starts,
        # and risky sites get the degraded verdict instead.
        from .rbi_service import rbi_poll_key_available

        launch_key = "ok" if rbi_poll_key_available() else "missing"
        return {"status": "ok", "version": "2.0", "ai": ai_state, "remote_browser_launch_key": launch_key}
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("/health dependency check failed", exc_info=True)
        raise HTTPException(status_code=503, detail="dependency_unavailable") from exc


@app.get("/ready")
async def ready():
    """Classify readiness (models/weights). Process liveness stays on ``/health``.

    Community without weights (``TRITON_SOFT_HEALTH`` / ``SWG_ML_DISABLED``) is 503
    so load balancers do not send browse traffic until models exist. ``FAIL_OPEN``
    is not flipped.
    """
    from .modules import module_enabled

    ok, detail = config.models_ready_status()
    if not ok:
        raise HTTPException(status_code=503, detail=detail)
    if not config.DEV_MODE and module_enabled("ai"):
        triton_base = config.TRITON_URL
        if not triton_base.startswith("http://") and not triton_base.startswith("https://"):
            triton_base = f"http://{triton_base}"
        triton_health_url = f"{triton_base.rstrip('/')}/v2/health/ready"
        try:
            triton_resp = await asyncio.wait_for(
                classifier.http_client.get(triton_health_url), timeout=4.0
            )
            if triton_resp.status_code >= 400:
                raise HTTPException(status_code=503, detail="triton_not_ready")
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="triton_not_ready") from exc
    return {"status": "ready", "models_ready": True, "detail": detail}
