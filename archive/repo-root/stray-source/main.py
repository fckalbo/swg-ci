"""FastAPI application entrypoint: lifespan, routers, health, and Prometheus metrics."""

from contextlib import asynccontextmanager
import asyncio
import contextlib
import httpx
import logging
from fastapi import Depends, FastAPI, Response, HTTPException
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST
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
from .admin_session import AdminSessionMiddleware
from .auth import get_tenant_key
from .admin import router as admin_router
from .admin_whitelist import router as admin_whitelist_router
from .admin_network import router as admin_network_router
from .admin_network_dns import router as admin_network_dns_router
from .admin_network_host import router as admin_network_host_router
from .admin_email import router as admin_email_router
from .admin_keycloak_ldap import router as admin_keycloak_ldap_router
from .admin_directory_users import router as admin_directory_users_router
from .admin_directory_computers import router as admin_directory_computers_router
from .appeals import router as appeals_router
from .admin_appeals import router as admin_appeals_router
from .admin_wildcards import router as admin_wildcards_router
from .admin_scripts import router as admin_scripts_router
from .auth_login import router as auth_login_router
from .backup_api import router as backup_router
from .metrics_api import router as dashboard_metrics_router
from .search_api import router as search_router
from .logs_api import router as logs_router
from .user_prefs import router as user_prefs_router
from .classifier import router as classifier_router
from .dlp_tap_routes import router as dlp_tap_router
from .redaction import set_redaction_config
from .workers.learner import learner_task, janitor_task
from .workers.offline import offline_heavy_worker, init_offline_heavy_stream_group
from .workers.threat_feed import threat_feed_ingestion_task
from .workers.whitelist_feed import whitelist_feed_task
from .workers.domain_blocklist_feed import domain_blocklist_feed_task
from .workers.edge_policy_snapshot import edge_policy_snapshot_task
from .workers.traffic_janitor import traffic_janitor_task
from .workers.siem_forwarder import siem_forwarder_task
from .workers.shadow_worker import shadow_it_worker_task
from .workers.dlp_worker import dlp_worker, start_dlp_worker_background
from .routes.dlp import router as dlp_router
from .routes.dlp_events import router as dlp_events_router
from .licensing.routes import router as licensing_router
from .integrations.routes import router as integrations_router
from .pilot.routes import router as pilot_router
from .pilot.admin_routes import router as pilot_admin_router
from .pilot_saas_seed import load_pilot_saas_seed_domains
from .routes.categories import router as categories_router
from .routes.shadow_it import router as shadow_it_router
from .edge_policy.routes import router as edge_policy_router
from .edge_policy import suffix_table

logger = logging.getLogger(__name__)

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
        "siem_forwarder",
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
    print(f"✅ Seeded empty whitelist with {len(merged)} domains (pilot SaaS pre-seed included)")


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
    print("✅ This worker is background-task leader")
    await seed_data_if_empty()
    database.background_leader_renew_task = create_tracked_task(
        database.renew_background_leader_lock(),
        name="leader_lock_renew",
    )
    database.background_leader_renew_task.add_done_callback(_on_background_leader_renew_task_done)
    create_tracked_task(learner_task(), name="learner")
    create_tracked_task(janitor_task(), name="janitor")
    if config.OFFLINE_HEAVY_ENABLED:
        await init_offline_heavy_stream_group()
        create_tracked_task(offline_heavy_worker(), name="offline_heavy")
    if config.THREAT_FEED_ENABLED:
        create_tracked_task(threat_feed_ingestion_task(), name="threat_feed")
    if config.WHITELIST_TRANCO_AUTO_REFRESH:
        create_tracked_task(whitelist_feed_task(), name="whitelist_feed")
    if config.DOMAIN_BLOCKLIST_FEED_ENABLED:
        create_tracked_task(domain_blocklist_feed_task(), name="domain_blocklist_feed")
    if config.EDGE_POLICY_ENABLED:
        create_tracked_task(edge_policy_snapshot_task(), name="edge_policy_snapshot")
    if config.SHADOW_IT_ENABLED:
        create_tracked_task(shadow_it_worker_task(), name="shadow_it")
    if config.DLP_ENABLED:
        await start_dlp_worker_background()
        create_tracked_task(dlp_worker(), name="dlp_worker")
    create_tracked_task(traffic_janitor_task(), name="traffic_janitor")
    if (config.SIEM_WEBHOOK_URL or "").strip():
        create_tracked_task(siem_forwarder_task(), name="siem_forwarder")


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

        await database.init_redis()
        database.reset_shutdown_signal()
        await database.init_mongo()
        await database.ensure_bootstrap_admin_user()
        from .licensing.bootstrap import ensure_license_from_env

        await ensure_license_from_env()
        from .admin_network_dns import ensure_bootstrap_dns_resolvers

        await ensure_bootstrap_dns_resolvers()
        if config.SENTENCE_MODEL_EAGER:
            await classifier.init_sentence_model()
        if not config.LAZY_MILVUS_INIT:
            await classifier.init_milvus()
        await whitelist_local.bootstrap_from_config()
        whitelist_local.start_background_tasks()
        await blocklist_local.bootstrap_from_config()
        blocklist_local.start_background_tasks()
        if config.EDGE_POLICY_ENABLED:
            suffix_table.reload_from_disk()
        await database.sync_active_wildcard_bases()
        set_redaction_config(enabled=config.PII_REDACTION_ENABLED, mask=config.PII_REDACTION_MASK)
        tracing.init_tracing(app)

        create_tracked_task(background_leader_election_loop(), name="leader_election")
        if await _try_acquire_background_leader():
            database.background_leader = True
            if database.shutdown_event is not None:
                database.shutdown_event.clear()
            await _start_leader_background_workers()
        else:
            print("ℹ️ Background leader election active; another worker holds the lock (will retry)")

        print("✅ AI-SWG V2 Sidecar started successfully")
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
        await classifier.shutdown_milvus()
        await classifier.shutdown_sentence_model()
        if database.redis_client is not None:
            await database.redis_client.aclose()
        if database.mongo_client is not None:
            database.mongo_client.close()
        if hasattr(client, "aclose"):
            await client.aclose()
        print("✅ AI-SWG V2 Sidecar shut down")


app = FastAPI(lifespan=lifespan)
app.add_middleware(AdminSessionMiddleware)


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, HTTPException):
        raise exc
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=503,
        content={
            "detail": "Service temporarily unavailable",
            "path": request.url.path,
        },
    )
app.include_router(appeals_router)
app.include_router(admin_appeals_router)
app.include_router(classifier_router)
app.include_router(dlp_tap_router)
app.include_router(auth_login_router)
app.include_router(user_prefs_router)
app.include_router(search_router)
app.include_router(logs_router)
app.include_router(backup_router)
app.include_router(admin_whitelist_router)
app.include_router(admin_router)
app.include_router(admin_wildcards_router)
app.include_router(admin_network_router)
app.include_router(admin_network_dns_router)
app.include_router(admin_network_host_router)
app.include_router(admin_email_router)
app.include_router(admin_keycloak_ldap_router)
app.include_router(admin_directory_users_router)
app.include_router(admin_directory_computers_router)
app.include_router(dashboard_metrics_router)
app.include_router(admin_scripts_router)
app.include_router(edge_policy_router)
app.include_router(licensing_router)
app.include_router(pilot_router)
app.include_router(pilot_admin_router)
app.include_router(integrations_router)
app.include_router(categories_router)
app.include_router(shadow_it_router)
app.include_router(dlp_router)
app.include_router(dlp_events_router)


def _metrics_route_dependencies():
    """Return FastAPI dependencies for metrics routes when auth is required."""
    if config.METRICS_REQUIRE_AUTH:
        return [Depends(get_admin_identity)]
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


@app.get("/metrics", dependencies=_metrics_route_dependencies())
async def metrics():
    """Prometheus text exposition for scrape targets."""
    from .dlp.metrics import refresh_queue_backpressure_gauge

    await refresh_queue_backpressure_gauge()
    payload = await run_blocking(prometheus_metrics_payload)
    return Response(content=payload, media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health():
    """Liveness: Redis PING and (unless DEV_MODE) Triton ``/v2/health/ready``.

    Raises:
        HTTPException: 503 when a dependency is unhealthy.
    """
    try:
        if database.redis_client is None:
            raise HTTPException(status_code=503, detail="redis_unavailable")
        await asyncio.wait_for(database.redis_client.ping(), timeout=3.0)
        if database.mongo_client is not None:
            await asyncio.wait_for(
                database.mongo_client.admin.command("ping"),
                timeout=2.0,
            )
        if database.mongo_collection is not None:
            await asyncio.wait_for(
                database.mongo_collection.database.command("ping"),
                timeout=2.0,
            )
        # Skip Triton health check in dev mode for local HA simulation without GPU
        if not config.DEV_MODE:
            triton_base = config.TRITON_URL
            if not triton_base.startswith("http://") and not triton_base.startswith("https://"):
                triton_base = f"http://{triton_base}"
            triton_ready_url = f"{triton_base.rstrip('/')}/v2/health/ready"
            triton_resp = await asyncio.wait_for(classifier.http_client.get(triton_ready_url), timeout=4.0)
            if triton_resp.status_code >= 400:
                raise HTTPException(status_code=503, detail="triton_unhealthy")
        return {"status": "ok", "version": "2.0"}
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("/health dependency check failed", exc_info=True)
        raise HTTPException(status_code=503, detail="dependency_unavailable") from exc
