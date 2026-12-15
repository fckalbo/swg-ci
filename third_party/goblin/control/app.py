"""FastAPI control: catalog, create/list/destroy, pack cap, hop receive."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import secrets
import threading
import uuid
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import db
from .audit import append_audit, read_audit
from .auth import HOP, OPERATOR, check_principal
from .bind import validate_bind_ip
from .capacity import check_capacity, cpu_count, mem_available_mib, mem_total_mib, seats_left
from .catalog import CatalogError, image_pull_ref, load_catalog, public_images, resolve_image
from .appliance import effective_max_sessions, owner_hash, owner_pepper
from .docker_runner import DockerRunner, ImageNotPulledError, SessionRunner, build_spec
from .owner import normalize_owner, reuse_running_session
from .runner_client import RunnerClient, runner_from_settings
from .start_url import (
    discard_overlay_for_row,
    image_policy_container_path,
    policy_bind_spec,
    prepare_policy_bind,
)
from .firewall import make_session_firewall_check
from .network import SessionNetworkStatus
from .lanes import ProxyLaneStatus, is_proxy_lane, lane_from_scope
from .neko_auth import (
    NekoLoginError,
    NekoLoginNoCookieError,
    apply_session_security_headers,
    neko_login,
    seconds_until_expiry,
)
from .neko_policy import normalize_session_policy, session_login_username
from .serialize import history_session, public_session
from .proxy import (
    FileRouteManager,
    ProxyRouteError,
    RouteTable,
    confirm_running_session_routes,
    sync_proxy_routes,
)
from .proxy_container import ProxyContainerCheck, ProxyContainerStatus, ensure_proxy_container
from .session_gate import SessionGateStore
from .tickets import TicketStore
from .microvm import MicroVMRunner, probe as sandbox_probe
from .ports import PortError, allocate_ports
from .reaper import reap_once
from .session_restore import reconcile_live_sessions, reserved_http_ports
from .instance_id import resolve_instance_id
from .settings import Settings, ensure_state_layout, load_settings

_STATIC = Path(__file__).resolve().parent / "static"

logger = logging.getLogger("goblin.control")
_bearer = HTTPBearer(auto_error=False)
_reaper_guard = threading.Lock()

_TICKET_EXPIRED_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><title>Link expired</title></head>
<body><p>This link has expired — ask for a new one.</p></body></html>"""

_TICKET_TRY_AGAIN_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><title>Try again</title></head>
<body><p>Could not open the session right now — use the same link to try again.</p></body></html>"""


def _host_blocked(hostname: str) -> bool:
    h = (hostname or "").strip().lower()
    if h in {"localhost", "localhost.localdomain"}:
        return True
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        # Hostnames are allowed; egress policy is enforced on the session network.
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False

POLICY_OFF = normalize_session_policy(None)
_CREATED_BY_OK = re.compile(r"[^a-zA-Z0-9._:@-]+")


class CreateSession(BaseModel):
    image_id: str | None = Field(default="firefox", max_length=64)
    url: str | None = Field(default=None, max_length=2048)
    ttl_minutes: int | None = Field(default=None, ge=5, le=240)
    policy: dict[str, Any] | None = None
    created_by: str | None = Field(default=None, max_length=128)
    owner: str | None = Field(default=None, max_length=128)

    @field_validator("url")
    @classmethod
    def _url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        raw = v.strip()
        if not raw:
            return None
        if "://" not in raw:
            raw = f"https://{raw}"
        parsed = urlparse(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("url must be an absolute http(s) URL")
        host = (parsed.hostname or "").strip()
        if _host_blocked(host):
            raise ValueError("url host must not be private, loopback, or link-local")
        return raw


def _target_host(url: str | None) -> str | None:
    if not url:
        return None
    host = (urlparse(url).hostname or "").strip().lower()
    return host or None


def _live_max_sessions(settings: Settings, mem_total: int | None) -> int:
    if not settings.goblin_appliance:
        return min(int(settings.goblin_max_sessions), int(settings.product_max_sessions))
    gw = int(settings.goblin_gateway_reserve_mib)
    return effective_max_sessions(
        configured=settings.goblin_max_sessions,
        product_max=settings.product_max_sessions,
        licence_cap=settings.goblin_licence_max_sessions,
        mem_total_mib=mem_total,
        gateway_reserve_mib=gw,
        goblin_reserve_mib=settings.goblin_ram_reserve_mib,
        per_session_mib=settings.goblin_firefox_limit_mib,
        appliance=True,
    )


def _hop_created_by(raw: str | None) -> str:
    s = _CREATED_BY_OK.sub("", (raw or "").strip())[:96]
    if not s:
        return "amastan_hop"
    if s.startswith("amastan"):
        return s[:128]
    return f"amastan:{s}"[:128]


def _enrich_images(images: list[dict[str, Any]], catalog: dict[str, Any], runner: SessionRunner) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    by_id = catalog.get("by_id") or {}
    for img in images:
        item = dict(img)
        raw = by_id.get(img["id"]) or {}
        item["digest"] = raw.get("digest") or img.get("digest")
        pull_ref = image_pull_ref(raw) if raw else ""
        st: dict[str, Any] = {"digest": item["digest"], "pulled": False}
        if pull_ref:
            try:
                st = runner.image_status(pull_ref)
            except Exception:
                logger.debug("image_status failed ref=%s", pull_ref, exc_info=True)
        item["pulled"] = bool(st.get("pulled"))
        out.append(item)
    return out


def create_app(
    settings: Settings | None = None,
    runner: SessionRunner | None = None,
    database: db.Database | None = None,
    session_firewall_check: Callable[..., bool] | None = None,
    route_table: RouteTable | None = None,
    ticket_store: TicketStore | None = None,
    gate_store: SessionGateStore | None = None,
    session_network_status: SessionNetworkStatus | None = None,
    proxy_lane_status: ProxyLaneStatus | None = None,
    proxy_container_status: ProxyContainerStatus | None = None,
    proxy_container_check: ProxyContainerCheck | None = None,
) -> FastAPI:
    settings = settings or load_settings()
    ensure_state_layout(settings)
    instance_id = resolve_instance_id(settings)
    if settings.goblin_appliance:
        from .appliance_uid import GOBLIN_CONTROL_GID, GOBLIN_CONTROL_UID
        from .bind import validate_appliance_public_ip
        from .control_socket import prepare_appliance_proxy_volume

        validate_appliance_public_ip(
            settings.public_bind_ip,
            mgmt_ip=(settings.goblin_mgmt_ip or "").strip() or None,
        )
        prepare_appliance_proxy_volume(
            settings.goblin_proxy_routes_dir,
            uid=GOBLIN_CONTROL_UID,
            gid=GOBLIN_CONTROL_GID,
        )
    else:
        validate_bind_ip(settings.goblin_bind_ip)
    from .proxy_container import (
        ensure_proxy_container_via_runner,
        proxy_container_status_from_runner,
    )
    catalog = load_catalog(settings.goblin_catalog_path)
    db_store = database or db.connect(settings.goblin_db_path)
    firewall_check = session_firewall_check or make_session_firewall_check(settings)
    create_lock = threading.Lock()
    routes = route_table or RouteTable(
        bind_host=settings.public_bind_ip,
        https_port=int(settings.public_https_port),
    )
    tickets = ticket_store or TicketStore(
        db_store,
        pepper=settings.ticket_pepper,
        ttl_seconds=int(settings.goblin_ticket_ttl_seconds),
    )
    gates = gate_store or SessionGateStore(db_store, pepper=settings.ticket_pepper)
    if runner is not None:
        session_runner: SessionRunner = runner
    elif settings.goblin_sandbox == "microvm":
        session_runner = MicroVMRunner()
    elif settings.goblin_appliance:
        session_runner = runner_from_settings(settings)
    else:
        session_runner = DockerRunner()

    if proxy_container_check is None and isinstance(session_runner, RunnerClient):
        def _proxy_check_via_session_runner(_settings: Any) -> ProxyContainerStatus:
            return proxy_container_status_from_runner(session_runner)

        proxy_container_check = _proxy_check_via_session_runner
    elif proxy_container_check is None and settings.goblin_appliance:
        proxy_container_check = ensure_proxy_container_via_runner

    if settings.goblin_proxy_enabled and routes._client is None:
        if isinstance(session_runner, RunnerClient):
            routes.attach(
                FileRouteManager(
                    routes,
                    routes_dir=settings.goblin_proxy_routes_dir,
                    validate_fn=lambda: session_runner.proxy_exec("validate"),
                    reload_fn=lambda: session_runner.proxy_exec("reload"),
                    fmt_fn=lambda _p: session_runner.proxy_exec("fmt"),
                )
            )
        else:
            routes.attach(
                FileRouteManager(
                    routes,
                    routes_dir=settings.goblin_proxy_routes_dir,
                )
            )

    def _discard_overlay(row: dict[str, Any]) -> None:
        discard_overlay_for_row(
            settings.goblin_start_url_cache,
            catalog,
            row,
            enable_tor=bool(settings.goblin_enable_tor),
            require_digest=settings.goblin_require_digest,
        )

    def _on_removed(row: dict[str, Any]) -> None:
        _discard_overlay(row)
        sid = str(row.get("id") or "")
        if sid:
            tickets.purge_session(sid)
            gates.purge(sid)

    def _proxy_unavailable_response(
        exc: ProxyRouteError | None = None,
        *,
        session_id: str | None = None,
    ) -> HTTPException:
        from .api_errors import api_deny
        from .caddy_output import proxy_unavailable_reason

        stderr = (exc.stderr if exc else "") or (
            routes.last_proxy_error.stderr if routes.last_proxy_error else ""
        )
        reason = proxy_unavailable_reason(stderr)
        return api_deny(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            error="proxy_unavailable",
            reason=reason,
            session_id=session_id,
            log=logger,
        )

    def _sync_proxy_routes(*, fail_on_error: bool = False) -> None:
        if not settings.goblin_proxy_enabled:
            return
        if not sync_proxy_routes(db_store, routes):
            _invalidate_proxy_container(app, reason="proxy route sync failed")
            if fail_on_error:
                raise _proxy_unavailable_response(routes.last_proxy_error, session_id=None)

    def _on_removed_proxy(row: dict[str, Any]) -> None:
        _on_removed(row)
        if settings.goblin_proxy_enabled:
            _sync_proxy_routes()

    def _run_proxy_container_check(app: FastAPI) -> ProxyContainerStatus:
        if not settings.goblin_proxy_enabled:
            st = ProxyContainerStatus(ok=True)
            app.state.proxy_container_ok = True
            app.state.proxy_container_status = st
            return st
        check = app.state.proxy_container_check
        if check is None:
            check = (
                ensure_proxy_container_via_runner
                if settings.goblin_appliance
                else ensure_proxy_container
            )
        st = check(settings)
        app.state.proxy_container_status = st
        app.state.proxy_container_ok = st.ok
        if not st.ok and st.message:
            logger.warning("proxy container check: %s", st.message)
        return st

    def _invalidate_proxy_container(app: FastAPI, *, reason: str = "") -> None:
        app.state.proxy_container_ok = False
        prev = getattr(app.state, "proxy_container_status", None)
        msg = reason or (prev.message if prev else "proxy invalidated")
        app.state.proxy_container_status = ProxyContainerStatus(ok=False, message=msg)

    def _ensure_proxy_container(app: FastAPI, *, fresh: bool = False) -> ProxyContainerStatus:
        if not settings.goblin_proxy_enabled:
            return ProxyContainerStatus(ok=True)
        if fresh or not bool(getattr(app.state, "proxy_container_ok", False)):
            return _run_proxy_container_check(app)
        st = getattr(app.state, "proxy_container_status", None)
        return st if st is not None else ProxyContainerStatus(ok=True)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        import asyncio

        stop = asyncio.Event()
        task = None
        owned = False
        with _reaper_guard:
            if not getattr(app.state, "reaper_started", False):
                app.state.reaper_started = True
                owned = True
        def _touch_proxy_container() -> None:
            _ensure_proxy_container(app, fresh=not bool(app.state.proxy_container_ok))

        if owned:
            try:
                await asyncio.to_thread(
                    reconcile_live_sessions,
                    db_store,
                    session_runner,
                    instance_id=instance_id,
                )
                await asyncio.to_thread(_touch_proxy_container)
                await asyncio.to_thread(
                    reap_once,
                    db_store,
                    session_runner,
                    instance_id=instance_id,
                    audit_path=settings.goblin_audit_path,
                    on_removed=_on_removed_proxy,
                )
                if settings.goblin_proxy_enabled:
                    await asyncio.to_thread(_sync_proxy_routes)
            except Exception:
                logger.warning("startup reap failed", exc_info=True)

            async def _reaper() -> None:
                interval = max(2, int(settings.goblin_reaper_seconds))
                while not stop.is_set():
                    try:
                        await asyncio.to_thread(_touch_proxy_container)
                        await asyncio.to_thread(
                            reap_once,
                            db_store,
                            session_runner,
                            instance_id=instance_id,
                            audit_path=settings.goblin_audit_path,
                            on_removed=_on_removed_proxy,
                        )
                        if settings.goblin_proxy_enabled:
                            await asyncio.to_thread(_sync_proxy_routes)
                    except Exception:
                        logger.warning("reaper loop error", exc_info=True)
                    try:
                        await asyncio.wait_for(stop.wait(), timeout=interval)
                    except TimeoutError:
                        continue

            task = asyncio.create_task(_reaper())
        yield
        if owned and task is not None:
            stop.set()
            task.cancel()

    app = FastAPI(title="Goblin", version="0.1.0", lifespan=lifespan)
    app.state.proxy_container_check = proxy_container_check
    app.state.settings = settings
    app.state.instance_id = instance_id
    app.state.catalog = catalog
    app.state.db = db_store
    app.state.runner = session_runner
    app.state.session_firewall_check = firewall_check
    app.state.route_table = routes
    app.state.ticket_store = tickets
    app.state.gate_store = gates
    net_status = session_network_status or SessionNetworkStatus(ok=True)
    app.state.session_network_status = net_status
    app.state.session_network_ok = net_status.ok
    lane_status = proxy_lane_status or ProxyLaneStatus(ok=True)
    app.state.proxy_lane_status = lane_status
    app.state.proxy_lane_ok = lane_status.ok
    container_status = proxy_container_status
    if container_status is None:
        container_status = ProxyContainerStatus(ok=not settings.goblin_proxy_enabled)
    app.state.proxy_container_status = container_status
    app.state.proxy_container_ok = container_status.ok
    if _STATIC.is_dir():
        app.mount("/ui", StaticFiles(directory=str(_STATIC), html=True), name="ui")

    @app.middleware("http")
    async def _listener_lane(request: Request, call_next):
        lane = lane_from_scope(request.scope)
        path = request.url.path
        if (
            settings.goblin_appliance
            and settings.goblin_proxy_enabled
            and lane == "unix"
            and path.startswith("/v1/")
        ):
            return Response(status_code=status.HTTP_404_NOT_FOUND)
        if settings.goblin_proxy_enabled and lane == "tcp":
            if path.startswith("/internal/") or path in {"/", "/ui"} or path.startswith("/ui/"):
                return Response(status_code=status.HTTP_404_NOT_FOUND)
        return await call_next(request)

    def principal(
        request: Request,
        creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    ) -> str:
        allow_operator = is_proxy_lane(request.scope) or not settings.goblin_proxy_enabled
        return check_principal(settings, creds, allow_operator=allow_operator)

    def operator_only(who: str = Depends(principal)) -> str:
        if who != OPERATOR:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="operator token required")
        return who

    def hop_or_operator(who: str = Depends(principal)) -> str:
        if who not in {OPERATOR, HOP}:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="token required")
        return who

    @app.get("/")
    def operator_home() -> FileResponse:
        index = _STATIC / "index.html"
        if not index.is_file():
            raise HTTPException(status_code=404, detail="operator UI missing")
        return FileResponse(index)

    def _expired_ticket_response() -> HTMLResponse:
        resp = HTMLResponse(_TICKET_EXPIRED_HTML, status_code=status.HTTP_403_FORBIDDEN)
        apply_session_security_headers(resp)
        return resp

    @app.get("/internal/v1/proxy/auth")
    def proxy_ticket_auth(
        request: Request,
        s: str = Query(..., min_length=4, max_length=64),
        t: str = Query(..., min_length=8, max_length=256),
    ) -> Response:
        """Caddy ticket exchange (unix listener only). Performs Neko login and sets gate cookie."""
        if not is_proxy_lane(request.scope):
            return Response(status_code=status.HTTP_404_NOT_FOUND)
        row = db.get_session(db_store, s)
        if row is None or row.get("status") != "running":
            return _expired_ticket_response()
        if not tickets.validate(s, t):
            return _expired_ticket_response()
        secret = db.get_neko_password(db_store, s)
        if not secret:
            return _expired_ticket_response()
        http_base = row.get("neko_http_base")
        max_age = seconds_until_expiry(str(row.get("expires_at") or ""))
        try:
            login = neko_login(
                s,
                secret,
                http_base=str(http_base) if http_base else None,
                session_max_age_seconds=max_age,
            )
        except (NekoLoginNoCookieError, NekoLoginError, Exception):
            logger.warning("proxy ticket neko login failed id=%s", s, exc_info=True)
            resp = HTMLResponse(_TICKET_TRY_AGAIN_HTML, status_code=status.HTTP_503_SERVICE_UNAVAILABLE)
            apply_session_security_headers(resp)
            return resp
        if not tickets.consume(s, t):
            return _expired_ticket_response()
        gate = gates.issue(s)
        target = f"/s/{s}/"
        resp = RedirectResponse(url=target, status_code=status.HTTP_302_FOUND)
        apply_session_security_headers(resp)
        resp.headers.append("set-cookie", gate.set_cookie)
        for cookie in login.cookies:
            resp.headers.append("set-cookie", cookie)
        return resp

    @app.get("/internal/v1/proxy/verify")
    def proxy_session_verify(
        request: Request,
        s: str = Query(..., min_length=4, max_length=64),
    ) -> Response:
        if not is_proxy_lane(request.scope):
            return Response(status_code=status.HTTP_404_NOT_FOUND)
        row = db.get_session(db_store, s)
        if row is None or row.get("status") != "running":
            return Response(status_code=status.HTTP_401_UNAUTHORIZED)
        if not gates.verify(s, request.headers.get("cookie")):
            return Response(status_code=status.HTTP_401_UNAUTHORIZED)
        return Response(status_code=status.HTTP_200_OK)

    @app.get("/ca.crt")
    def download_ca() -> FileResponse:
        """Unauthenticated Goblin farm CA. Not Amastan cert-rotator. Fetch over HTTP :8088."""
        path = settings.goblin_tls_ca
        if not path or not Path(path).is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Goblin CA not issued")
        return FileResponse(
            path,
            media_type="application/x-x509-ca-cert",
            filename="goblin-ca.crt",
            headers={"Content-Disposition": "attachment; filename=goblin-ca.crt"},
        )

    @app.get("/v1/images")
    def list_images(who: str = Depends(hop_or_operator)) -> dict[str, Any]:
        enable_tor = bool(settings.goblin_enable_tor) if who == OPERATOR else False
        images = public_images(
            catalog,
            enable_tor=enable_tor,
            require_digest=settings.goblin_require_digest,
        )
        return {
            "max_sessions": settings.goblin_max_sessions,
            "product_max_sessions": settings.product_max_sessions,
            "sandbox": settings.goblin_sandbox,
            "images": _enrich_images(images, catalog, session_runner),
        }

    @app.post("/v1/images/{image_id}/pull", status_code=status.HTTP_202_ACCEPTED)
    def pull_image(image_id: str, _op: str = Depends(operator_only)) -> dict[str, Any]:
        try:
            image = resolve_image(
                catalog,
                image_id,
                enable_tor=settings.goblin_enable_tor,
                require_digest=settings.goblin_require_digest,
            )
        except CatalogError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        ref = image_pull_ref(image)
        try:
            st = session_runner.pull(ref)
        except Exception as exc:
            logger.warning("image pull failed id=%s: %s", image_id, exc)
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="pull failed") from exc
        append_audit(
            settings.goblin_audit_path,
            "image.pull",
            image_id=image["id"],
            digest=st.get("digest"),
        )
        return {
            "id": image["id"],
            "ref": ref,
            "digest": st.get("digest"),
            "pulled": bool(st.get("pulled")),
            "status": "ready" if st.get("pulled") else "pulling",
        }

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        runner_ok = bool(getattr(app.state, "runner_ok", True))
        if settings.goblin_appliance and isinstance(session_runner, RunnerClient):
            runner_ok = session_runner.health()
            app.state.runner_ok = runner_ok
        fw = bool(firewall_check()) if settings.goblin_require_session_firewall else True
        ok = fw and (runner_ok or not settings.goblin_appliance)
        body = {
            "ok": ok,
            "runner": "up" if runner_ok else "down",
            "session_firewall": fw,
        }
        if settings.goblin_appliance and not ok:
            return JSONResponse(body, status_code=status.HTTP_503_SERVICE_UNAVAILABLE)
        return body

    @app.get("/v1/overview")
    def overview(who: str = Depends(hop_or_operator)) -> dict[str, Any]:
        enable_tor = bool(settings.goblin_enable_tor) if who == OPERATOR else False
        images = _enrich_images(public_images(catalog, enable_tor=enable_tor, require_digest=settings.goblin_require_digest), catalog, session_runner)
        rows = db.list_sessions(db_store, include_dead=False)
        active = db.count_active(db_store)
        mem_avail = mem_available_mib()
        mem_total = mem_total_mib()
        max_sessions = _live_max_sessions(settings, mem_total)
        remaining = max(0, max_sessions - active)
        reserved_mib, reserved_cpus = db.sum_reserved_active(
            db_store,
            firefox_mib=settings.goblin_firefox_limit_mib,
            chromium_mib=settings.goblin_chromium_limit_mib,
            default_cpus=settings.goblin_session_cpus,
        )
        ncpu = cpu_count()
        cpu_budget = float(ncpu or 0) * float(settings.goblin_cpu_overcommit)
        ram_probe = check_capacity(
            active=active,
            max_sessions=max_sessions,
            cost_mib=settings.goblin_firefox_limit_mib,
            cpus=settings.goblin_session_cpus,
            mem_total=mem_total,
            mem_available=mem_avail,
            reserved_mib=reserved_mib,
            reserved_cpus=reserved_cpus,
            reserve_mib=settings.admission_reserve_mib(),
            ncpu=ncpu,
            cpu_overcommit=settings.goblin_cpu_overcommit,
        )
        capacity_reason = None if ram_probe.ok else ram_probe.reason
        seat_map = seats_left(
            active=active,
            max_sessions=max_sessions,
            mem_total=mem_total,
            mem_available=mem_avail,
            reserved_mib=reserved_mib,
            reserved_cpus=reserved_cpus,
            reserve_mib=settings.admission_reserve_mib(),
            ncpu=ncpu,
            cpu_overcommit=settings.goblin_cpu_overcommit,
            firefox_mib=settings.goblin_firefox_limit_mib,
            chromium_mib=settings.goblin_chromium_limit_mib,
            session_cpus=settings.goblin_session_cpus,
        )
        fw_ok = bool(firewall_check())
        net_status = app.state.session_network_status
        sessions = []
        for r in rows:
            pub = public_session(r)
            sessions.append(
                {
                    "id": pub["id"],
                    "image_id": pub["image_id"],
                    "created_by": pub["created_by"],
                    "remaining_seconds": pub["remaining_seconds"],
                    "status": pub["status"],
                    "connect_url": pub.get("connect_url"),
                    "oom_events": int(r.get("oom_events") or 0),
                }
            )
        return {
            "version": (settings.goblin_version or None),
            "available": True,
            "mode": "appliance" if settings.goblin_appliance else "farm",
            "active": active,
            "max_sessions": max_sessions,
            "configured_max_sessions": int(settings.goblin_max_sessions),
            "product_max_sessions": settings.product_max_sessions,
            "gateway_reserve_mib": int(settings.goblin_gateway_reserve_mib)
            if settings.goblin_appliance
            else 0,
            "goblin_reserve_mib": int(settings.goblin_ram_reserve_mib),
            "licence_max_sessions": settings.goblin_licence_max_sessions,
            "remaining": remaining,
            "ram_available_mib": mem_avail,
            "ram_total_mib": mem_total,
            "ram_reserved_mib": reserved_mib,
            "cpu_reserved": reserved_cpus,
            "cpu_budget": cpu_budget,
            "seats_left": seat_map,
            "session_firewall": fw_ok,
            "session_network_ok": bool(app.state.session_network_ok),
            "proxy_lane_ok": bool(app.state.proxy_lane_ok),
            "proxy": bool(app.state.proxy_container_ok),
            "session_network_migration": (
                None
                if app.state.session_network_ok
                else {
                    "message": net_status.message,
                    "command": net_status.command,
                }
            ),
            "capacity_reason": capacity_reason,
            "images": images,
            "sessions": sessions,
            "sandbox": settings.goblin_sandbox,
            "runner": (
                "up"
                if not settings.goblin_appliance
                or (isinstance(session_runner, RunnerClient) and session_runner.health())
                else "down"
            ),
        }

    @app.get("/v1/sandbox")
    def sandbox_status(_op: str = Depends(operator_only)) -> dict[str, Any]:
        probe = sandbox_probe()
        probe["configured"] = settings.goblin_sandbox
        return probe

    @app.get("/v1/audit")
    def list_audit(limit: int = Query(default=100, ge=1, le=500), _op: str = Depends(operator_only)) -> dict[str, Any]:
        return {"entries": read_audit(settings.goblin_audit_path, limit=limit)}

    @app.post("/v1/sessions")
    def create_session(body: CreateSession, who: str = Depends(hop_or_operator)) -> Response:
        enable_tor = False if who == HOP else bool(settings.goblin_enable_tor)
        if settings.goblin_appliance:
            enable_tor = False
        try:
            image = resolve_image(
                catalog,
                body.image_id,
                enable_tor=enable_tor,
                require_digest=settings.goblin_require_digest,
            )
        except CatalogError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        if settings.goblin_proxy_enabled:
            if isinstance(session_runner, RunnerClient):
                _run_proxy_container_check(app)
            else:
                _ensure_proxy_container(app, fresh=not bool(app.state.proxy_container_ok))
        from .api_errors import api_deny

        if settings.goblin_require_session_firewall and not firewall_check(fresh=True):
            raise api_deny(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                error="firewall_unavailable",
                reason="session firewall not installed",
                log=logger,
            )
        if settings.goblin_proxy_enabled and not bool(app.state.session_network_ok):
            raise api_deny(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                error="network_unavailable",
                reason="session network needs migration",
                log=logger,
            )
        if settings.goblin_proxy_enabled and not bool(app.state.proxy_lane_ok):
            raise api_deny(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                error="proxy_lane_unavailable",
                reason="proxy control lane unavailable",
                log=logger,
            )
        if settings.goblin_proxy_enabled and not bool(app.state.proxy_container_ok):
            st = getattr(app.state, "proxy_container_status", None)
            msg = (st.message if st and st.message else "") or "front proxy unavailable"
            raise api_deny(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                error="proxy_unavailable",
                reason=msg,
                log=logger,
            )
        if settings.goblin_appliance and isinstance(session_runner, RunnerClient):
            if not session_runner.health():
                raise api_deny(
                    status.HTTP_503_SERVICE_UNAVAILABLE,
                    error="runner_unavailable",
                    reason="runner health check failed",
                    log=logger,
                )

        now = datetime.now(timezone.utc)
        ttl = int(body.ttl_minutes or settings.goblin_default_ttl_minutes)
        ttl = max(5, min(ttl, settings.goblin_max_ttl_minutes))
        ram_class = str(image.get("ram_class") or "firefox")
        cost_mib = settings.ram_limit_mib(ram_class)
        session_cpus = float(settings.goblin_session_cpus)
        off_path = bool(image.get("off_path"))
        start_url = body.url
        url_ignored = False
        if off_path and start_url:
            start_url = None
            url_ignored = True

        source = "amastan_hop" if who == HOP else "operator"
        created_by = _hop_created_by(body.created_by) if who == HOP else "operator"

        with create_lock:
            reused = reuse_running_session(
                settings=settings,
                store=db_store,
                tickets=tickets,
                owner=body.owner,
                connect_builder=settings.connect_url_for,
            )
            if reused is not None:
                return JSONResponse(reused, status_code=status.HTTP_200_OK)
            reap_once(
                db_store,
                session_runner,
                now=now,
                instance_id=instance_id,
                audit_path=settings.goblin_audit_path,
                on_removed=_on_removed_proxy,
            )
            if settings.goblin_proxy_enabled:
                _sync_proxy_routes(fail_on_error=True)
            active = db.count_active(db_store)
            reserved_mib, reserved_cpus = db.sum_reserved_active(
                db_store,
                firefox_mib=settings.goblin_firefox_limit_mib,
                chromium_mib=settings.goblin_chromium_limit_mib,
                default_cpus=session_cpus,
            )
            mem_avail = mem_available_mib()
            mem_total = mem_total_mib()
            live_cap = _live_max_sessions(settings, mem_total)
            if live_cap <= 0:
                raise api_deny(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    error="capacity_full",
                    reason="ram",
                    log=logger,
                    retry_after_seconds=60,
                    active=active,
                    max_sessions=0,
                )
            decision = check_capacity(
                active=active,
                max_sessions=live_cap,
                cost_mib=cost_mib,
                cpus=session_cpus,
                mem_total=mem_total,
                mem_available=mem_avail,
                reserved_mib=reserved_mib,
                reserved_cpus=reserved_cpus,
                reserve_mib=settings.admission_reserve_mib(),
                ncpu=cpu_count(),
                cpu_overcommit=settings.goblin_cpu_overcommit,
            )
            if not decision.ok:
                append_audit(
                    settings.goblin_audit_path,
                    "session.denied",
                    image_id=image["id"],
                    reason=decision.reason,
                    active=decision.active,
                    max_sessions=decision.max_sessions,
                    source=source,
                )
                raise api_deny(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    error="capacity_full",
                    reason=decision.reason,
                    log=logger,
                    retry_after_seconds=decision.retry_after_seconds,
                    active=decision.active,
                    max_sessions=decision.max_sessions,
                )

            try:
                http_port, udp_port = allocate_ports(
                    reserved_http_ports(
                        db_store,
                        session_runner,
                        instance_id=instance_id,
                    ),
                    http_base=settings.goblin_session_http_base,
                    udp_base=settings.goblin_session_udp_base,
                    slots=live_cap,
                )
            except PortError as exc:
                append_audit(
                    settings.goblin_audit_path,
                    "session.denied",
                    image_id=image["id"],
                    reason="ports",
                    active=active,
                    max_sessions=settings.goblin_max_sessions,
                    source=source,
                )
                raise api_deny(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    error="capacity_full",
                    reason="ports",
                    log=logger,
                    retry_after_seconds=60,
                    active=active,
                    max_sessions=settings.goblin_max_sessions,
                ) from exc

            sid = "gbl_" + uuid.uuid4().hex[:16]
            password = secrets.token_urlsafe(18)
            ticket_issue = tickets.issue(sid, now=now) if settings.goblin_proxy_enabled else None
            if settings.goblin_proxy_enabled:
                assert ticket_issue is not None
                connect_url = settings.connect_url_for(sid, ticket=ticket_issue.token)
            else:
                connect_url = settings.connect_url_for(sid, http_port=http_port)
            created = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            expires = (now + timedelta(minutes=ttl)).strftime("%Y-%m-%dT%H:%M:%SZ")

            session_policy = normalize_session_policy(body.policy)
            policy_binds: list[str] = []
            data_proxy = (settings.goblin_data_proxy_ip or "").strip()
            # F-018 DROP is unconditional whenever data_proxy rules apply; lock Firefox
            # through the data proxy in both appliance and standalone (Wave 3 defect).
            require_gw = bool(data_proxy)
            install_ca = bool(settings.goblin_appliance and settings.goblin_tls_ca)
            pol_path = image_policy_container_path(str(image["id"]))
            need_policy_overlay = bool(start_url or require_gw or pol_path)
            if need_policy_overlay and pol_path and (start_url or require_gw):
                raw = session_runner.read_image_file(image_pull_ref(image), pol_path)
                if not raw:
                    append_audit(
                        settings.goblin_audit_path,
                        "session.denied",
                        image_id=image["id"],
                        reason="start_url_policy",
                        source=source,
                    )
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail={"detail": "start URL policy unreadable from image"},
                    )
            if need_policy_overlay:
                if require_gw and not data_proxy:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail={"detail": "gateway proxy address not configured"},
                    )
                ca_bind = None
                ca_path = settings.goblin_tls_ca
                from .start_url import APPLIANCE_CA_CONTAINER, prepare_appliance_ca_bind

                bind = prepare_policy_bind(
                    session_id=sid,
                    image_id=str(image["id"]),
                    image_ref=image_pull_ref(image),
                    url=start_url or "",
                    cache_root=settings.goblin_start_url_cache,
                    reader=session_runner.read_image_file,
                    data_proxy=data_proxy if require_gw else None,
                    ca_container_path=APPLIANCE_CA_CONTAINER if install_ca else None,
                    require_gateway_proxy=require_gw,
                    install_ca=install_ca,
                    session_controls=session_policy if pol_path else None,
                )
                if require_gw and bind is None:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail={"detail": "gateway proxy policy required"},
                    )
                if install_ca and ca_path is not None:
                    # Copy under state-root overlays; never bind GOBLIN_TLS_CA (/run/secrets).
                    try:
                        ca_bind = policy_bind_spec(
                            prepare_appliance_ca_bind(
                                session_id=sid,
                                image_id=str(image["id"]),
                                image_ref=image_pull_ref(image),
                                cache_root=settings.goblin_start_url_cache,
                                ca_source=ca_path,
                            )
                        )
                    except ValueError as exc:
                        raise HTTPException(
                            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail={"detail": f"appliance CA unavailable: {exc}"},
                        ) from exc
                if bind is not None:
                    policy_binds.append(policy_bind_spec(bind))
                if ca_bind:
                    policy_binds.append(ca_bind)

            owner_digest = ""
            norm_owner = normalize_owner(body.owner)
            if norm_owner and settings.goblin_appliance:
                owner_digest = owner_hash(norm_owner, key=owner_pepper(settings))

            spec = build_spec(
                session_id=sid,
                image=image,
                bind_ip=settings.public_bind_ip,
                http_port=http_port,
                udp_port=udp_port,
                session_password=password,
                network=settings.goblin_session_network,
                mem_limit_mib=cost_mib,
                cpus=session_cpus,
                pids_limit=settings.goblin_session_pids,
                target_url=start_url,
                tls_cert=settings.goblin_tls_cert
                if settings.tls_enabled and not settings.goblin_proxy_enabled
                else None,
                tls_key=settings.goblin_tls_key
                if settings.tls_enabled and not settings.goblin_proxy_enabled
                else None,
                ice_servers_json=settings.ice_servers_json(
                    session_id=sid,
                    ttl_seconds=ttl * 60,
                ),
                policy=session_policy,
                policy_binds=policy_binds,
                require_digest=settings.goblin_require_digest,
                behind_proxy=settings.goblin_proxy_enabled,
                proxy_required=settings.goblin_proxy_enabled,
                appliance=settings.goblin_appliance,
                mgmt_ip=(settings.goblin_mgmt_ip or "").strip() or None,
                instance_id=instance_id,
            )
            db.insert_session(
                db_store,
                {
                    "id": sid,
                    "image_id": image["id"],
                    "connect_url": connect_url,
                    "target_url": start_url,
                    "status": "pending",
                    "off_path": off_path,
                    "policy_json": json.dumps(session_policy),
                    "created_at": created,
                    "expires_at": expires,
                    "created_by": created_by,
                    "http_port": http_port,
                    "udp_port": udp_port,
                    "ram_class": ram_class,
                    "reserved_mib": cost_mib,
                    "cpus": session_cpus,
                    "neko_password": password,
                    "owner_hash": owner_digest or None,
                },
            )

        try:
            cid = session_runner.start(spec)
        except ImageNotPulledError as exc:
            db.mark_session_error(db_store, sid, f"image not pulled: {exc}")
            logger.error("session start refused id=%s: %s", sid, exc)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="image not pulled",
            ) from exc
        except Exception as exc:
            db.mark_session_error(db_store, sid, f"runner start: {exc}")
            raise api_deny(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                error="start_failed",
                reason=str(exc)[:240] or "runner start failed",
                session_id=sid,
                log=logger,
            ) from exc
        row = db.get_session(db_store, sid)
        if row is None or row.get("status") != "pending":
            try:
                session_runner.stop(cid)
            except Exception:
                logger.warning("stop after stale pending failed id=%s", sid, exc_info=True)
            db.mark_session_error(db_store, sid, "stale pending after runner start")
            raise api_deny(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                error="start_failed",
                reason="stale pending after runner start",
                session_id=sid,
                log=logger,
            )
        neko_http_base = session_runner.neko_http_base(
            cid, sid, settings.goblin_session_network or "goblin-sessions"
        )
        from urllib.parse import urlparse

        session_ip = (urlparse(neko_http_base).hostname or "").strip() or None
        db.set_status(
            db_store,
            sid,
            "running",
            container_id=cid,
            connect_url=connect_url,
            neko_http_base=neko_http_base,
            session_ip=session_ip,
        )
        if settings.goblin_proxy_enabled:
            try:
                if not sync_proxy_routes(db_store, routes):
                    last = routes.last_proxy_error
                    raise ProxyRouteError(
                        "caddy reload failed",
                        stderr=last.stderr if last else "",
                    )
                try:
                    live_ok, live_reason = confirm_running_session_routes(
                        settings, db_store, timeout=10.0
                    )
                except Exception as exc:
                    live_ok = False
                    live_reason = f"probe error: {type(exc).__name__}: {exc}"
                if not live_ok:
                    try:
                        session_runner.stop(cid)
                    except Exception:
                        logger.warning("stop after route probe failed id=%s", sid, exc_info=True)
                    db.mark_session_error(db_store, sid, live_reason)
                    append_audit(
                        settings.goblin_audit_path,
                        "session.denied",
                        session_id=sid,
                        image_id=image["id"],
                        off_path=off_path,
                        reason="route_not_live",
                        source=source,
                    )
                    raise api_deny(
                        status.HTTP_503_SERVICE_UNAVAILABLE,
                        error="route_not_live",
                        reason=live_reason,
                        session_id=sid,
                        log=logger,
                    )
            except ProxyRouteError as exc:
                from .caddy_output import proxy_unavailable_reason

                reason = proxy_unavailable_reason(exc.stderr or str(exc))
                logger.error("proxy route failed id=%s: %s", sid, reason)
                try:
                    session_runner.stop(cid)
                except Exception:
                    logger.warning("stop after proxy route failed id=%s", sid, exc_info=True)
                db.mark_session_error(db_store, sid, reason)
                append_audit(
                    settings.goblin_audit_path,
                    "session.denied",
                    session_id=sid,
                    image_id=image["id"],
                    off_path=off_path,
                    reason="proxy_unavailable",
                    source=source,
                )
                raise _proxy_unavailable_response(exc, session_id=sid) from exc
        row = db.get_session(db_store, sid)
        assert row is not None
        append_audit(
            settings.goblin_audit_path,
            "session.create",
            session_id=sid,
            image_id=image["id"],
            off_path=off_path,
            url_ignored=url_ignored,
            source=source,
            created_by=created_by,
            target_host=_target_host(start_url),
        )
        out = public_session(row, now=now)
        if not settings.goblin_proxy_enabled:
            out["session_username"] = session_login_username()
            out["session_password"] = password
        out["source"] = source
        if url_ignored:
            out["url_ignored"] = True
            out["url_ignored_reason"] = "off_path"
        return JSONResponse(out, status_code=status.HTTP_201_CREATED)

    @app.post("/v1/sessions/{session_id}/ticket", status_code=status.HTTP_201_CREATED)
    def issue_connect_ticket(session_id: str, who: str = Depends(hop_or_operator)) -> dict[str, Any]:
        row = db.get_session(db_store, session_id)
        if row is None or row.get("status") != "running":
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown session")
        if not settings.goblin_proxy_enabled:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="proxy not enabled")
        issued = tickets.issue(session_id)
        return {
            "session_id": session_id,
            "connect_url": settings.connect_url_for(session_id, ticket=issued.token),
            "expires_at": issued.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    @app.get("/v1/sessions")
    def list_sessions(
        include_dead: bool = Query(default=False),
        _who: str = Depends(hop_or_operator),
    ) -> dict[str, Any]:
        rows = db.list_sessions(db_store, include_dead=include_dead)
        return {"sessions": [public_session(r) for r in rows]}

    @app.get("/v1/sessions/history")
    def sessions_history(
        _who: str = Depends(hop_or_operator),
    ) -> dict[str, Any]:
        """Safe Browser history for admin/SOC via hop: who, PC, site, start/end, controls.

        No page content is stored or returned. Auth is hop_or_operator (sidecar maps
        admin/SOC onto the hop token for appliance reads).
        """
        rows = db.list_sessions(db_store, include_dead=True)
        return {"sessions": [history_session(r) for r in rows]}

    @app.delete("/v1/sessions/{session_id}")
    def delete_session(session_id: str, who: str = Depends(hop_or_operator)) -> dict[str, Any]:
        row = db.get_session(db_store, session_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown session")
        if row["status"] == "dead":
            return public_session(row)
        db.set_status(db_store, session_id, "destroying")
        cid = row.get("container_id")
        if cid:
            try:
                session_runner.stop(str(cid))
            except Exception:
                logger.warning("destroy stop failed id=%s", session_id, exc_info=True)
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        db.set_status(db_store, session_id, "dead", destroyed_at=stamp)
        dead = db.get_session(db_store, session_id)
        assert dead is not None
        _on_removed_proxy(dead)
        confirmed, _ = confirm_running_session_routes(settings, db_store, timeout=10.0)
        if settings.goblin_proxy_enabled and not confirmed:
            logger.warning(
                "proxy routes not confirmed for remaining sessions after destroy id=%s",
                session_id,
            )
        append_audit(
            settings.goblin_audit_path,
            "session.destroy",
            session_id=session_id,
            image_id=dead.get("image_id"),
            off_path=bool(dead.get("off_path")),
            reason="admin",
            source="amastan_hop" if who == HOP else "operator",
        )
        return public_session(dead)

    return app
