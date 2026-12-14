"""python -m control — listen on GOBLIN_BIND_IP (or all interfaces only inside compose)."""

from __future__ import annotations

import logging
import os
import threading
import time

from dotenv import load_dotenv

from .app import create_app
from .bind import validate_bind_ip
from .hop_bind import appliance_hop_listen_host
from .control_socket import assert_control_socket_mode, bind_control_socket
from .firewall import make_session_firewall_check
from .lanes import LaneMiddleware, ProxyLaneStatus
from .network import SessionNetworkStatus, ensure_proxy_network, ensure_session_network, probe_session_network
from . import db
from .capacity import cpu_count, mem_available_mib, mem_total_mib, seats_left
from .start_url import sweep_orphan_session_overlays
from .settings import ensure_state_layout, load_settings
from .writable_probe import assert_writable_directories


def _assert_tls_readable(cert: str, key: str) -> None:
    import os
    import ssl

    for path in (cert, key):
        if not os.access(path, os.R_OK):
            raise SystemExit(
                f"TLS file not readable by control (uid {os.getuid()}): {path} "
                "(appliance: chown to control uid or group 10001, key mode 0640)"
            )
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
    except PermissionError:
        raise SystemExit(f"TLS key permission denied: {key}") from None
    except ssl.SSLError as exc:
        raise SystemExit(f"invalid TLS cert/key: {exc}") from exc


def main() -> None:
    from .logging_setup import configure_goblin_logging

    configure_goblin_logging()
    env_path = os.environ.get("GOBLIN_ENV_FILE", "")
    if env_path:
        load_dotenv(env_path)
    elif os.path.exists(".env"):
        load_dotenv(".env")
    settings = load_settings()
    ensure_state_layout(settings)
    write_dirs = [
        settings.goblin_state_dir,
        settings.goblin_db_path.parent,
        settings.goblin_audit_path.parent,
    ]
    if settings.goblin_appliance:
        write_dirs.append(settings.goblin_proxy_routes_dir)
    assert_writable_directories(write_dirs)
    if settings.goblin_appliance:
        appliance_hop_listen_host(settings)
    else:
        validate_bind_ip(settings.goblin_bind_ip)
    log = logging.getLogger("goblin.control")
    try:
        store = db.connect(settings.goblin_db_path)
        active = {str(r["id"]) for r in db.list_sessions(store, include_dead=False)}
        swept = sweep_orphan_session_overlays(settings.goblin_start_url_cache, active)
        if swept:
            log.info("removed %s stale start-url overlay(s)", swept)
    except Exception:
        log.warning("start-url overlay sweep at startup failed", exc_info=True)
    mem_total = mem_total_mib()
    mem_avail = mem_available_mib()
    ncpu = cpu_count()
    seat_map = seats_left(
        active=0,
        max_sessions=settings.goblin_max_sessions,
        mem_total=mem_total,
        mem_available=mem_avail,
        reserved_mib=0,
        reserved_cpus=0.0,
        reserve_mib=settings.goblin_ram_reserve_mib,
        ncpu=ncpu,
        cpu_overcommit=settings.goblin_cpu_overcommit,
        firefox_mib=settings.goblin_firefox_limit_mib,
        chromium_mib=settings.goblin_chromium_limit_mib,
        session_cpus=settings.goblin_session_cpus,
    )
    firefox_seats = int(seat_map.get("firefox") or 0)
    if settings.goblin_max_sessions > max(10, firefox_seats * 3):
        log.warning(
            "GOBLIN_MAX_SESSIONS=%s is far above current firefox seats_left=%s (RAM/CPU will 429 first)",
            settings.goblin_max_sessions,
            firefox_seats,
        )
    if settings.listen_host in {"0.0.0.0", "::"} and not settings.goblin_in_container:
        raise SystemExit("refusing to listen on 0.0.0.0 outside a container")
    session_network_status = SessionNetworkStatus(ok=True)
    if settings.goblin_appliance:
        from .runner_client import RunnerClient

        rc = RunnerClient(settings.goblin_runner_socket)
        if not rc.health():
            log.warning("goblin-runner health check failed")
    elif settings.goblin_sandbox == "docker":
        try:
            import docker

            client = docker.from_env()
            if settings.goblin_proxy_enabled:
                session_network_status = probe_session_network(
                    client,
                    settings.goblin_session_network,
                    settings.goblin_session_subnet,
                    proxy_ip=settings.goblin_proxy_ip,
                    proxy_enabled=True,
                )
                if session_network_status.ok:
                    session_network_status = ensure_session_network(
                        client,
                        settings.goblin_session_network,
                        settings.goblin_session_subnet,
                        proxy_ip=settings.goblin_proxy_ip,
                        require_ip_range=True,
                    )
                    ensure_proxy_network(
                        client,
                        settings.goblin_proxy_network,
                        settings.goblin_proxy_network_subnet,
                    )
            else:
                session_network_status = ensure_session_network(
                    client,
                    settings.goblin_session_network,
                    settings.goblin_session_subnet,
                )
        except Exception as exc:
            raise SystemExit(f"session network setup failed: {exc}") from exc
        if not session_network_status.ok:
            log.error(
                "session network not ready: %s — run: %s",
                session_network_status.message,
                session_network_status.command or "(see docs/front-proxy.md)",
            )
    fw_check = make_session_firewall_check(settings)
    if settings.goblin_require_session_firewall and not fw_check(fresh=True):
        log.warning("session firewall rules incomplete; POST /v1/sessions will return 503")
    proxy_lane_status = ProxyLaneStatus(ok=True)
    app = create_app(
        settings=settings,
        session_network_status=session_network_status,
        proxy_lane_status=proxy_lane_status,
    )

    import uvicorn

    if settings.goblin_proxy_enabled:
        unix_app = LaneMiddleware(app, "unix")
        tcp_app = LaneMiddleware(app, "tcp")
        socket_path = settings.goblin_control_socket
        sock_holder: list[object] = []

        def _serve_unix() -> None:
            try:
                sock = bind_control_socket(socket_path)
                sock_holder.append(sock)
                assert_control_socket_mode(socket_path)
                from .logging_setup import goblin_logging_config

                config = uvicorn.Config(
                    unix_app,
                    fd=sock.fileno(),
                    access_log=False,
                    log_level="info",
                    log_config=goblin_logging_config(),
                )
                log.info(
                    "proxy lane on unix://%s; hop lane on %s:%s",
                    socket_path,
                    settings.listen_host,
                    settings.goblin_http_port,
                )
                uvicorn.Server(config).run()
            except Exception as exc:
                proxy_lane_status.ok = False
                proxy_lane_status.message = str(exc)
                log.error("proxy unix lane failed (hop lane continues): %s", exc)

        unix_thread = threading.Thread(target=_serve_unix, name="goblin-unix", daemon=True)
        unix_thread.start()
        for _ in range(100):
            if sock_holder or not proxy_lane_status.ok:
                break
            time.sleep(0.05)
        if proxy_lane_status.ok and sock_holder:
            try:
                assert_control_socket_mode(socket_path)
            except Exception as exc:
                proxy_lane_status.ok = False
                proxy_lane_status.message = str(exc)
                log.error("proxy lane socket mode check failed: %s", exc)
        elif proxy_lane_status.ok:
            proxy_lane_status.ok = False
            proxy_lane_status.message = "proxy unix listener did not start"
            log.error("%s", proxy_lane_status.message)

        log.info(
            "front proxy owns TLS on https://%s:%s (proxy_lane_ok=%s)",
            settings.public_bind_ip,
            settings.public_https_port,
            proxy_lane_status.ok,
        )
        hop_kw: dict[str, object] = {
            "app": tcp_app,
            "host": settings.listen_host,
            "port": int(settings.goblin_http_port),
            "log_level": "info",
        }
        if settings.goblin_appliance:
            if not settings.tls_configured:
                raise SystemExit("appliance hop lane requires GOBLIN_TLS_CERT and GOBLIN_TLS_KEY")
            cert = str(settings.goblin_tls_cert)
            key = str(settings.goblin_tls_key)
            _assert_tls_readable(cert, key)
            hop_kw["ssl_certfile"] = cert
            hop_kw["ssl_keyfile"] = key
        from .logging_setup import goblin_logging_config

        hop_kw["log_config"] = goblin_logging_config()
        uvicorn.run(**hop_kw)  # type: ignore[arg-type]
        return

    tcp_only = LaneMiddleware(app, "tcp")
    from .logging_setup import goblin_logging_config

    _uvicorn_log = goblin_logging_config()
    if settings.tls_enabled:
        https = threading.Thread(
            target=uvicorn.run,
            kwargs={
                "app": tcp_only,
                "host": settings.listen_host,
                "port": int(settings.goblin_https_port),
                "ssl_certfile": str(settings.goblin_tls_cert),
                "ssl_keyfile": str(settings.goblin_tls_key),
                "log_level": "info",
                "log_config": _uvicorn_log,
            },
            name="goblin-https",
            daemon=True,
        )
        https.start()
        log.info(
            "TLS on https://%s:%s (HTTP hop stays on %s)",
            settings.goblin_bind_ip,
            settings.goblin_https_port,
            settings.goblin_http_port,
        )
    uvicorn.run(
        tcp_only,
        host=settings.listen_host,
        port=int(settings.goblin_http_port),
        log_level="info",
        log_config=_uvicorn_log,
    )


if __name__ == "__main__":
    main()