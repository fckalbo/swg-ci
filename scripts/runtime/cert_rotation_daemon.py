#!/usr/bin/env python3
"""
TLS certificate rotator for HA Envoy: monitors leaf expiry, schedules renew,
exposes Certificate Management HTTP API. PKI work lives in certmgmt.*.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

from prometheus_client import Counter, Gauge

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import cert_rotation_lib as crl  # noqa: E402
from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt import events as cert_events  # noqa: E402
from certmgmt.ca_store import read_status  # noqa: E402
from certmgmt.admin_ui import (
    admin_ui_status_dict,
    certificate_config,
    import_admin_ui_certificate,
    run_admin_ui_leaf_rotation,
)  # noqa: E402
from certmgmt.http_api import API_TOKEN_ENV, build_handler, configured_api_token  # noqa: E402
from certmgmt.leaf_rotator import run_leaf_rotation  # noqa: E402
from certmgmt.locks import ROTATE_LOCK  # noqa: E402

LOG = logging.getLogger("cert_rotation")

ROTATION_SUCCESS = Counter(
    "swg_cert_rotation_success_total",
    "Successful full certificate rotations (Envoy SDS reload, no container restart)",
)
ROTATION_FAILURE = Counter(
    "swg_cert_rotation_failure_total",
    "Failed rotation attempts (validation, promote, or TLS probe)",
)
DAYS_TO_EXPIRY = Gauge(
    "swg_cert_days_to_expiry",
    "Days until TARGET_CERT leaf notAfter (fractional, 0 once expired); "
    "-1 = unknown (missing or unreadable): InspectionCertificateUnreadable, no expiry alert",
)
ADMIN_UI_DAYS_TO_EXPIRY = Gauge(
    "swg_admin_ui_cert_days_to_expiry",
    "Days until Admin UI HTTPS leaf notAfter (fractional, 0 once expired); "
    "-1 = unknown (HTTP mode, certificate missing or unreadable): no expiry alert",
)
# F-147: CA days-to-expiry (same naming family as the leaf series).
CA_DAYS_TO_EXPIRY = Gauge(
    "swg_ca_days_to_expiry",
    "Days until the appliance CA notAfter (fractional, 0 once expired); "
    "-1 = unknown (missing or unreadable): no expiry alert",
)
CA_LIFETIME_DAYS = Gauge(
    "amastan_ca_cert_lifetime_days",
    "Appliance CA certificate lifetime in days (for share-of-lifetime alert bands)",
)
# W2-PF7: the expiry rules alarm on >= 0 only (the sidecar inbox reads an Admin UI < 0 as absent),
# so -1 is the one "unknown" value for both gauges. Never 0 for a missing certificate (0 = expired:
# critical). A missing inspection leaf has its own rule (InspectionCertificateUnreadable).
DAYS_UNKNOWN = -1.0
ADMIN_UI_DAYS_UNKNOWN = DAYS_UNKNOWN
# W6R-CERT (founder ruling L3141): a failed renewal raises its own alert (CertRenewalFailing,
# alert-rules-w6r-cert.yml). Set by every check of a certificate: 1 after a failed renewal (stays 1
# until one works), 0 after a renewal or when none is due, -1 unknown (the inspection leaf could not
# be read: InspectionCertificateUnreadable's state, not counted twice). Labelled, so a fresh or
# restarted process has no sample before its first check: it never says "not failing" unchecked.
RENEWAL_FAILING = Gauge(
    "swg_cert_renewal_failing",
    "1 = the last renewal check of this certificate failed (until one works), 0 = renewed or not due, "
    "-1 = unknown (certificate unreadable); no sample before this process's first check",
    ["cert"],
)
CERT_INSPECTION = "inspection"
CERT_ADMIN_UI = "admin_ui"
# W6R-CERT Part B: certs/sidecar-8443.pem, HAProxy's data :8443 certificate (control plane of every
# enrolled Windows PC). Watched only: re-issued by a CA activation or a stack start (once less
# than 30 % of its lifetime is left), never while the stack runs. Round 2: its lifetime gives the
# alerts the bands of a certificate nobody renews (30 % / 10 % of it, with the auto floors).
DEVICE_CP_DAYS_TO_EXPIRY = Gauge(
    "swg_device_control_plane_cert_days_to_expiry",
    "Days until certs/sidecar-8443.pem (data :8443 device control plane) notAfter (fractional, "
    "0 once expired); -1 = unknown (missing, unreadable, or not checked yet). Not auto-renewed",
)
DEVICE_CP_DAYS_TO_EXPIRY.set(DAYS_UNKNOWN)
DEVICE_CP_LIFETIME_DAYS = Gauge(
    "swg_device_control_plane_cert_lifetime_days",
    "Lifetime of certs/sidecar-8443.pem in days (notAfter - notBefore); -1 = unknown (missing, "
    "unreadable, or not checked yet)",
)
DEVICE_CP_LIFETIME_DAYS.set(DAYS_UNKNOWN)
LAST_ROTATION_TS = Gauge(
    "swg_cert_last_rotation_timestamp_seconds",
    "Unix time of last successful rotation (0 if never)",
)

_last_loop_heartbeat = time.time()
_heartbeat_lock = threading.Lock()

_CLIENT_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


class CertMgmtHTTPServer(ThreadingHTTPServer):
    """Concurrent GET /healthz while _tick or /metrics runs; swallow client disconnects."""

    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:  # noqa: ARG002
        etype = sys.exc_info()[0]
        if etype is not None and issubclass(etype, _CLIENT_GONE):
            LOG.debug("client %s disconnected: %s", client_address, etype.__name__)
            return
        super().handle_error(request, client_address)


def _touch_heartbeat() -> None:
    global _last_loop_heartbeat
    with _heartbeat_lock:
        _last_loop_heartbeat = time.time()


def _read_env() -> dict:
    def req(name: str) -> str:
        v = os.environ.get(name, "").strip()
        if not v:
            raise SystemExit(f"Missing required environment variable: {name}")
        return v

    rotate_before = int(req("ROTATE_BEFORE_DAYS"))
    interval = int(req("CHECK_INTERVAL_SECONDS"))
    containers = [c.strip() for c in req("ENVOY_CONTAINERS").split(",") if c.strip()]
    if not containers:
        raise SystemExit("ENVOY_CONTAINERS must list at least one container name")

    metrics_port = int(os.environ.get("METRICS_PORT", "9099"))
    health_timeout = int(os.environ.get("ENVOY_HEALTH_TIMEOUT_SECONDS", "120"))
    health_poll = float(os.environ.get("ENVOY_HEALTH_POLL_SECONDS", "2"))
    force_path = os.environ.get("FORCE_ROTATION_FILE", "").strip()
    try:
        admin_ui_cfg = certificate_config(
            os.environ.get("ADMIN_UI_SCHEME", "http"),
            os.environ.get("SWG_MGMT_IP", ""),
            os.environ.get("ADMIN_UI_CERT_PATH", "/certs/admin-ui/admin-ui.crt"),
            os.environ.get("ADMIN_UI_KEY_PATH", "/certs/admin-ui/admin-ui.key"),
            os.environ.get("SWG_ADMIN_FQDN", ""),
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    return {
        "target_cert": Path(req("TARGET_CERT")),
        "target_key": Path(req("TARGET_KEY")),
        "ca_cert": Path(req("CA_CERT")),
        "ca_key": Path(req("CA_KEY")),
        "rotate_before_days": rotate_before,
        "check_interval_seconds": interval,
        "envoy_containers": containers,
        "metrics_port": metrics_port,
        "health_timeout": health_timeout,
        "health_poll": health_poll,
        "force_file": Path(force_path) if force_path else None,
        **admin_ui_cfg,
    }


def _should_force_rotate(cfg: dict) -> bool:
    p = cfg.get("force_file")
    if not p:
        return False
    try:
        if p.exists():
            p.unlink()
            LOG.info("Force rotation file present; rotating this cycle")
            return True
    except OSError as e:
        LOG.warning("Could not read/remove force file %s: %s", p, e)
    return False


def _set_renewal(cert: str, *, failed: bool) -> None:
    RENEWAL_FAILING.labels(cert=cert).set(1 if failed else 0)


def _run_rotation(cfg: dict, leaf_opts: dict | None = None) -> bool:
    """Inspection leaf renewal (30-min check and console rotate): sets its renewal state."""

    def _ok() -> None:
        ROTATION_SUCCESS.inc()
        LAST_ROTATION_TS.set(time.time())

    try:
        ok = run_leaf_rotation(
            cfg,
            None,
            leaf_opts=leaf_opts,
            on_success=_ok,
            on_failure=lambda: ROTATION_FAILURE.inc(),
        )
    except Exception:
        _set_renewal(CERT_INSPECTION, failed=True)
        raise
    _set_renewal(CERT_INSPECTION, failed=not ok)
    return ok


def _admin_ui_days_value(cfg: dict) -> float:
    if cfg.get("admin_ui_scheme") != "https":
        return ADMIN_UI_DAYS_UNKNOWN
    try:
        meta = admin_ui_status_dict(cfg)
    except Exception as exc:
        LOG.warning("Admin UI certificate unreadable; exporting unknown (-1): %s", exc)
        return ADMIN_UI_DAYS_UNKNOWN
    days = meta.get("days_left") if meta.get("present") else None
    if days is None:
        return ADMIN_UI_DAYS_UNKNOWN
    # Expired stays an alarm: clamp to 0 so it is never read as the -1 "unknown".
    return max(0.0, float(days))


def _refresh_admin_ui_days(cfg: dict) -> None:
    """Called by every check and right after each Admin UI issue/import (not 30 min later)."""
    ADMIN_UI_DAYS_TO_EXPIRY.set(_admin_ui_days_value(cfg))


def _refresh_ca_days(cfg: dict) -> None:
    """F-147: export swg_ca_days_to_expiry (and lifetime for share-of-lifetime bands)."""
    ca_path = cfg.get("ca_cert")
    try:
        ca = crl.load_first_leaf_cert(ca_path)
    except Exception:
        CA_DAYS_TO_EXPIRY.set(DAYS_UNKNOWN)
        CA_LIFETIME_DAYS.set(0.0)
        return
    not_after = crl.certificate_not_after_utc(ca)
    not_before = getattr(ca, "not_valid_before_utc", None)
    if not_before is None:
        naive = ca.not_valid_before
        not_before = naive if naive.tzinfo is not None else naive.replace(tzinfo=not_after.tzinfo)
    lifetime = max(1.0, (not_after - not_before).total_seconds() / 86400.0)
    CA_LIFETIME_DAYS.set(lifetime)
    CA_DAYS_TO_EXPIRY.set(max(0.0, crl.days_to_expiry(not_after)))


def _refresh_device_cp_days(cfg: dict) -> None:
    """W6R-CERT Part B: swg_device_control_plane_cert_days_to_expiry and _lifetime_days (same file
    as ca_lifecycle)."""
    path = cfg["ca_cert"].parent / ca_lifecycle.SIDECAR_8443
    try:
        leaf = crl.load_first_leaf_cert(path)
        not_after = crl.certificate_not_after_utc(leaf)
        not_before = getattr(leaf, "not_valid_before_utc", None)
        if not_before is None:
            naive = leaf.not_valid_before
            not_before = naive if naive.tzinfo is not None else naive.replace(tzinfo=not_after.tzinfo)
        lifetime = (not_after - not_before).total_seconds() / 86400.0
    except Exception as exc:
        LOG.warning("Device control plane certificate %s unreadable; exporting unknown (-1): %s", path, exc)
        DEVICE_CP_DAYS_TO_EXPIRY.set(DAYS_UNKNOWN)
        DEVICE_CP_LIFETIME_DAYS.set(DAYS_UNKNOWN)
        return
    # A leaf whose notAfter is not after its notBefore has no usable lifetime: unknown, so the
    # alerts fall back to the auto floors instead of a 0-day band.
    DEVICE_CP_LIFETIME_DAYS.set(lifetime if lifetime > 0 else DAYS_UNKNOWN)
    # Expired stays an alarm: clamp to 0 so it is never read as the -1 "unknown".
    DEVICE_CP_DAYS_TO_EXPIRY.set(max(0.0, crl.days_to_expiry(not_after)))


def _tick(cfg: dict) -> None:
    # First: the :8443 watch must not depend on the inspection leaf being readable.
    _refresh_device_cp_days(cfg)
    target_cert = cfg["target_cert"]
    try:
        leaf = crl.load_first_leaf_cert(target_cert)
    except Exception as e:
        LOG.error("Cannot read TARGET_CERT: %s", e)
        DAYS_TO_EXPIRY.set(DAYS_UNKNOWN)
        RENEWAL_FAILING.labels(cert=CERT_INSPECTION).set(DAYS_UNKNOWN)
        ROTATION_FAILURE.inc()
        return

    not_after = crl.certificate_not_after_utc(leaf)
    days_left = crl.days_to_expiry(not_after)
    # Expired stays an alarm: clamp to 0 so it is never read as the -1 "unknown".
    DAYS_TO_EXPIRY.set(max(0.0, days_left))

    _refresh_ca_days(cfg)
    _refresh_admin_ui_days(cfg)

    events_file = Path(os.environ.get("CERT_EVENTS_FILE", str(cfg["ca_cert"].parent / ".rotate" / "events.json")))
    try:
        status = read_status(ca_cert=cfg["ca_cert"], leaf_cert=target_cert)
        if status.get("warnings"):
            cert_events.write_events(events_file, {"warnings": status["warnings"], "status": status})
    except Exception:
        LOG.debug("cert events write skipped", exc_info=True)

    force = _should_force_rotate(cfg)
    if not force and days_left > cfg["rotate_before_days"]:
        LOG.info("Skip rotation: %.2f days to expiry (threshold %s)", days_left, cfg["rotate_before_days"])
        _set_renewal(CERT_INSPECTION, failed=False)
        return

    LOG.info(
        "Starting rotation: %.2f days to expiry (threshold %s)%s",
        days_left,
        cfg["rotate_before_days"],
        " [forced]" if force else "",
    )
    try:
        with ROTATE_LOCK:
            _run_rotation(cfg)
    except Exception:
        LOG.exception("Rotation aborted")
        ROTATION_FAILURE.inc()
        _set_renewal(CERT_INSPECTION, failed=True)


def _serve_http(cfg: dict) -> None:
    bind = os.environ.get("METRICS_BIND", "127.0.0.1").strip() or "127.0.0.1"

    def _heartbeat_ok() -> bool:
        max_gap = max(120.0, 2 * int(os.environ.get("CHECK_INTERVAL_SECONDS", "1800")) + 60)
        with _heartbeat_lock:
            return time.time() - _last_loop_heartbeat <= max_gap

    def _request_leaf_rotate(leaf_opts: dict | None = None) -> bool:
        # Caller already holds ROTATE_LOCK for HTTP paths; rotate synchronously.
        # Tick-loop force file (cfg force_file) is handled only in _should_force_rotate.
        ok = _run_rotation(cfg, leaf_opts=leaf_opts)
        days = crl.days_to_expiry(
            crl.certificate_not_after_utc(crl.load_first_leaf_cert(cfg["target_cert"]))
        )
        DAYS_TO_EXPIRY.set(max(0.0, days))
        return ok

    def _request_admin_ui_import(cert_pem: str, key_pem: str) -> dict:
        # http_api handler already holds ROTATE_LOCK for POST paths.
        try:
            return import_admin_ui_certificate(cfg, None, cert_pem=cert_pem, key_pem=key_pem)
        finally:
            _refresh_admin_ui_days(cfg)

    handler = build_handler(
        cfg=cfg,
        request_leaf_rotate=_request_leaf_rotate,
        heartbeat_ok=_heartbeat_ok,
        rotate_lock=ROTATE_LOCK,
        request_admin_ui_import=_request_admin_ui_import
        if cfg.get("admin_ui_scheme") == "https"
        else None,
    )
    # ThreadingHTTPServer: docker /healthz must not queue behind generate_latest()
    # or share the single-thread HTTP loop with _tick's prometheus gauge updates.
    server = CertMgmtHTTPServer((bind, cfg["metrics_port"]), handler)
    LOG.info(
        "Cert mgmt HTTP on %s:%s (/healthz /metrics /v1/certs/*)",
        bind,
        cfg["metrics_port"],
    )
    if configured_api_token() is None:
        # Fail closed (F-003): rotate/import and status reads answer 503 until the token is set.
        LOG.error("%s is missing or weak; /v1/certs changes and status reads are disabled", API_TOKEN_ENV)
    server.serve_forever()


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    cfg = _read_env()
    LAST_ROTATION_TS.set(0)
    # W2-PF3 round 3: a CA activation killed half-way left a journal entry: put the previous CA
    # back before anything is served (the box is then fully old; the new CA stays staged).
    try:
        ca_lifecycle.recover_interrupted_activation(ca_cert=cfg["ca_cert"], ca_key=cfg["ca_key"])
    except Exception:
        LOG.exception("could not put the previous CA back after an interrupted activation; retried at the next confirm/abort")

    t = threading.Thread(target=_serve_http, args=(cfg,), daemon=True)
    t.start()

    while True:
        _touch_heartbeat()
        try:
            _tick(cfg)
        except Exception:
            LOG.exception("Unexpected error in tick")
            ROTATION_FAILURE.inc()
            # A check that could not finish cannot say "not failing".
            _set_renewal(CERT_INSPECTION, failed=True)
        if cfg["admin_ui_scheme"] == "https":
            try:
                with ROTATE_LOCK:
                    admin_ui_ok = run_admin_ui_leaf_rotation(cfg, None)
                    if not admin_ui_ok:
                        ROTATION_FAILURE.inc()
                _set_renewal(CERT_ADMIN_UI, failed=not admin_ui_ok)
            except Exception:
                LOG.exception("Admin UI certificate rotation aborted")
                ROTATION_FAILURE.inc()
                _set_renewal(CERT_ADMIN_UI, failed=True)
            finally:
                # W2-PF7: a fresh box issues the certificate after the first check; export it now.
                _refresh_admin_ui_days(cfg)
        time.sleep(cfg["check_interval_seconds"])


if __name__ == "__main__":
    main()
