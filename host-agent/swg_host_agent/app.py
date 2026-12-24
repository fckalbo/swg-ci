"""FastAPI application for the privileged host network agent."""

from __future__ import annotations

import asyncio
import json
import logging
import os

from fastapi import FastAPI, HTTPException, Request, status
from starlette.responses import JSONResponse

from . import isolation_ops
from . import netplan_ops
from .auth import TOKEN_HEADER, verify_host_agent_token
from . import state as st
from . import admin_ui_ops
from . import ssh_ops
from .interface_status import read_interface_status
from .models import (
    ApplyResponse,
    ConfirmResponse,
    InterfaceSummary,
    NetworkDesiredDocument,
    NetworkStatusResponse,
    RollbackResponse,
)
from . import broker_ops
from . import grow_ops
from . import metrics_push_ops
from . import own_monitoring_ops
from .link_status import collect_role_link_status
from .nics import discover_interfaces
from .node_facts import collect_node_facts
from .security import check_mutation_rate_limit, check_request_rate_limit, validate_payload_size

logger = logging.getLogger(__name__)

app = FastAPI(title="AI-SWG Host Agent", version="0.1.0")

TRIAL_TIMEOUT = int(os.getenv("SWG_NETPLAN_TRY_TIMEOUT", "45"))


@app.middleware("http")
async def host_agent_security_middleware(request: Request, call_next):
    try:
        check_request_rate_limit()
    except PermissionError as exc:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": str(exc)},
        )
    if not verify_host_agent_token(request.headers.get(TOKEN_HEADER)):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "host agent token required"},
        )
    return await call_next(request)


def _mutation_guard() -> None:
    try:
        check_mutation_rate_limit()
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/v1/network/status", response_model=NetworkStatusResponse)
def network_status() -> NetworkStatusResponse:
    current = st.read_state()
    trial = st.read_trial()
    trial_active = netplan_ops.trial_active()
    return NetworkStatusResponse(
        state=current,
        setup_required=current not in ("CONFIGURED", "LOCKED"),
        trial_active=trial_active,
        trial_timeout_seconds=trial.get("timeout_seconds") if trial else None,
        trial_started_at=trial.get("started_at") if trial else None,
        desired_present=st.DESIRED_FILE.is_file(),
        applied_present=st.APPLIED_FILE.is_file(),
    )


@app.get("/v1/interfaces", response_model=list[InterfaceSummary])
def list_interfaces() -> list[InterfaceSummary]:
    return discover_interfaces()


@app.get("/v1/network/link-status")
def network_link_status() -> dict:
    """Operstate for management and data role NICs (W4-OBS C18)."""
    return collect_role_link_status()


@app.get("/v1/node-facts")
def node_facts() -> dict:
    """Disk encryption, clock sync, images loaded (W4-OBS D05/C03)."""
    return collect_node_facts()


@app.post("/v1/priv/grow-root")
def priv_grow_root() -> dict:
    """W4-HW-d: Use new disk space (amastan-priv grow-root)."""
    _mutation_guard()
    try:
        return grow_ops.run_grow_root()
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc


async def _broker_request_body(request: Request) -> dict:
    raw = await request.body()
    try:
        validate_payload_size(raw)
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid broker request") from exc
    return body


@app.post("/v1/priv/keycloak-broker-apply")
async def priv_keycloak_broker_apply(request: Request) -> dict:
    """W9-4: apply the requested company identity provider (amastan-priv keycloak-broker-apply)."""
    _mutation_guard()
    body = await _broker_request_body(request)
    try:
        return await asyncio.to_thread(broker_ops.run_broker_apply, body)
    except OSError as exc:
        # Staging refused (a linked or unusable folder): plain, as the Go agent answers.
        logger.warning("broker request not staged: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="cannot stage the broker request"
        ) from exc
    except ValueError as exc:
        # Shape errors only: the message never carries a field value (the request has the secret).
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)[:200]) from exc


@app.post("/v1/priv/keycloak-broker-test")
async def priv_keycloak_broker_test(request: Request) -> dict:
    """W9-4: Test the provider from keycloak-init on the management egress (keycloak-broker-test)."""
    _mutation_guard()
    body = await _broker_request_body(request)
    try:
        return await asyncio.to_thread(broker_ops.run_broker_test, body)
    except OSError as exc:
        # Staging refused (a linked or unusable folder): plain, as the Go agent answers.
        logger.warning("broker request not staged: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="cannot stage the broker request"
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)[:200]) from exc


@app.get("/v1/net/mgmt-egress")
def net_mgmt_egress() -> dict:
    """W9-4 §7.2: read-only management egress state (W9-1e's /run/amastan/egress/mgmt-egress.json)."""
    return broker_ops.read_mgmt_egress_state()


@app.get("/v1/interface")
def get_interface() -> dict:
    desired = st.read_desired()
    iface = desired.management.interface if desired else None
    return read_interface_status(iface)


@app.get("/v1/network/applied", response_model=NetworkDesiredDocument)
def get_applied_network() -> NetworkDesiredDocument:
    doc = st.read_applied()
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="applied network not set")
    return doc


@app.get("/v1/network/desired", response_model=NetworkDesiredDocument)
def get_desired_network() -> NetworkDesiredDocument:
    doc = st.read_desired()
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="desired network not set")
    return doc


@app.post("/v1/network/desired", response_model=NetworkDesiredDocument)
async def put_desired(request: Request) -> NetworkDesiredDocument:
    _mutation_guard()
    raw = await request.body()
    validate_payload_size(raw)
    try:
        data = json.loads(raw.decode("utf-8"))
        doc = NetworkDesiredDocument.model_validate(data)
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="invalid desired document") from exc
    st.write_desired(doc)
    if st.read_state() == "FACTORY":
        st.write_state("BOOTSTRAP")
    return doc


@app.post("/v1/network/apply", response_model=ApplyResponse)
def apply_network() -> ApplyResponse:
    _mutation_guard()
    doc = st.read_desired()
    if doc is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="desired.json not set")
    if netplan_ops.trial_active():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="trial already active")
    if st.read_state() == "LOCKED":
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="network configuration locked")
    reason = isolation_ops.isolated_requires_reason(doc)
    if reason:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reason)
    try:
        handle = netplan_ops.start_trial(doc, timeout_seconds=TRIAL_TIMEOUT)
    except OSError as exc:
        logger.exception("netplan try failed to start")
        raise HTTPException(status_code=500, detail="netplan try failed") from exc
    try:
        isolation_ops.apply_plane_isolation(doc)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        logger.exception("plane isolation apply failed during trial")
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return ApplyResponse(
        status="trial_started",
        state="PROVISIONING",
        trial_timeout_seconds=handle.timeout_seconds,
        staging_path=handle.staging_path,
    )


@app.post("/v1/network/confirm", response_model=ConfirmResponse)
def confirm_network() -> ConfirmResponse:
    _mutation_guard()
    doc = st.read_desired()
    if doc is None:
        raise HTTPException(status_code=400, detail="desired.json not set")
    if not netplan_ops.trial_active() and st.read_state() != "PROVISIONING":
        raise HTTPException(status_code=409, detail="no active trial to confirm")
    try:
        netplan_ops.confirm_trial(doc)
    except OSError as exc:
        logger.exception("netplan confirm failed")
        st.write_state("BOOTSTRAP")
        raise HTTPException(status_code=500, detail="netplan confirm failed") from exc
    try:
        isolation_ops.apply_plane_isolation(doc)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        logger.exception("plane isolation apply failed after netplan confirm")
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return ConfirmResponse(status="committed", state="CONFIGURED")


@app.post("/v1/network/rollback", response_model=RollbackResponse)
def rollback_network() -> RollbackResponse:
    _mutation_guard()
    netplan_ops.rollback_trial()
    try:
        isolation_ops.apply_plane_isolation(st.read_applied())
    except (ValueError, RuntimeError) as exc:
        logger.warning("plane isolation restore after rollback failed: %s", exc)
    return RollbackResponse(status="rolled_back", state=st.read_state())


@app.get("/v1/ssh/status")
def ssh_status() -> dict:
    return ssh_ops.get_ssh_status()


@app.put("/v1/ssh/mode")
async def ssh_set_mode(request: Request) -> dict:
    _mutation_guard()
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="invalid JSON") from exc
    mode = str((body or {}).get("mode") or "")
    hours = float((body or {}).get("hours") or 2)
    try:
        return ssh_ops.set_ssh_mode(mode, hours=hours)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/v1/ssh/password")
async def ssh_rotate_password(request: Request) -> dict:
    _mutation_guard()
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="invalid JSON") from exc
    body = body or {}
    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    current = body.get("current_password")
    try:
        return ssh_ops.rotate_operator_password(
            password,
            confirm_password=None if confirm is None else str(confirm),
            current_password=None if current is None else str(current),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/v1/admin-ui/status")
def admin_ui_status() -> dict:
    return admin_ui_ops.get_status()


@app.put("/v1/admin-ui/scheme")
async def admin_ui_set_scheme(request: Request) -> dict:
    _mutation_guard()
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="invalid JSON") from exc
    body = body or {}
    scheme = body.get("scheme")
    hatch_hours = body.get("hatch_hours")
    confirm = bool(body.get("confirm"))
    try:
        hours = None if hatch_hours is None else float(hatch_hours)
        return admin_ui_ops.set_scheme(
            scheme=None if scheme is None else str(scheme),
            hatch_hours=hours,
            confirm=confirm,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (RuntimeError, OSError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)[:400]) from exc


METRICS_PUSH_MAX_BODY = 65_536


@app.put("/v1/metrics/remote-write")
async def metrics_push_apply(request: Request) -> dict:
    """W9-2 §4.6: the sidecar's full push desired state. The body (tokens, CA PEMs) is never logged or echoed."""
    _mutation_guard()
    raw = await request.body()
    if len(raw) > METRICS_PUSH_MAX_BODY:
        raise HTTPException(status_code=413, detail="body too large")
    try:
        body = json.loads(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid JSON") from None
    try:
        return metrics_push_ops.apply(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except (RuntimeError, OSError) as exc:
        logger.warning("metrics push apply failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="metrics push unavailable") from None


OWN_MONITORING_MAX_BODY = 1024


@app.put("/v1/monitoring/own")
async def own_monitoring_apply(request: Request) -> dict:
    """W9-6 §5.2: "Use my monitoring" on or off. The body is {own_monitoring: bool} only."""
    _mutation_guard()
    raw = await request.body()
    if len(raw) > OWN_MONITORING_MAX_BODY:
        raise HTTPException(status_code=413, detail="body too large")
    try:
        body = json.loads(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid JSON") from None
    try:
        return own_monitoring_ops.apply(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except own_monitoring_ops.Conflict:
        raise HTTPException(status_code=409, detail=own_monitoring_ops.CONFLICT) from None
    except (RuntimeError, OSError) as exc:
        logger.warning("own monitoring apply failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="use my monitoring unavailable") from None
