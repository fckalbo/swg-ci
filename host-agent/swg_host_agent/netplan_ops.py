"""Netplan apply / try / confirm / rollback subprocess orchestration."""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import threading
from dataclasses import dataclass

from . import isolation_ops
from . import state as st
from .models import NetworkDesiredDocument
from .netplan_render import render_netplan

logger = logging.getLogger(__name__)

DEFAULT_TRIAL_TIMEOUT = 45

_trial_lock = threading.Lock()
_trial_proc: subprocess.Popen[str] | None = None

HOLD_NETPLAN = st.PRODUCTION_NETPLAN.with_suffix(".yaml.hold")


@dataclass
class TrialHandle:
    timeout_seconds: int = DEFAULT_TRIAL_TIMEOUT
    staging_path: str = str(st.STAGING_NETPLAN)


def trial_active() -> bool:
    with _trial_lock:
        return _trial_proc is not None and _trial_proc.poll() is None


def _stop_trial_process() -> None:
    global _trial_proc
    with _trial_lock:
        if _trial_proc is not None and _trial_proc.poll() is None:
            try:
                _trial_proc.send_signal(signal.SIGINT)
                _trial_proc.wait(timeout=5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                _trial_proc.kill()
        _trial_proc = None


def _write_staging(doc: NetworkDesiredDocument) -> None:
    yaml_text = render_netplan(doc)
    st.STAGING_NETPLAN.parent.mkdir(parents=True, exist_ok=True)
    st.STAGING_NETPLAN.write_text(yaml_text, encoding="utf-8")
    os.chmod(st.STAGING_NETPLAN, 0o644)


def _park_production_netplan() -> None:
    if st.PRODUCTION_NETPLAN.is_file() and not HOLD_NETPLAN.is_file():
        st.PRODUCTION_NETPLAN.rename(HOLD_NETPLAN)


def _restore_production_netplan() -> None:
    st.STAGING_NETPLAN.unlink(missing_ok=True)
    if HOLD_NETPLAN.is_file():
        HOLD_NETPLAN.rename(st.PRODUCTION_NETPLAN)


def start_trial(doc: NetworkDesiredDocument, timeout_seconds: int = DEFAULT_TRIAL_TIMEOUT) -> TrialHandle:
    global _trial_proc
    _stop_trial_process()
    _park_production_netplan()
    _write_staging(doc)

    proc = subprocess.Popen(
        ["netplan", "try", "--timeout", str(timeout_seconds)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    with _trial_lock:
        _trial_proc = proc
    st.write_trial(timeout_seconds)
    st.write_state("PROVISIONING")

    def _restore_isolation_if_trial_ended(watched: subprocess.Popen[str]) -> None:
        watched.wait()
        global _trial_proc
        with _trial_lock:
            timed_out = _trial_proc is watched
            if timed_out:
                _trial_proc = None
        if not timed_out:
            return
        try:
            isolation_ops.apply_plane_isolation(st.read_applied())
        except Exception:
            logger.warning("plane isolation restore after trial end failed", exc_info=True)

    threading.Thread(
        target=_restore_isolation_if_trial_ended,
        args=(proc,),
        daemon=True,
        name="plane-isolation-trial-watch",
    ).start()
    return TrialHandle(timeout_seconds=timeout_seconds)


def confirm_trial(doc: NetworkDesiredDocument) -> None:
    _stop_trial_process()
    subprocess.run(["netplan", "apply"], check=True)
    yaml_text = render_netplan(doc)
    st.PRODUCTION_NETPLAN.write_text(yaml_text, encoding="utf-8")
    os.chmod(st.PRODUCTION_NETPLAN, 0o644)
    st.STAGING_NETPLAN.unlink(missing_ok=True)
    HOLD_NETPLAN.unlink(missing_ok=True)
    st.write_applied(doc)
    st.clear_trial()
    st.write_state("CONFIGURED")


def rollback_trial() -> None:
    _stop_trial_process()
    _restore_production_netplan()
    if st.PRODUCTION_NETPLAN.is_file():
        subprocess.run(["netplan", "apply"], check=False)
    st.clear_trial()
    applied = st.read_applied()
    if applied:
        st.write_state("CONFIGURED")
    elif st.read_desired():
        st.write_state("BOOTSTRAP")
    else:
        st.write_state("FACTORY")
