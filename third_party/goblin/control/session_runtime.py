"""Session container runtime selection (runc default; optional gVisor runsc).

GOBLIN_SESSION_RUNTIME=runc|runsc. Default stays runc until proof shows sessions
work under runsc. When runsc is selected but missing or unregistered, session
start is refused — never silently downgraded to runc.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

ALLOWED_RUNTIMES = frozenset({"runc", "runsc"})
DEFAULT_RUNTIME = "runc"
DEFAULT_RUNSC_PATH = Path("/usr/local/bin/runsc")


class RuntimeUnavailableError(RuntimeError):
    """Selected runtime cannot be used; caller must refuse the session."""


def configured_session_runtime(raw: str | None = None) -> str:
    value = (raw if raw is not None else os.environ.get("GOBLIN_SESSION_RUNTIME") or "").strip().lower()
    if not value:
        value = DEFAULT_RUNTIME
    if value not in ALLOWED_RUNTIMES:
        raise ValueError(
            f"GOBLIN_SESSION_RUNTIME must be one of {sorted(ALLOWED_RUNTIMES)}, got {value!r}"
        )
    return value


def runsc_binary_present(*, path: Path | None = None) -> bool:
    candidate = path or DEFAULT_RUNSC_PATH
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return True
    return shutil.which("runsc") is not None


def runsc_runtime_registered(client: Any | None = None) -> bool:
    """True when dockerd lists a runtime named runsc."""
    if client is not None:
        try:
            info = client.info()
            runtimes = info.get("Runtimes") or {}
            return "runsc" in runtimes
        except Exception:
            return False
    # No client: treat binary presence as necessary but not sufficient; callers
    # that need a hard answer should pass a Docker client. For unit tests we
    # inject runsc_ready= explicitly.
    return False


def runsc_is_ready(*, client: Any | None = None, path: Path | None = None) -> bool:
    if not runsc_binary_present(path=path):
        return False
    if client is None:
        # Without a Docker client, binary on PATH/file is the best local probe;
        # DockerRunner always passes its client at start time.
        return True
    return runsc_runtime_registered(client)


def resolve_session_runtime(
    *,
    configured: str | None = None,
    runsc_ready: bool | None = None,
    client: Any | None = None,
) -> str:
    """Return the runtime name to use, or raise RuntimeUnavailableError."""
    rt = configured_session_runtime(configured)
    if rt == "runc":
        return "runc"
    ready = runsc_ready if runsc_ready is not None else runsc_is_ready(client=client)
    if not ready:
        raise RuntimeUnavailableError(
            "GOBLIN_SESSION_RUNTIME=runsc but runsc is not installed or not "
            "registered with Docker; refusing session start (no silent downgrade to runc)"
        )
    return "runsc"


def docker_run_kwargs_for_runtime(runtime: str) -> dict[str, Any]:
    """Extra kwargs for docker.containers.run. Omit runtime for default runc."""
    rt = (runtime or DEFAULT_RUNTIME).strip().lower()
    if rt == "runc":
        return {}
    if rt == "runsc":
        return {"runtime": "runsc"}
    raise ValueError(f"unsupported session runtime: {rt!r}")


def security_opt_for_runtime(
    security_opt: list[str],
    *,
    runtime: str,
    appliance: bool,
    attach_neko_seccomp,
) -> list[str]:
    """Under runsc, gVisor is the syscall boundary; skip Docker seccomp JSON.

    AppArmor is not applied to runsc sessions (gVisor does not use host AppArmor
    profiles for the sandbox). Keep no-new-privileges. For runc, attach the
    existing Neko seccomp profile (appliance fail-closed).
    """
    base = [s for s in security_opt if not str(s).startswith("seccomp=")]
    if (runtime or DEFAULT_RUNTIME).strip().lower() == "runsc":
        return base
    return attach_neko_seccomp(base, appliance=appliance)
