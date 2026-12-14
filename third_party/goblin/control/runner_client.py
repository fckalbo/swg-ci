"""RunnerClient: same surface as DockerRunner over goblin-runner Unix socket."""

from __future__ import annotations

import json
import logging
import socket
from pathlib import Path
from typing import Any

from .docker_runner import ContainerSpec, ImageNotPulledError, OomSnapshot, SessionRunner
from .proxy import ProxySyncResult
from .spec_codec import spec_to_dict

logger = logging.getLogger("goblin.runner_client")

_RPC_TIMEOUT = 120.0
_MAX_REPLY_BYTES = 1 << 20


class RunnerClient:
    def __init__(self, socket_path: Path | str) -> None:
        self._path = Path(socket_path)
        self._reachable = True

    def _call(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(_RPC_TIMEOUT)
                conn.connect(str(self._path))
                conn.sendall(raw)
                buf = b""
                while b"\n" not in buf:
                    if len(buf) >= _MAX_REPLY_BYTES:
                        raise RuntimeError("runner_no_reply: response too large")
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                if not buf.strip():
                    raise RuntimeError("runner_no_reply: empty response")
                line = buf.split(b"\n", 1)[0]
                if len(line) > _MAX_REPLY_BYTES:
                    raise RuntimeError("runner_no_reply: line too large")
            try:
                data = json.loads(line.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"runner_no_reply: invalid json: {exc}") from exc
        except RuntimeError:
            raise
        except OSError as exc:
            raise RuntimeError(f"runner_no_reply: {exc}") from exc
        if not data.get("ok"):
            code = str(data.get("error") or "runner_error")
            detail = str(data.get("detail") or data.get("stderr") or "").strip()
            if code == "not_pulled":
                raise ImageNotPulledError(detail)
            raise RuntimeError(f"{code}: {detail}")
        return data

    def start(self, spec: ContainerSpec) -> str:
        out = self._call({"verb": "start_session", "spec": spec_to_dict(spec)})
        return str(out.get("container_id") or "")

    def stop(self, container_id: str) -> None:
        if container_id:
            self._call({"verb": "stop_session", "container_id": container_id})

    def alive(self, container_id: str) -> bool:
        if not container_id:
            return False
        try:
            out = self._call({"verb": "inspect_session", "container_id": container_id})
        except Exception:
            return False
        return str(out.get("status") or "") == "running"

    def image_status(self, ref: str) -> dict[str, Any]:
        out = self._call({"verb": "image_status", "ref": ref})
        return {"digest": out.get("digest"), "pulled": bool(out.get("pulled"))}

    def pull(self, ref: str) -> dict[str, Any]:
        out = self._call({"verb": "pull_image", "ref": ref})
        return {"digest": out.get("digest"), "pulled": bool(out.get("pulled"))}

    def list_session_containers(self, *, instance_id: str | None = None) -> list[dict[str, str]]:
        _ = instance_id
        out = self._call({"verb": "list_sessions"})
        return list(out.get("sessions") or [])

    def read_image_file(self, image_ref: str, path_in_image: str) -> bytes | None:
        try:
            out = self._call(
                {"verb": "read_image_file", "ref": image_ref, "path": path_in_image},
            )
        except Exception:
            return None
        raw = out.get("data")
        return str(raw).encode("utf-8") if raw is not None else None

    def oom_snapshot(self, container_id: str) -> OomSnapshot:
        try:
            out = self._call({"verb": "oom_snapshot", "container_id": container_id})
        except Exception:
            return OomSnapshot(oom_killed=False, oom_kill_count=0)
        return OomSnapshot(
            oom_killed=bool(out.get("oom_killed")),
            oom_kill_count=int(out.get("oom_kill_count") or 0),
        )

    def proxy_exec(self, op: str) -> ProxySyncResult:
        try:
            out = self._call({"verb": "proxy_exec", "op": op})
        except RuntimeError as exc:
            msg = str(exc)
            if msg.startswith("proxy_failed:"):
                detail = msg.split(":", 1)[1].strip() if ":" in msg else msg
                return ProxySyncResult(ok=False, stderr=detail)
            raise
        if not out.get("ok"):
            stderr = str(out.get("stderr") or out.get("detail") or "")
            return ProxySyncResult(ok=False, stderr=stderr)
        return ProxySyncResult(ok=True, stderr=str(out.get("stderr") or ""))

    def proxy_status(self) -> bool:
        try:
            out = self._call({"verb": "proxy_status"})
        except Exception:
            return False
        return bool(out.get("ok"))

    def health(self) -> bool:
        try:
            self._call({"verb": "health"})
            self._reachable = True
        except Exception:
            self._reachable = False
            return False
        return True

    @property
    def runner_ok(self) -> bool:
        return self._reachable

    def neko_http_base(self, container_id: str, session_id: str, network: str) -> str:
        _ = (container_id, network)
        return f"http://goblin-{session_id}:8080/s/{session_id}/"

    def published_session_ports(self, container_id: str) -> tuple[int | None, int | None]:
        if not container_id:
            return None, None
        try:
            out = self._call({"verb": "inspect_session", "container_id": container_id})
        except Exception:
            return None, None
        http = out.get("http_port")
        udp = out.get("udp_port")
        return (
            int(http) if http is not None else None,
            int(udp) if udp is not None else None,
        )


def runner_from_settings(settings: Any) -> SessionRunner:
    return RunnerClient(settings.goblin_runner_socket)