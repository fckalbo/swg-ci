"""Docker broker with fixed verbs; only goblin.session containers."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from control.catalog import image_pull_ref, load_catalog
from control.docker_runner import ContainerSpec, DockerRunner, ImageNotPulledError, OomSnapshot
from control.caddy_output import summarize_caddy_stderr
from control.proxy import (
    CONTAINER_ADMIN_SOCKET,
    CONTAINER_CADDYFILE,
    CONTAINER_ROUTES_FILE,
    ProxySyncResult,
    build_caddy_reload_argv,
)
from control.spec_codec import spec_from_dict

from .protocol import RpcError
from .registry import SessionRegistry
from .runner_identity import RUNNER_ID_LABEL, resolve_runner_id
from .validate_spec import validate_start_spec

logger = logging.getLogger("goblin.runner")

_PROXY_OPS = frozenset({"fmt", "validate", "reload"})
_SESSION_LABEL = "goblin.session"
_RUNNER_LABEL = "goblin.runner"
_NAME_PREFIX = "goblin-"


def _proxy_container_name() -> str:
    return (os.environ.get("GOBLIN_PROXY_CONTAINER") or "goblin-proxy").strip()


def _catalog_pull_refs(catalog_path: Path) -> dict[str, str]:
    data = load_catalog(catalog_path)
    out: dict[str, str] = {}
    for img in data.get("by_id", {}).values():
        ref = image_pull_ref(img)
        if ref and "@sha256:" in ref:
            out[ref] = str(img.get("id") or "")
    return out


class DockerBroker:
    def __init__(
        self,
        client: Any,
        *,
        catalog_path: Path,
        registry: SessionRegistry,
        sessions_network: str,
        state_root: Path,
        public_ip: str,
        appliance: bool = False,
        mgmt_ip: str = "",
        runner_state_root: Path | None = None,
    ) -> None:
        self._client = client
        self._catalog_path = catalog_path
        self._catalog_refs = _catalog_pull_refs(catalog_path)
        self._registry = registry
        self._sessions_network = sessions_network.strip()
        self._state_root = state_root
        self._runner_state_root = runner_state_root or state_root
        self._public_ip = public_ip.strip()
        self._appliance = appliance
        self._mgmt_ip = (mgmt_ip or "").strip()
        self._runner_id = resolve_runner_id(self._runner_state_root)
        self._runner = DockerRunner(client)
        self._rebuild_registry_from_docker()

    def _session_labels(self, container: Any) -> dict[str, str]:
        labels = (getattr(container, "labels", None) or {}) or {}
        if not labels:
            attrs = getattr(container, "attrs", None) or {}
            cfg = attrs.get("Config") or {}
            labels = dict(cfg.get("Labels") or {})
        return {str(k): str(v) for k, v in labels.items()}

    def _container_owned_by_runner(self, container: Any) -> bool:
        labels = self._session_labels(container)
        sid = str(labels.get(_SESSION_LABEL) or "").strip()
        if not sid:
            return False
        if labels.get(_RUNNER_LABEL) != "1":
            return False
        if labels.get(RUNNER_ID_LABEL) != self._runner_id:
            return False
        name = (getattr(container, "name", None) or getattr(container, "id", "") or "")
        if isinstance(name, str) and not name.lstrip("/").startswith(_NAME_PREFIX):
            return False
        return True

    def _rebuild_registry_from_docker(self) -> None:
        try:
            flt = f"{RUNNER_ID_LABEL}={self._runner_id}"
            containers = self._client.containers.list(all=True, filters={"label": flt})
        except Exception:
            logger.warning("runner registry rebuild failed", exc_info=True)
            return
        for c in containers:
            if not self._container_owned_by_runner(c):
                continue
            labels = self._session_labels(c)
            sid = str(labels.get(_SESSION_LABEL) or "").strip()
            cid = str(getattr(c, "id", "") or "")
            if sid and cid:
                self._registry.record(cid, sid)

    def _owned_session(self, container_id: str) -> Any:
        c = self._client.containers.get(container_id)
        if not self._container_owned_by_runner(c):
            raise RpcError("forbidden", "container not started by runner")
        return c

    def health(self) -> dict[str, Any]:
        try:
            self._client.ping()
        except Exception as exc:
            raise RpcError("docker", str(exc)) from exc
        return {"ok": True}

    def start_session(self, spec_data: dict[str, Any]) -> dict[str, Any]:
        spec = spec_from_dict(spec_data)
        spec.labels = dict(spec.labels)
        validate_start_spec(
            spec,
            spec_data,
            catalog_path=self._catalog_path,
            sessions_network=self._sessions_network,
            public_ip=self._public_ip,
            appliance=self._appliance,
            mgmt_ip=self._mgmt_ip or None,
            state_root=self._state_root,
        )
        spec.labels[_RUNNER_LABEL] = "1"
        spec.labels[RUNNER_ID_LABEL] = self._runner_id
        if not self._runner.image_status(spec.image_ref).get("pulled"):
            raise RpcError("not_pulled", spec.image_ref)
        try:
            cid = self._runner.start(spec)
        except ImageNotPulledError as exc:
            raise RpcError("not_pulled", exc.ref) from exc
        except RuntimeError as exc:
            raise RpcError("start_failed", str(exc)) from exc
        self._registry.record(cid, spec.session_id)
        return {"container_id": cid}

    def stop_session(self, container_id: str) -> dict[str, Any]:
        self._owned_session(container_id)
        self._runner.stop(container_id)
        self._registry.drop(container_id)
        return {"ok": True}

    def inspect_session(self, container_id: str) -> dict[str, Any]:
        c = self._owned_session(container_id)
        try:
            c.reload()
        except AttributeError:
            pass
        attrs = getattr(c, "attrs", None) or {}
        ports = (attrs.get("NetworkSettings", {}).get("Ports") or {}) or {}
        from control.docker_runner import _parse_published_ports

        http, udp = _parse_published_ports(ports)
        out: dict[str, Any] = {
            "id": str(c.id),
            "status": str(c.status),
            "session_id": c.labels.get(_SESSION_LABEL),
        }
        if http is not None:
            out["http_port"] = http
        if udp is not None:
            out["udp_port"] = udp
        return out

    def list_sessions(self) -> dict[str, Any]:
        return {"sessions": self._runner.list_session_containers()}

    def pull_image(self, ref: str) -> dict[str, Any]:
        if ref not in self._catalog_refs:
            raise RpcError("unpinned_image", "ref not in catalog")
        st = self._runner.pull(ref)
        return {"digest": st.get("digest"), "pulled": bool(st.get("pulled"))}

    def image_status(self, ref: str) -> dict[str, Any]:
        if ref not in self._catalog_refs:
            raise RpcError("unpinned_image", "ref not in catalog")
        return self._runner.image_status(ref)

    def oom_snapshot(self, container_id: str) -> dict[str, Any]:
        self._owned_session(container_id)
        snap: OomSnapshot = self._runner.oom_snapshot(container_id)
        return {"oom_killed": snap.oom_killed, "oom_kill_count": snap.oom_kill_count}

    def read_image_file(self, ref: str, path_in_image: str) -> dict[str, Any]:
        if ref not in self._catalog_refs:
            raise RpcError("unpinned_image", "ref not in catalog")
        allowed = (
            "/usr/lib/firefox/distribution/policies.json",
            "/etc/brave/policies/managed/policies.json",
            "/etc/opt/chrome/policies/managed/policies.json",
        )
        if path_in_image not in allowed:
            raise RpcError("forbidden", "path not allowed")
        data = self._runner.read_image_file(ref, path_in_image)
        if data is None:
            raise RpcError("read_failed", "image file missing")
        return {"data": data.decode("utf-8", errors="replace")}

    def proxy_status(self) -> dict[str, Any]:
        try:
            c = self._client.containers.get(_proxy_container_name())
        except Exception:
            return {"ok": False, "status": "missing"}
        return {"ok": str(c.status) == "running", "status": str(c.status)}

    def proxy_exec(self, op: str) -> dict[str, Any]:
        name = (op or "").strip().lower()
        if name not in _PROXY_OPS:
            raise RpcError("forbidden", "unknown proxy op")
        result = self._proxy_op(name)
        if not result.ok:
            raw = (result.stderr or f"caddy {name} failed").strip()
            summary = summarize_caddy_stderr(raw)
            return {
                "ok": False,
                "error": "proxy_failed",
                "detail": summary or raw,
                "stderr": raw,
            }
        return {"ok": True, "stderr": result.stderr}

    def _caddy_exec(self, argv: list[str]) -> ProxySyncResult:
        try:
            c = self._client.containers.get(_proxy_container_name())
        except Exception as exc:
            return ProxySyncResult(ok=False, stderr=str(exc))
        if str(c.status) != "running":
            return ProxySyncResult(ok=False, stderr="proxy not running")
        exit_code, output = c.exec_run(argv, demux=True)
        err_b = b"".join(x for x in (output or (b"", b"")) if x)
        err = err_b.decode("utf-8", errors="replace").strip()
        if int(exit_code) != 0:
            return ProxySyncResult(ok=False, stderr=err or f"exit {exit_code}")
        return ProxySyncResult(ok=True)

    def _proxy_op(self, op: str) -> ProxySyncResult:
        if op == "fmt":
            if self._appliance:
                # Routes are written on control; proxy volume is read-only — fmt would fail.
                return ProxySyncResult(ok=True)
            return self._caddy_exec(["caddy", "fmt", "--overwrite", CONTAINER_ROUTES_FILE])
        if op == "validate":
            return self._caddy_exec(["caddy", "validate", "--config", CONTAINER_CADDYFILE])
        argv = build_caddy_reload_argv(
            caddy_executable_prefix=["caddy"],
            config_path=CONTAINER_CADDYFILE,
            admin_socket=CONTAINER_ADMIN_SOCKET,
        )
        return self._caddy_exec(argv)


_FORBIDDEN_VERBS = frozenset({"exec", "exec_run"})


def handle_request(broker: DockerBroker, req: dict[str, Any]) -> dict[str, Any]:
    verb = str(req.get("verb") or "").strip()
    if verb in _FORBIDDEN_VERBS:
        raise RpcError("forbidden", verb)
    if verb == "proxy_exec":
        op = str(req.get("op") or "")
        if req.get("container_id"):
            raise RpcError("forbidden", "proxy_exec target fixed")
        out = broker.proxy_exec(op)
        return {"ok": bool(out.get("ok")), **out}
    allowed = {
        "health": broker.health,
        "start_session": lambda: broker.start_session(req.get("spec") or {}),
        "stop_session": lambda: broker.stop_session(str(req.get("container_id") or "")),
        "inspect_session": lambda: broker.inspect_session(str(req.get("container_id") or "")),
        "list_sessions": broker.list_sessions,
        "pull_image": lambda: broker.pull_image(str(req.get("ref") or "")),
        "proxy_status": broker.proxy_status,
        "image_status": lambda: broker.image_status(str(req.get("ref") or "")),
        "oom_snapshot": lambda: broker.oom_snapshot(str(req.get("container_id") or "")),
        "read_image_file": lambda: broker.read_image_file(
            str(req.get("ref") or ""),
            str(req.get("path") or ""),
        ),
    }
    if verb not in allowed:
        raise RpcError("forbidden", f"unknown verb {verb}")
    need_id = {"stop_session", "inspect_session", "oom_snapshot"}
    if verb in need_id and not str(req.get("container_id") or "").strip():
        raise RpcError("bad_request", "container_id required")
    if verb == "read_image_file" and not str(req.get("path") or "").strip():
        raise RpcError("bad_request", "path required")
    out = allowed[verb]()
    if isinstance(out, dict) and "ok" not in out:
        out = {"ok": True, **out}
    return out