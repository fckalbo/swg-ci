"""Unix RPC server with SO_PEERCRED, size limits, and concurrency cap."""

from __future__ import annotations

import logging
import os
import socket
import struct
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .broker import DockerBroker, handle_request
from .protocol import RpcError, dumps_response, loads_request

logger = logging.getLogger("goblin.runner.server")

_MAX_LINE = 1 << 20
_MAX_CLIENTS = 16
_READ_TIMEOUT = 30.0
_SO_PEERCRED = 17


def _peer_uid(conn: socket.socket) -> int | None:
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, _SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return int(uid)
    except OSError:
        return None


def _client_thread(
    conn: socket.socket,
    *,
    broker: DockerBroker,
    allowed_uids: frozenset[int],
    runner_uid: int | None,
    sem: threading.Semaphore,
) -> None:
    sem.acquire()
    try:
        uid = _peer_uid(conn)
        if uid is None:
            conn.sendall(dumps_response({"ok": False, "error": "forbidden", "detail": "peer uid"}))
            return
        self_health = runner_uid is not None and uid == runner_uid
        if not self_health and uid not in allowed_uids:
            conn.sendall(dumps_response({"ok": False, "error": "forbidden", "detail": "peer uid"}))
            return
        conn.settimeout(_READ_TIMEOUT)
        buf = b""
        while True:
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if len(buf) > _MAX_LINE:
                break
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    data = loads_request(line)
                    verb = str(data.get("verb") or "").strip()
                    uid = _peer_uid(conn)
                    sid = ""
                    if verb == "start_session":
                        spec = data.get("spec") or {}
                        if isinstance(spec, dict):
                            sid = str(spec.get("session_id") or spec.get("labels", {}).get("goblin.session") or "")
                    cid = str(data.get("container_id") or "").strip()
                    logger.info("runner rpc verb=%s peer_uid=%s session_id=%s", verb, uid, sid or "-")
                    if self_health and verb != "health":
                        conn.sendall(
                            dumps_response({"ok": False, "error": "forbidden", "detail": "runner self"})
                        )
                        logger.info("runner rpc verb=%s outcome=forbidden:self_health", verb)
                        return
                    payload = handle_request(broker, data)
                    conn.sendall(dumps_response(payload))
                    if payload.get("ok") is False:
                        detail = payload.get("detail") or payload.get("error") or "failed"
                        logger.info(
                            "runner rpc verb=%s outcome=error:%s session_id=%s",
                            verb,
                            str(detail)[:120],
                            sid or "-",
                        )
                    else:
                        out_cid = str(payload.get("container_id") or cid or "")
                        logger.info(
                            "runner rpc verb=%s outcome=ok container_id=%s session_id=%s",
                            verb,
                            out_cid or "-",
                            sid or "-",
                        )
                except RpcError as exc:
                    logger.info("runner rpc outcome=error:%s:%s", exc.code, exc.message)
                    conn.sendall(dumps_response(exc.to_dict()))
                except Exception as exc:
                    logger.exception("runner rpc internal error")
                    conn.sendall(
                        dumps_response(
                            {
                                "ok": False,
                                "error": "internal",
                                "detail": str(exc)[:240] or "internal error",
                            }
                        )
                    )
    finally:
        conn.close()
        sem.release()


def run_server(
    socket_path: Path,
    broker: DockerBroker,
    *,
    allowed_control_uid: int,
    socket_gid: int,
    runner_uid: int | None = None,
) -> None:
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    if socket_path.exists():
        socket_path.unlink()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(socket_path))
    os.chmod(socket_path, 0o660)
    try:
        os.chown(socket_path, -1, int(socket_gid))
    except (OSError, AttributeError):
        pass
    sock.listen(8)
    sem = threading.Semaphore(_MAX_CLIENTS)
    allowed = frozenset({int(allowed_control_uid)})
    ruid = int(runner_uid) if runner_uid is not None else os.getuid()
    logger.info("goblin-runner on %s (peer uid %s)", socket_path, allowed_control_uid)
    while True:
        conn, _ = sock.accept()
        threading.Thread(
            target=_client_thread,
            args=(conn,),
            kwargs={"broker": broker, "allowed_uids": allowed, "runner_uid": ruid, "sem": sem},
            daemon=True,
        ).start()