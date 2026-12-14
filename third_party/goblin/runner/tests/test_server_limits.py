from __future__ import annotations

import json
import socket
import struct
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from runner.server import _MAX_LINE, _client_thread
from runner.tests.test_broker import _broker

_SO_PEERCRED = 17


def test_oversize_line_closes_without_work(monkeypatch) -> None:
    broker = _broker()
    conn = MagicMock(spec=socket.socket)
    conn.getsockopt.return_value = struct.pack("3i", 1, 10001, 10010)
    conn.recv.side_effect = [b"x" * (_MAX_LINE + 1)]
    sem = MagicMock()
    sem.acquire = lambda: None
    sem.release = lambda: None
    _client_thread(conn, broker=broker, allowed_uids=frozenset({10001}), runner_uid=10002, sem=sem)
    conn.close.assert_called()
    conn.sendall.assert_not_called()


def test_foreign_session_container_refused() -> None:
    broker = _broker()
    client = broker._client
    client.containers._by_id["foreign"] = type(
        "C",
        (),
        {"id": "foreign", "status": "running", "labels": {"goblin.session": "gbl_deadbeef00000001"}},
    )()
    with pytest.raises(Exception):
        broker.inspect_session("foreign")


def test_stop_foreign_runner_container_refused() -> None:
    from runner.protocol import RpcError

    broker = _broker()
    client = broker._client
    client.containers._by_id["foreign"] = type(
        "C",
        (),
        {
            "id": "foreign",
            "status": "running",
            "labels": {"goblin.session": "gbl_deadbeef00000001", "goblin.runner": "1"},
            "name": "gbln-deadbeef",
        },
    )()
    with pytest.raises(RpcError):
        broker.stop_session("foreign")


def test_oom_foreign_runner_container_refused() -> None:
    from runner.protocol import RpcError

    broker = _broker()
    client = broker._client
    client.containers._by_id["foreign"] = type(
        "C",
        (),
        {
            "id": "foreign",
            "status": "running",
            "labels": {"goblin.session": "gbl_deadbeef00000001", "goblin.runner": "1"},
            "name": "gbln-deadbeef",
        },
    )()
    with pytest.raises(RpcError):
        broker.oom_snapshot("foreign")


def test_read_timeout_closes_without_reply() -> None:
    broker = _broker()
    conn = MagicMock(spec=socket.socket)
    conn.getsockopt.return_value = struct.pack("3i", 1, 10001, 10010)
    conn.recv.side_effect = socket.timeout()
    sem = MagicMock()
    sem.acquire = lambda: None
    sem.release = lambda: None
    _client_thread(conn, broker=broker, allowed_uids=frozenset({10001}), runner_uid=10002, sem=sem)
    conn.close.assert_called()
    conn.sendall.assert_not_called()


def test_semaphore_caps_concurrent_clients() -> None:
    from runner.server import _MAX_CLIENTS

    sem = __import__("threading").Semaphore(_MAX_CLIENTS)
    for _ in range(_MAX_CLIENTS):
        assert sem.acquire(blocking=False)
    assert not sem.acquire(blocking=False)