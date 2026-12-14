from __future__ import annotations

import socket
import struct
from unittest.mock import MagicMock

from runner.server import _SO_PEERCRED, _client_thread
from runner.tests.test_broker import _broker


def test_server_rejects_wrong_peer_uid() -> None:
    broker = _broker()
    conn = MagicMock(spec=socket.socket)
    conn.getsockopt.return_value = struct.pack("3i", 1, 99999, 10010)
    sem = MagicMock()
    sem.acquire = lambda: None
    sem.release = lambda: None
    _client_thread(conn, broker=broker, allowed_uids=frozenset({10001}), runner_uid=10002, sem=sem)
    sent = b"".join(call.args[0] for call in conn.sendall.call_args_list)
    assert b"forbidden" in sent