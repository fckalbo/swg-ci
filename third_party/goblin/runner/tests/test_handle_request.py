from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from runner.broker import handle_request
from runner.protocol import RpcError
from runner.tests.test_broker import _broker


@pytest.mark.parametrize("verb", ["exec", "exec_run"])
def test_handle_request_refuses_exec_verbs(verb: str) -> None:
    with pytest.raises(RpcError) as exc:
        handle_request(_broker(), {"verb": verb, "container_id": "abc"})
    assert exc.value.code == "forbidden"


def test_proxy_exec_container_id_not_overridable() -> None:
    with pytest.raises(RpcError) as exc:
        handle_request(_broker(), {"verb": "proxy_exec", "op": "validate", "container_id": "x"})
    assert exc.value.code == "forbidden"