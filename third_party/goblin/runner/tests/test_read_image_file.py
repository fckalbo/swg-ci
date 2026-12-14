from __future__ import annotations

from pathlib import Path

import pytest

from runner.broker import DockerBroker
from runner.protocol import RpcError
from runner.registry import SessionRegistry
from runner.tests.test_broker import FakeClient, _broker

DIGEST = "sha256:415730ef9e3c35d850fdbbb95aa150cb9eda0b9c260c61d1974fb3af39cb71c3"
REF = f"ghcr.io/m1k1o/neko/firefox@{DIGEST}"


def test_read_image_file_refuses_non_catalog() -> None:
    broker = _broker()
    with pytest.raises(RpcError) as exc:
        broker.read_image_file("evil@sha256:" + "a" * 64, "/usr/lib/firefox/distribution/policies.json")
    assert exc.value.code == "unpinned_image"


def test_read_image_file_refuses_wrong_path() -> None:
    broker = _broker()
    with pytest.raises(RpcError) as exc:
        broker.read_image_file(REF, "/etc/shadow")
    assert exc.value.code == "forbidden"