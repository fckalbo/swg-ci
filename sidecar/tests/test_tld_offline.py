"""D6: public-suffix lookups never reach the network."""

from __future__ import annotations

import socket

import pytest

from sidecar.app import tld


def test_extract_works_with_network_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_network(*_a, **_k):
        raise AssertionError("public-suffix lookup tried to use the network")

    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    ex = tld.extract("www.example.co.uk")
    assert (ex.domain, ex.suffix) == ("example", "co.uk")


def test_callers_use_the_offline_extractor() -> None:
    from sidecar.app import appeals
    from sidecar.app.edge_policy import suffix_compiler
    from sidecar.app.workers import learner

    for mod in (appeals, suffix_compiler, learner):
        assert mod.tldextract is tld, mod.__name__
