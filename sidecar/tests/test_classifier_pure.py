"""Pure helpers in classifier.py: URL parsing, wildcards, verdicts, hashes."""

from __future__ import annotations

import json

import pytest
from starlette.responses import JSONResponse

from sidecar.app import classifier
from sidecar.app import config as config_mod


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://Example.COM:8443/path", "example.com"),
        ("http://localhost", "localhost"),
        ("not-a-url", ""),
        ("", ""),
    ],
)
def test_extract_hostname(url: str, expected: str) -> None:
    """Verify extract hostname."""
    assert classifier.extract_hostname(url) == expected


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://a.com/x?y=1", "https://a.com/x"),
        ("https://a.com/x?t=secret&y=1", "https://a.com/x"),
        ("", ""),
        ("noquery", "noquery"),
    ],
)
def test_sanitize_url_for_logging(url: str, expected: str) -> None:
    """Verify sanitize url for logging."""
    assert classifier.sanitize_url_for_logging(url) == expected


@pytest.mark.parametrize(
    "hostname,expected",
    [
        (
            "a.b.c.d.example.com",
            ["b.c.d.example.com", "c.d.example.com", "d.example.com", "example.com"],
        ),
        ("example.com", []),
        ("a.example.com", ["example.com"]),
        ("", []),
    ],
)
def test_wildcard_parent_domains(hostname: str, expected: list[str]) -> None:
    """Verify wildcard parent domains."""
    assert classifier.wildcard_parent_domains(hostname) == expected


@pytest.mark.parametrize(
    "pattern,expected",
    [
        ("*.google.com", "google.com"),
        ("plain.com", "plain.com"),
    ],
)
def test_wildcard_base_from_pattern(pattern: str, expected: str) -> None:
    """Verify wildcard base from pattern."""
    assert classifier.wildcard_base_from_pattern(pattern) == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("  https://x  ", "https://x"),
        ("", ""),
    ],
)
def test_normalize_threat_feed_url(raw: str, expected: str) -> None:
    """Verify normalize threat feed url."""
    assert classifier.normalize_threat_feed_url(raw) == expected


def test_threat_feed_hash_stable() -> None:
    """Verify threat feed hash stable."""
    h = classifier.threat_feed_hash("https://evil.test")
    assert len(h) == 64
    assert h == classifier.threat_feed_hash("https://evil.test")


@pytest.mark.parametrize(
    "domain,wildcard,expected",
    [
        ("sub.google.com", "*.google.com", True),
        ("google.com", "*.google.com", True),
        ("notgoogle.com", "*.google.com", False),
        ("x.com", "x.com", True),
        ("y.com", "x.com", False),
    ],
)
def test_matches_wildcard(domain: str, wildcard: str, expected: bool) -> None:
    """Verify matches wildcard."""
    assert classifier.matches_wildcard(domain, wildcard) is expected


@pytest.mark.parametrize(
    "score,verdict",
    [
        (-0.01, "allow"),
        (0.0, "allow"),
        (0.39, "allow"),
        (0.4, "allow"),
        (0.69, "allow"),
        (0.7, "allow"),
        (0.989, "allow"),
        (0.995, "rbi"),
        (0.999, "block"),
        (1.0, "block"),
        (2.0, "block"),
    ],
)
def test_get_verdict(score: float, verdict: str) -> None:
    """Verify get verdict."""
    assert classifier.get_verdict(score) == verdict


def test_redis_circuit_open_response_shape(monkeypatch) -> None:
    """Redis circuit open: allow when the web channel fails open, block when it fails closed (default)."""
    monkeypatch.setattr(classifier.config, "FAIL_OPEN_DEGRADED", True)
    r = classifier._redis_circuit_open_response()
    assert isinstance(r, JSONResponse)
    body = json.loads(bytes(r.body).decode())
    assert body["verdict"] == "allow"
    assert body["reason"] == "redis_open"

    monkeypatch.setattr(classifier.config, "FAIL_OPEN_DEGRADED", False)
    closed = json.loads(bytes(classifier._redis_circuit_open_response().body).decode())
    assert closed["verdict"] == "block" and closed["reason"] == "redis_open"
    assert r.headers["x-swg-degraded"] == "redis_open"


def test_rbi_public_origin() -> None:
    """Goblin hop has no legacy public origin fallback."""
    assert classifier._rbi_public_origin() == ""


def test_set_http_client_roundtrip() -> None:
    """Verify set http client roundtrip."""
    class C:
        pass

    c = C()
    classifier.set_http_client(c)
    assert classifier.http_client is c
