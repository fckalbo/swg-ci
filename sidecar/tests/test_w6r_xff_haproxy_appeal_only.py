"""W6R-XFF (review item 3): HAProxy's X-Forwarded-For is believed only where HAProxy really sends it.

Founder ruling 2026-12-20 (ledger L3141) restores the W3-R1 r4 rule (ledger L990): a forwarded
address is believed only from the known proxy peer of each listener. HAProxy ``fe_sidecar_tls``
(data ``:8443``) overwrites ``X-Forwarded-For`` with its TCP source and sends ``path_beg /appeal``
to classify ``:8000`` (pf15-B), every other path to the full-pilot listener
(``SIDECAR_PILOT_TLS_PORT``). Since d234d687 the sidecar believed HAProxy on every port but the
enrolment one, for any path. Now: any path on the TLS pilot port, elsewhere only the paths the
HAProxy ACL sends there (``http_client_ip.HAPROXY_CLASSIFY_PATH_PREFIXES``), else the TCP peer.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from sidecar.app import config as config_mod
from sidecar.app import http_client_ip
from sidecar.app.http_client_ip import client_ip_for_rate_limit

ROOT = Path(__file__).resolve().parents[2]
HAPROXY_CONFIGS = ("config/haproxy.cfg", "config/haproxy/haproxy-standard.cfg")

HAPROXY_PEER = "172.18.0.7"  # HAProxy fe_sidecar_tls (data :8443)
ENVOY_PEER = "172.18.0.5"  # Envoy http_listener (data :80) -> sidecar :8000
STRANGER = "10.0.0.66"  # anything else that can reach a sidecar port
REQUESTER = "10.0.0.8"  # the browser address HAProxy wrote (right-most entry)
SPOOF = {"X-Forwarded-For": f"6.6.6.6, {REQUESTER}", "x-envoy-external-address": "6.6.6.7"}
CLASSIFY_PORT = 8000
ENROL_PORT = 8001
PILOT_TLS_PORT = 8002


@pytest.fixture(autouse=True)
def _trust(monkeypatch: pytest.MonkeyPatch) -> None:
    """The shipped layouts: Envoy fronts the main listener, HAProxy the data TLS hop."""
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", ENVOY_PEER)
    monkeypatch.setattr(config_mod, "TRUSTED_TLS_PROXY_IPS", HAPROXY_PEER, raising=False)
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", ENROL_PORT)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", PILOT_TLS_PORT)


def _request(
    port: int | None,
    peer: str,
    path: str,
    *,
    raw_path: bytes | None = None,
    query: bytes = b"",
    headers: dict[str, str] | None = None,
) -> Request:
    """An ASGI scope as uvicorn builds it: ``raw_path`` is the undecoded path, no query string."""
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "raw_path": path.encode("ascii") if raw_path is None else raw_path,
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers if headers is not None else SPOOF).items()],
        "client": (peer, 40000),
        "scheme": "http",
        "query_string": query,
        "root_path": "",
    }
    if port is not None:
        scope["server"] = ("172.18.0.10", port)
    return Request(scope)


# ---------- the TLS pilot port: HAProxy is that listener's proxy, any path ----------


@pytest.mark.parametrize("path", ["/pilot/status", "/pilot/heartbeat", "/appeal", "/classify", "/", "/health"])
def test_haproxy_is_believed_for_any_path_on_the_tls_pilot_port(path: str) -> None:
    assert client_ip_for_rate_limit(_request(PILOT_TLS_PORT, HAPROXY_PEER, path)) == REQUESTER


# ---------- classify :8000: only what `acl is_appeal path_beg /appeal` sends there ----------


@pytest.mark.parametrize(
    "path",
    [
        "/appeal",
        "/appeal/",
        "/appeal/rbi/sessions",
        "/appeal/rbi/launch/AbC_-123",
        "/appeal/rbi/launch/AbC_-123/status",
        # path_beg is a plain string prefix, not a path segment: HAProxy sends these to :8000 too
        # (and wrote their X-Forwarded-For), so they are mirrored as they are.
        "/appeals",
        "/appealx",
    ],
)
def test_haproxy_is_believed_on_classify_for_the_paths_its_acl_sends_there(path: str) -> None:
    assert client_ip_for_rate_limit(_request(CLASSIFY_PORT, HAPROXY_PEER, path)) == REQUESTER


def test_haproxy_appeal_with_a_query_string_is_believed_on_classify() -> None:
    """HAProxy's ``path`` stops at ``?``; ASGI keeps the query in ``query_string``."""
    req = _request(CLASSIFY_PORT, HAPROXY_PEER, "/appeal", query=b"lang=fr&next=/classify")
    assert client_ip_for_rate_limit(req) == REQUESTER


@pytest.mark.parametrize("port", [CLASSIFY_PORT, 9000, None])
@pytest.mark.parametrize(
    ("path", "raw_path", "query"),
    [
        ("/classify", None, b""),
        ("/classify/fast", None, b""),
        ("/", None, b""),
        ("/health", None, b""),
        ("/pilot/status", None, b""),
        ("/admin/audit", None, b""),
        ("/dlp/tap/enqueue", None, b""),
        # path_beg is case-sensitive and anchored at the first byte of the path.
        ("/Appeal", None, b""),
        ("/APPEAL/rbi/sessions", None, b""),
        ("/appea", None, b""),
        ("//appeal", None, b""),
        ("/x/appeal", None, b""),
        # HAProxy matches the raw path: an escaped prefix goes to :8002, never to :8000.
        ("/appeal", b"/%61ppeal", b""),
        ("/appeal/rbi/sessions", b"/appe%61l/rbi/sessions", b""),
        # A query string is not part of the path.
        ("/", None, b"next=/appeal"),
        ("/classify", None, b"/appeal"),
    ],
)
def test_haproxy_is_not_believed_off_its_acl_on_any_other_port(
    port: int | None, path: str, raw_path: bytes | None, query: bytes
) -> None:
    req = _request(port, HAPROXY_PEER, path, raw_path=raw_path, query=query)
    assert client_ip_for_rate_limit(req) == HAPROXY_PEER


# ---------- a spoofed header from anyone else is ignored on every port ----------


@pytest.mark.parametrize("port", [CLASSIFY_PORT, ENROL_PORT, PILOT_TLS_PORT, 80, 9000, None])
@pytest.mark.parametrize("path", ["/appeal", "/appeal/rbi/sessions", "/classify", "/pilot/status", "/"])
def test_spoofed_forwarded_address_from_a_stranger_is_ignored_on_every_port(port: int | None, path: str) -> None:
    assert client_ip_for_rate_limit(_request(port, STRANGER, path)) == STRANGER


@pytest.mark.parametrize("path", ["/appeal", "/classify", "/pilot/status"])
def test_nobody_is_believed_on_the_enrolment_listener(path: str) -> None:
    for peer in (HAPROXY_PEER, ENVOY_PEER):
        assert client_ip_for_rate_limit(_request(ENROL_PORT, peer, path)) == peer


def test_envoy_is_still_not_the_tls_pilot_ports_proxy() -> None:
    assert client_ip_for_rate_limit(_request(PILOT_TLS_PORT, ENVOY_PEER, "/appeal")) == ENVOY_PEER


# ---------- the scope a real ASGI server builds (TestClient fills raw_path as uvicorn does) ----------


async def _echo_client_ip(scope, receive, send) -> None:
    ip = client_ip_for_rate_limit(Request(scope, receive))
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": ip.encode()})


def test_through_an_asgi_server_scope_haproxy_counts_only_on_its_acl_paths() -> None:
    xff = {"X-Forwarded-For": f"6.6.6.6, {REQUESTER}"}
    classify = TestClient(_echo_client_ip, base_url=f"http://testserver:{CLASSIFY_PORT}", client=(HAPROXY_PEER, 5000))
    assert classify.get("/appeal/rbi/launch/x/status?k=v", headers=xff).text == REQUESTER
    assert classify.get("/classify", headers=xff).text == HAPROXY_PEER
    assert classify.get("/?next=/appeal", headers=xff).text == HAPROXY_PEER
    assert classify.get("/%61ppeal", headers=xff).text == HAPROXY_PEER
    pilot = TestClient(_echo_client_ip, base_url=f"https://testserver:{PILOT_TLS_PORT}", client=(HAPROXY_PEER, 5000))
    assert pilot.get("/pilot/status", headers=xff).text == REQUESTER
    assert pilot.get("/classify", headers=xff).text == REQUESTER


# ---------- a server that gives no raw_path (W6F-P4): the decoded path decides ----------
# ASGI makes raw_path optional (absent or None). By design _haproxy_sends_path_to_classify then reads the decoded
# path: the same prefix rule, so only the /appeal* paths count on classify :8000. What it cannot tell apart is an
# escaped spelling (/%61ppeal decodes to /appeal); HAProxy reaches :8000 only through its raw-path ACL
# (test_classify_path_constant_mirrors_the_haproxy_acl) and uvicorn always sets raw_path, so that needs no case.


def _without_raw_path(req: Request, how: str) -> Request:
    if how == "absent":
        del req.scope["raw_path"]
    else:
        req.scope["raw_path"] = None
    return req


@pytest.mark.parametrize("how", ["absent", "none"])
@pytest.mark.parametrize("path", ["/appeal", "/appeal/rbi/sessions", "/appeals"])
def test_without_raw_path_haproxy_is_believed_on_classify_for_its_acl_paths(how: str, path: str) -> None:
    req = _without_raw_path(_request(CLASSIFY_PORT, HAPROXY_PEER, path), how)
    assert req.scope.get("raw_path") is None
    assert client_ip_for_rate_limit(req) == REQUESTER


@pytest.mark.parametrize("how", ["absent", "none"])
@pytest.mark.parametrize("port", [CLASSIFY_PORT, 9000, None])
@pytest.mark.parametrize("path", ["/classify", "/", "/pilot/status", "/Appeal", "/appea", "//appeal", "/x/appeal"])
def test_without_raw_path_haproxy_is_not_believed_off_its_acl(how: str, port: int | None, path: str) -> None:
    req = _without_raw_path(_request(port, HAPROXY_PEER, path), how)
    assert client_ip_for_rate_limit(req) == HAPROXY_PEER


@pytest.mark.parametrize("how", ["absent", "none"])
def test_without_raw_path_the_other_listeners_are_unchanged(how: str) -> None:
    for port, peer, path, want in (
        (PILOT_TLS_PORT, HAPROXY_PEER, "/pilot/status", REQUESTER),  # the full-pilot port: any path
        (ENROL_PORT, HAPROXY_PEER, "/appeal", HAPROXY_PEER),  # the enrolment listener trusts nobody
        (CLASSIFY_PORT, STRANGER, "/appeal", STRANGER),  # a stranger's header is never read
    ):
        assert client_ip_for_rate_limit(_without_raw_path(_request(port, peer, path), how)) == want, (port, peer, path)


# ---------- the constant and the HAProxy ACL cannot drift apart ----------


def _sections(text: str) -> dict[str, list[list[str]]]:
    """``"frontend fe_x"`` / ``"backend be_y"`` -> its directive lines as tokens (comments dropped)."""
    out: dict[str, list[list[str]]] = {}
    current: str | None = None
    for line in text.splitlines():
        tokens = line.split("#", 1)[0].split()
        if not tokens:
            continue
        if not line[0].isspace():
            current = " ".join(tokens[:2])
            out[current] = []
        elif current is not None:
            out[current].append(tokens)
    return out


# http-request actions that change the path the sidecar sees from the one the ACL matched.
REWRITE_ACTIONS = frozenset(
    {"set-path", "replace-path", "set-pathq", "replace-pathq", "set-uri", "replace-uri", "normalize-uri"}
)


def _sidecar_ports(backend: list[list[str]]) -> set[int]:
    ports: set[int] = set()
    for tokens in backend:
        if tokens[0] == "server" and len(tokens) > 2 and tokens[2].startswith("sidecar"):
            ports.add(int(tokens[2].rsplit(":", 1)[1]))
    return ports


@pytest.mark.parametrize("cfg", HAPROXY_CONFIGS)
def test_classify_path_constant_mirrors_the_haproxy_acl(cfg: str) -> None:
    sections = _sections((ROOT / cfg).read_text(encoding="utf-8"))
    backends = {name.split()[1]: lines for name, lines in sections.items() if name.startswith("backend ")}
    classify = {name for name, lines in backends.items() if CLASSIFY_PORT in _sidecar_ports(lines)}
    assert classify, (cfg, "no HAProxy backend reaches classify :8000")
    assert "frontend fe_sidecar_tls" in sections, cfg
    acl_values: list[str] = []
    for name, lines in sections.items():
        if name.startswith("listen "):
            # A listen section forwards every path it gets: none may reach classify :8000.
            assert CLASSIFY_PORT not in _sidecar_ports(lines), (cfg, name)
        if not name.startswith(("frontend ", "listen ", "defaults")):
            continue
        acls: dict[str, list[list[str]]] = {}
        for tokens in lines:
            if tokens[0] == "acl":
                acls.setdefault(tokens[1], []).append(tokens[2:])
            if tokens[0] == "default_backend":
                assert tokens[1] not in classify, (cfg, name, "every path would reach classify :8000")
            if tokens[0] == "use_backend":
                assert tokens[1] in backends, (cfg, name, tokens)  # no dynamic backend names
                if tokens[1] not in classify:
                    continue
                # One named ACL, nothing else: anything richer must be mirrored by hand first.
                assert len(tokens) == 4 and tokens[2] == "if", (cfg, name, tokens)
                criteria = acls.get(tokens[3])
                assert criteria, (cfg, name, f"ACL {tokens[3]} is not declared before its use_backend")
                for crit in criteria:
                    assert crit[0] == "path_beg", (cfg, name, crit)  # raw path prefix, case-sensitive
                    assert crit[1:] and not any(v.startswith("-") for v in crit[1:]), (cfg, name, crit)
                    acl_values.extend(crit[1:])
        # The sidecar sees the path HAProxy matched: no rewrite on that hop.
        if name == "frontend fe_sidecar_tls":
            rewrites = [t for t in lines if t[0] == "http-request" and t[1] in REWRITE_ACTIONS]
            assert not rewrites, (cfg, rewrites)
    for backend in classify:
        rewrites = [t for t in backends[backend] if t[0] == "http-request" and t[1] in REWRITE_ACTIONS]
        assert not rewrites, (cfg, backend, rewrites)
    assert acl_values, (cfg, "no ACL routes to classify :8000")
    constant = getattr(http_client_ip, "HAPROXY_CLASSIFY_PATH_PREFIXES", None)
    assert constant is not None, "http_client_ip must name the paths HAProxy forwards to classify :8000"
    assert sorted(set(acl_values)) == sorted(set(constant)), (cfg, acl_values, constant)

