"""F-061 / R5: Admin UI nginx gates on the management port.

- /grafana/ answers only behind ``auth_request`` to the sidecar session check
  (GET /api/auth/session-check); a 401 sends the browser to the Admin UI login.
- Keycloak is proxied for the ``ai-swg`` realm only; any other realm (``master``) is 404.

Static checks on the three nginx files, then ``nginx -t`` on each rendered file in the
pinned local nginx:1.27-alpine image (``--network none --pull never``).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "admin-ui"
NGINX_FILES = ("nginx.prod.conf", "nginx.https.conf.template", "nginx.oss.conf")
NGINX_IMAGE = "nginx:1.27-alpine"
CHECK_LOCATION = "/_amastan_session_check"
SESSION_CHECK_PATH = "/api/auth/session-check"
LOGIN_IF_HTML = 'if ($http_accept ~* "text/html") { return 302 /login; }'
# Keycloak locations refuse a raw path with ';', '..', a backslash or an encoded '.', '/', ';' or
# backslash (review P4-1: nginx forwards the raw URI, '..;' included). The query is not checked.
KEYCLOAK_ODD_PATH = r'if ($request_uri ~ "^[^?]*(;|\.\.|\x5c|%2[eEfF]|%3[bB]|%5[cC])") { return 404; }'


def _blocks(text: str) -> dict[str, str]:
    """``location`` header (``modifier path``) -> body, for one level of nesting."""
    out: dict[str, str] = {}
    for m in re.finditer(r"location\s+((?:[=~^*]+\s+)?\S+)\s*\{", text):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out[" ".join(m.group(1).split())] = text[m.end() : i - 1]
    return out


def _directives(body: str) -> list[str]:
    lines = (ln.split("#", 1)[0].strip() for ln in body.splitlines())
    return [" ".join(ln.split()) for ln in lines if ln]


@pytest.fixture(params=NGINX_FILES)
def conf(request) -> tuple[str, dict[str, str]]:
    return request.param, _blocks((UI / request.param).read_text(encoding="utf-8"))


def test_grafana_requires_session_check(conf) -> None:
    name, blocks = conf
    grafana = _directives(blocks["^~ /grafana/"])
    assert f"auth_request {CHECK_LOCATION};" in grafana, name
    # 401 from the check -> a browser navigation goes to sign-in, everything else gets 401
    # (fix round 2, review P2-1). 403 (signed in, not admin) is not mapped: no sign-in loop.
    assert "error_page 401 = @amastan_login;" in grafana, name
    assert not any(d.startswith("error_page 403") for d in grafana), name
    login = _directives(blocks["@amastan_login"])
    assert login == [LOGIN_IF_HTML, "return 401;"], name


def test_session_check_location_is_internal_and_bodyless(conf) -> None:
    name, blocks = conf
    body = _directives(blocks[f"= {CHECK_LOCATION}"])
    assert "internal;" in body, name
    proxy = [d for d in body if d.startswith("proxy_pass ")]
    assert len(proxy) == 1 and proxy[0].endswith(f"{SESSION_CHECK_PATH};"), (name, proxy)
    for want in (
        "proxy_method GET;",
        "proxy_pass_request_body off;",
        'proxy_set_header Content-Length "";',
        "proxy_set_header Cookie $http_cookie;",
    ):
        assert want in body, (name, want)
    assert any(d.startswith("proxy_read_timeout ") for d in body), name
    assert any(d.startswith("proxy_connect_timeout ") for d in body), name


def test_only_the_ai_swg_realm_is_proxied(conf) -> None:
    name, blocks = conf
    for header, body in blocks.items():
        if "/realms/" not in header:
            continue
        path = header.split()[-1]
        if path.startswith("/realms/ai-swg/"):
            continue
        # A catch-all for other realms may exist only to refuse them.
        assert _directives(body) == ["return 404;"], (name, header)
        assert "proxy_pass" not in body, (name, header)


def test_https_keeps_ai_swg_realm_and_login_theme() -> None:
    blocks = _blocks((UI / "nginx.https.conf.template").read_text(encoding="utf-8"))
    assert "^~ /realms/ai-swg/" in blocks
    assert any(d.startswith("proxy_pass $keycloak_upstream") for d in _directives(blocks["^~ /realms/ai-swg/"]))
    assert _directives(blocks["^~ /realms/"]) == ["return 404;"]
    for theme in ("^~ /resources/", "^~ /js/"):
        assert any(d.startswith("proxy_pass $keycloak_upstream") for d in _directives(blocks[theme])), theme


def test_keycloak_locations_refuse_odd_paths() -> None:
    blocks = _blocks((UI / "nginx.https.conf.template").read_text(encoding="utf-8"))
    kc = {h: b for h, b in blocks.items() if "proxy_pass $keycloak_upstream" in b}
    assert set(kc) == {"^~ /realms/ai-swg/", "^~ /resources/", "^~ /js/"}, set(kc)
    for header, body in kc.items():
        assert _directives(body)[0] == KEYCLOAK_ODD_PATH, header


# --- nginx -t on the rendered files --------------------------------------------------------


def _docker_ready() -> None:
    if not shutil.which("docker"):
        pytest.skip("docker CLI required for nginx -t")
    probe = subprocess.run(
        ["docker", "image", "inspect", NGINX_IMAGE], capture_output=True, text=True, timeout=30
    )
    # The image is pinned in the local store; a missing image is a failed check, not a skip.
    assert probe.returncode == 0, f"{NGINX_IMAGE} not in the local Docker store: {probe.stderr.strip()}"


def _write_certs(certs: Path) -> None:
    sys.path.insert(0, str(ROOT / "scripts" / "runtime"))
    from certmgmt.crypto import generate_ca_pem, issue_leaf_pem

    ca_pem, ca_key = generate_ca_pem("nginx gate test CA", key_size=2048)
    (certs / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (certs / "ca.key").write_text(ca_key, encoding="utf-8")
    leaf, key = issue_leaf_pem(
        "127.0.0.1", certs / "ca.crt", certs / "ca.key", ip_sans=["127.0.0.1"], validity_days=2
    )
    (certs / "admin-ui.crt").write_text(leaf, encoding="utf-8")
    (certs / "admin-ui.key").write_text(key, encoding="utf-8")


def _render(name: str, work: Path) -> list[str]:
    """Write the file as the container sees it; return the extra ``docker run`` args."""
    conf = work / "conf"
    conf.mkdir()
    text = (UI / name).read_text(encoding="utf-8")
    args = ["-v", f"{conf}:/etc/nginx/conf.d:ro"]
    if name == "nginx.https.conf.template":
        # docker-entrypoint.sh: envsubst '${ADMIN_UI_PUBLIC_HOST}' and '${ADMIN_UI_HSTS_MAX_AGE}'.
        text = text.replace("${ADMIN_UI_PUBLIC_HOST}", "192.0.2.11")
        headers = (UI / "nginx.https.security-headers.inc").read_text(encoding="utf-8")
        (conf / "security-headers.inc").write_text(
            headers.replace("${ADMIN_UI_HSTS_MAX_AGE}", "86400"), encoding="utf-8"
        )
        shutil.copyfile(UI / "nginx.https.security-csp-default.inc", conf / "security-csp-default.inc")
        certs = work / "certs"
        certs.mkdir()
        _write_certs(certs)
        args += ["-v", f"{certs}:/certs:ro"]
    if name == "nginx.oss.conf":
        # Literal upstream names are resolved at config load; --network none has no DNS.
        args += ["--add-host", "swg-sidecar:127.0.0.1", "--add-host", "grafana:127.0.0.1"]
    assert "${" not in text, f"{name}: unrendered template variable"
    (conf / "default.conf").write_text(text, encoding="utf-8")
    return args


@pytest.mark.parametrize("name", NGINX_FILES)
def test_nginx_t_accepts_rendered_file(name: str, tmp_path: Path) -> None:
    _docker_ready()
    args = _render(name, tmp_path)
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--pull", "never", *args,
            NGINX_IMAGE, "nginx", "-t", "-c", "/etc/nginx/nginx.conf",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "test is successful" in out, out


# --- behaviour: the rendered file against stub upstreams, all on the container loopback ---------

_STUB_CONF = r"""
server {
    listen 127.0.0.1:18000;
    location = /api/auth/session-check {
        if ($request_method != GET) { return 405; }
        if ($http_cookie ~ "swg_admin_session=good") { return 204; }
        if ($http_cookie ~ "swg_admin_session=auditor") { return 403; }
        return 401;
    }
}
server {
    listen 127.0.0.1:13000;
    location / { return 200 "grafana-ok\n"; }
}
server {
    listen 127.0.0.1:18080;
    location / { return 200 "keycloak-ok\n"; }
}
"""

_UPSTREAMS = {
    "http://sidecar-a:8000": "http://127.0.0.1:18000",
    "http://swg-sidecar:8000": "http://127.0.0.1:18000",
    "http://swg-grafana:3000": "http://127.0.0.1:13000",
    "http://grafana:3000": "http://127.0.0.1:13000",
    "http://keycloak:8080": "http://127.0.0.1:18080",
}

_HTML = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
_JSON = "Accept: application/json"

# name -> curl arguments (after the URL base). --path-as-is keeps dot segments for nginx to judge.
_GRAFANA_PROBES = {
    "anon_html": ["-H", _HTML, "/grafana/"],
    "anon_json": ["-H", _JSON, "/grafana/api/search"],
    "anon_noaccept": ["-H", "Accept:", "/grafana/api/search"],
    "anon_any": ["-H", "Accept: */*", "/grafana/api/search"],
    "bad_html": ["-H", _HTML, "-H", "Cookie: swg_admin_session=expired", "/grafana/"],
    "bad_json": ["-H", _JSON, "-H", "Cookie: swg_admin_session=expired", "/grafana/api/search"],
    "auditor_html": ["-H", _HTML, "-H", "Cookie: swg_admin_session=auditor", "/grafana/"],
    "auditor_json": ["-H", _JSON, "-H", "Cookie: swg_admin_session=auditor", "/grafana/api/search"],
    "good": ["-H", _HTML, "-H", "Cookie: swg_admin_session=good", "/grafana/api/dashboards/home"],
    "goodpost": ["-X", "POST", "-d", "{}", "-H", "Cookie: swg_admin_session=good", "/grafana/api/ds/query"],
    "ws": ["-H", "Connection: Upgrade", "-H", "Upgrade: websocket", "-H", "Sec-WebSocket-Version: 13",
           "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "/grafana/api/live/ws"],
    "options": ["-X", "OPTIONS", "/grafana/api/search"],
    "enc_g": ["--path-as-is", "/%67rafana/api/search"],
    "double_slash": ["--path-as-is", "//grafana/api/search"],
    "dotdot": ["--path-as-is", "/x/../grafana/api/search"],
    "enc_dotdot": ["--path-as-is", "/x/%2e%2e/grafana/api/search"],
    "spoof_uri": ["-H", "X-Original-URI: /api/health", "/grafana/api/search"],
    "internal": ["/_amastan_session_check"],
}

_REDIRECT_OK = {"anon_html", "bad_html"}
_REFUSED_401 = {"anon_json", "anon_noaccept", "anon_any", "bad_json", "ws", "options", "enc_g",
                "double_slash", "dotdot", "enc_dotdot", "spoof_uri"}

# Keycloak paths the Admin UI SSO flow uses (oidc-client discovery, code flow, login theme), plus
# the odd forms that must stay off Keycloak.
_KEYCLOAK_OK = {
    "discovery": "/realms/ai-swg/.well-known/openid-configuration",
    "certs": "/realms/ai-swg/protocol/openid-connect/certs",
    "auth": "/realms/ai-swg/protocol/openid-connect/auth?client_id=admin-ui&redirect_uri=https%3A%2F%2F192.0.2.11%3A8443%2Fcallback&response_type=code&scope=openid&state=a%3Bb;c&code_challenge=x&code_challenge_method=S256",
    "token": "/realms/ai-swg/protocol/openid-connect/token",
    "userinfo": "/realms/ai-swg/protocol/openid-connect/userinfo",
    "logout": "/realms/ai-swg/protocol/openid-connect/logout?id_token_hint=x&post_logout_redirect_uri=https%3A%2F%2F192.0.2.11%3A8443%2F",
    "login_actions": "/realms/ai-swg/login-actions/authenticate?session_code=a&execution=b&client_id=admin-ui&tab_id=c",
    "required_action": "/realms/ai-swg/login-actions/required-action?execution=UPDATE_PASSWORD&client_id=admin-ui&tab_id=c",
    "theme_css": "/resources/s1a2b/login/keycloak.v2/css/styles.css",
    "theme_common": "/resources/s1a2b/common/keycloak/vendor/patternfly-v5/patternfly.min.css",
    "adapter": "/js/keycloak.js",
}
_KEYCLOAK_REFUSED = {
    "master": "/realms/master/.well-known/openid-configuration",
    "Master": "/realms/Master/.well-known/openid-configuration",
    "dotdot_semicolon": "/realms/ai-swg/..;/master/.well-known/openid-configuration",
    "dotdot_semicolon_x": "/realms/ai-swg/..;x/master/.well-known/openid-configuration",
    "semicolon": "/realms/ai-swg;x/protocol/openid-connect/certs",
    "enc_semicolon": "/realms/ai-swg/..%3B/master/.well-known/openid-configuration",
    "enc_slash": "/realms/ai-swg/..%2Fmaster/.well-known/openid-configuration",
    "enc_dots": "/realms/ai-swg/%2e%2e/master/.well-known/openid-configuration",
    "enc_dots_slash": "/realms/ai-swg%2F..%2Fmaster/.well-known/openid-configuration",
    "backslash": "/realms/ai-swg/..%5Cmaster/.well-known/openid-configuration",
    "resources_semicolon": "/resources/..;/realms/master/.well-known/openid-configuration",
    "resources_enc": "/resources/..%2Frealms/master/.well-known/openid-configuration",
    "resources_admin": "/resources/..;/admin/master/console/",
    "js_semicolon": "/js/..;/realms/master/.well-known/openid-configuration",
}

# nginx logs to stdout, so each probe writes "<name>|<status> <redirect-url> <body>" to a file first.
_PROBE_HEAD = """nginx
for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null -k "$BASE/" && break; sleep 0.3; done
"""
_PROBE_TAIL = "echo PROBES; cat /tmp/out\n"


def _shell_quote(arg: str) -> str:
    return "'" + arg.replace("'", "'\\''") + "'"


def _run_probes(name: str, work: Path, probes: dict[str, list[str]]) -> dict[str, str]:
    _docker_ready()
    args = _render(name, work)
    conf = work / "conf" / "default.conf"
    text = conf.read_text(encoding="utf-8")
    for real, stub in _UPSTREAMS.items():
        text = text.replace(real, stub)
    conf.write_text(text, encoding="utf-8")
    (work / "conf" / "stub.conf").write_text(_STUB_CONF, encoding="utf-8")
    pdir = work / "probes"
    pdir.mkdir()
    lines = []
    for key, argv in probes.items():
        opts, path = " ".join(_shell_quote(a) for a in argv[:-1]), _shell_quote(argv[-1])
        lines.append(
            f"{{ printf '%s|' {_shell_quote(key)}; curl -sk -o /tmp/b -w '%{{http_code}} %{{redirect_url}} ' "
            f"{opts} \"$BASE\"{path}; tr -d '\\r\\n' </tmp/b | head -c 60; echo; }} >>/tmp/out\n"
        )
    (pdir / "probes.sh").write_text(_PROBE_HEAD + "".join(lines) + _PROBE_TAIL, encoding="utf-8")
    base = "https://127.0.0.1:8443" if name == "nginx.https.conf.template" else "http://127.0.0.1:8080"
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--pull", "never", *args,
            "-v", f"{pdir}:/probes:ro", "-e", f"BASE={base}", NGINX_IMAGE, "sh", "/probes/probes.sh",
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = proc.stdout.split("PROBES\n", 1)[-1]
    got = dict(line.split("|", 1) for line in out.splitlines() if "|" in line)
    assert set(got) == set(probes), (name, set(probes) - set(got), proc.stdout[-2000:])
    return got


@pytest.mark.parametrize("name", NGINX_FILES)
def test_gate_behaviour_against_stub_upstreams(name: str, tmp_path: Path) -> None:
    probes = dict(_GRAFANA_PROBES)
    if name == "nginx.https.conf.template":
        probes.update({f"kc_ok_{k}": ["-H", _HTML, v] for k, v in _KEYCLOAK_OK.items()})
        probes.update({f"kc_no_{k}": ["--path-as-is", "-H", _HTML, v] for k, v in _KEYCLOAK_REFUSED.items()})
    else:
        probes["master"] = ["/realms/master/.well-known/openid-configuration"]
    got = _run_probes(name, tmp_path, probes)
    for key, line in got.items():
        status, redirect, *_ = line.split(" ", 2)
        if key.startswith(("kc_", "master")):
            continue
        assert "grafana-ok" not in line or key in ("good", "goodpost"), (name, key, line)
        if key in _REDIRECT_OK:
            assert status == "302" and redirect.endswith("/login"), (name, key, line)
        elif key in _REFUSED_401:
            assert status == "401" and not redirect, (name, key, line)
    # Signed in but not admin: 403 for both kinds of client, never a redirect (no sign-in loop).
    for key in ("auditor_html", "auditor_json"):
        assert got[key].startswith("403 "), (name, key, got[key])
    for key in ("good", "goodpost"):  # POST still checked with GET (proxy_method GET)
        assert got[key].startswith("200 ") and "grafana-ok" in got[key], (name, key, got[key])
    assert got["internal"].startswith("404 "), (name, got["internal"])
    if name == "nginx.https.conf.template":
        for k in _KEYCLOAK_OK:
            assert got[f"kc_ok_{k}"].startswith("200 ") and "keycloak-ok" in got[f"kc_ok_{k}"], (k, got[f"kc_ok_{k}"])
        for k in _KEYCLOAK_REFUSED:
            line = got[f"kc_no_{k}"]
            assert line.startswith("404 ") and "keycloak-ok" not in line, (k, line)
    else:
        # No Keycloak proxy on these files: /realms/* is never Keycloak.
        assert "keycloak-ok" not in got["master"], (name, got["master"])
