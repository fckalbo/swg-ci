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


# --- LABA-09: company sign-in fails in plain words, within seconds --------------------------------
# Lab A S43 / S48: Keycloak stopped mid sign-in gave a bare "502 Bad Gateway nginx/1.27.5", and a
# domain controller that does not answer gave a bare "504 Gateway Time-out" after nginx's default
# 60 s. The realm proxy must answer 502/503/504 with the console's own plain-words page, quickly,
# and never with nginx's page (version string) or an internal host name.

SIGNIN_PAGE = "/sign-in-unavailable.html"
SIGNIN_PAGE_FILE = UI / "public" / "sign-in-unavailable.html"
SIGNIN_PAGE_SCRIPT = UI / "public" / "sign-in-unavailable.js"
SIGNIN_TITLES = {
    "en": "Company sign-in is not answering",
    "fr": "La connexion d’entreprise ne répond pas",
    "ar": "تسجيل الدخول للشركة لا يستجيب",
}
SIGNIN_LOCAL_ACCOUNT = {
    "en": "local appliance account",
    "fr": "compte local de l’appliance",
    "ar": "حساب الجهاز المحلي",
}


def _seconds(directive: str) -> float:
    value = directive.rstrip(";").split()[-1]
    m = re.fullmatch(r"(\d+)(ms|s|m)?", value)
    assert m, directive
    n = float(m.group(1))
    return {"ms": n / 1000, "s": n, None: n, "m": n * 60}[m.group(2)]


def test_realm_proxy_answers_errors_with_the_plain_words_page() -> None:
    blocks = _blocks((UI / "nginx.https.conf.template").read_text(encoding="utf-8"))
    realm = _directives(blocks["^~ /realms/ai-swg/"])
    # A URI (not a named location): nginx turns a POST into a GET for the page, so a sign-in form
    # POST to a stopped Keycloak gets the page, not 405.
    assert f"error_page 502 503 504 {SIGNIN_PAGE};" in realm, realm
    # Keycloak's own 503 while it starts gets the page too; its 4xx and 500 pages pass unchanged
    # (only codes with an error_page are intercepted).
    assert "proxy_intercept_errors on;" in realm, realm
    page = _directives(blocks[f"= {SIGNIN_PAGE}"])
    assert "internal;" in page, page
    assert not any(d.startswith("proxy_pass") for d in page), page


def test_realm_proxy_timeouts_answer_in_seconds() -> None:
    """nginx's defaults (60 s) left an AD user staring at a spinner, then a bare 504 (S48)."""
    realm = _directives(_blocks((UI / "nginx.https.conf.template").read_text(encoding="utf-8"))["^~ /realms/ai-swg/"])
    got = {d.split()[0]: _seconds(d) for d in realm if d.split()[0].startswith("proxy_") and d.split()[0].endswith("_timeout")}
    assert 0 < got.get("proxy_connect_timeout", 60) <= 5, got
    # Keycloak waits at most 5 s to connect and 10 s to read from the directory (LDAP provider
    # settings, admin_keycloak_ldap.py); nginx gives it a little more, never nginx's 60 s.
    assert 10 < got.get("proxy_read_timeout", 60) <= 20, got
    assert 10 < got.get("proxy_send_timeout", 60) <= 20, got


def test_sign_in_unavailable_page_words() -> None:
    text = SIGNIN_PAGE_FILE.read_text(encoding="utf-8")
    for lang, title in SIGNIN_TITLES.items():
        assert title in text, lang
        assert SIGNIN_LOCAL_ACCOUNT[lang] in text, lang
    assert 'href="/login"' in text
    assert 'dir="rtl"' in text and 'lang="ar"' in text
    low = text.lower()
    # No stack details and no internal host names on a page any browser can reach.
    for leak in ("nginx", "keycloak", "ldap://", "ldaps://", "sidecar", "502", "504", "gateway", ":8080", "dc01"):
        assert leak not in low, leak
    # CSP is script-src 'self': no inline script or handler, only the page's own file.
    assert "<script>" not in low and "onclick" not in low and "onload" not in low
    assert '<script src="/sign-in-unavailable.js"' in text
    js = SIGNIN_PAGE_SCRIPT.read_text(encoding="utf-8")
    assert "swg-ui-locale" in js  # the console's own language choice (src/i18n/index.js STORAGE_KEY)


_SLOW_UPSTREAM = "http://127.0.0.1:18091"  # accepts, never answers (busybox nc)
_DOWN_UPSTREAM = "http://127.0.0.1:18092"  # nothing listens: refused, as a stopped container


def _run_realm_probes(work: Path, upstream: str, probes: dict[str, list[str]], *, slow: bool) -> dict[str, str]:
    """Like ``_run_probes`` with the Keycloak upstream pointed at ``upstream``; timings in the line."""
    _docker_ready()
    name = "nginx.https.conf.template"
    args = _render(name, work)
    conf = work / "conf" / "default.conf"
    text = conf.read_text(encoding="utf-8")
    for real, stub in _UPSTREAMS.items():
        text = text.replace(real, upstream if real == "http://keycloak:8080" else stub)
    conf.write_text(text, encoding="utf-8")
    (work / "conf" / "stub.conf").write_text(_STUB_CONF, encoding="utf-8")
    html = work / "html"
    html.mkdir()
    for page in (SIGNIN_PAGE_FILE, SIGNIN_PAGE_SCRIPT):
        if page.exists():  # absent before LABA-09: the probes then show what nginx answered
            shutil.copyfile(page, html / page.name)
    (html / "index.html").write_text("<!doctype html><title>console</title>\n", encoding="utf-8")
    pdir = work / "probes"
    pdir.mkdir()
    head = _PROBE_HEAD
    if slow:
        head = "( sleep 120 | nc -l -s 127.0.0.1 -p 18091 ) >/dev/null 2>&1 &\n" + head
    lines = []
    for key, argv in probes.items():
        opts, path = " ".join(_shell_quote(a) for a in argv[:-1]), _shell_quote(argv[-1])
        lines.append(
            f"{{ printf '%s|' {_shell_quote(key)}; curl -sk -m 40 -o /tmp/b -w '%{{http_code}} %{{time_total}} ' "
            f"{opts} \"$BASE\"{path}; tr -d '\\r\\n' </tmp/b; echo; }} >>/tmp/out\n"
        )
    (pdir / "probes.sh").write_text(head + "".join(lines) + _PROBE_TAIL, encoding="utf-8")
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--pull", "never", *args,
            "-v", f"{html}:/usr/share/nginx/html:ro",
            "-v", f"{pdir}:/probes:ro", "-e", "BASE=https://127.0.0.1:8443", NGINX_IMAGE, "sh", "/probes/probes.sh",
        ],
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = proc.stdout.split("PROBES\n", 1)[-1]
    got = dict(line.split("|", 1) for line in out.splitlines() if "|" in line)
    assert set(got) == set(probes), (set(probes) - set(got), proc.stdout[-2000:])
    return got


_REALM_PROBES = {
    "auth_get": ["-H", _HTML, "/realms/ai-swg/protocol/openid-connect/auth?client_id=admin-ui&response_type=code"],
    "login_post": ["-X", "POST", "-H", _HTML, "-d", "username=u&password=p",
                   "/realms/ai-swg/login-actions/authenticate?session_code=a&execution=b&client_id=admin-ui&tab_id=c"],
    "discovery": ["/realms/ai-swg/.well-known/openid-configuration"],
}


def _assert_plain_page(key: str, line: str, status: str) -> float:
    code, took, body = line.split(" ", 2)
    assert code == status, (key, line[:300])
    assert SIGNIN_TITLES["en"] in body, (key, body[:300])
    assert "nginx" not in body.lower(), (key, body[:300])
    return float(took)


def test_keycloak_stopped_gives_the_plain_words_page(tmp_path: Path) -> None:
    """S43: a sign-in already inside Keycloak when it stops (GET and the login form POST)."""
    got = _run_realm_probes(tmp_path, _DOWN_UPSTREAM, _REALM_PROBES, slow=False)
    for key, line in got.items():
        took = _assert_plain_page(key, line, "502")
        assert took < 5, (key, line[:80])


def test_keycloak_not_answering_gives_the_plain_words_page_in_seconds(tmp_path: Path) -> None:
    """S48: Keycloak waits on a domain controller that does not answer; nginx gives up first."""
    got = _run_realm_probes(tmp_path, _SLOW_UPSTREAM, {"login_post": _REALM_PROBES["login_post"]}, slow=True)
    took = _assert_plain_page("login_post", got["login_post"], "504")
    assert took <= 21, got["login_post"][:80]


# --- LABA-09 round 2 (review P4): the page's script is not cached for days -------------------------
# The page itself is no-store; its language script went through the static files' rule
# (expires 7d, "public, immutable"), so a fixed or changed script could reach browsers a week late.

SIGNIN_SCRIPT = "/sign-in-unavailable.js"


def test_sign_in_page_script_has_its_own_no_store_location() -> None:
    blocks = _blocks((UI / "nginx.https.conf.template").read_text(encoding="utf-8"))
    assert f"= {SIGNIN_SCRIPT}" in blocks, sorted(blocks)
    got = _directives(blocks[f"= {SIGNIN_SCRIPT}"])
    assert 'add_header Cache-Control "no-store" always;' in got, got
    assert not any(d.startswith("expires") for d in got), got
    # add_header in a location drops the server's: the security headers and CSP come back here.
    assert "include /etc/nginx/conf.d/security-headers.inc;" in got, got
    assert "include /etc/nginx/conf.d/security-csp-default.inc;" in got, got
    # A public file (the page's <script src>), not internal, and nothing proxied.
    assert "internal;" not in got and not any(d.startswith("proxy_pass") for d in got), got


def test_sign_in_page_script_answers_no_store(tmp_path: Path) -> None:
    probes = {"script_head": ["-I", SIGNIN_SCRIPT], "script_get": [SIGNIN_SCRIPT]}
    got = _run_realm_probes(tmp_path, _DOWN_UPSTREAM, probes, slow=False)
    code, _took, headers = got["script_head"].split(" ", 2)
    assert code == "200", got["script_head"][:300]
    low = headers.lower()  # curl -I: the header lines, joined
    assert "cache-control: no-store" in low, headers[:600]
    assert "immutable" not in low and "expires:" not in low and "cache-control: max-age" not in low, headers[:600]
    assert "x-content-type-options: nosniff" in low and "content-security-policy:" in low, headers[:600]
    code, _took, body = got["script_get"].split(" ", 2)
    assert code == "200" and "swg-ui-locale" in body, got["script_get"][:300]

