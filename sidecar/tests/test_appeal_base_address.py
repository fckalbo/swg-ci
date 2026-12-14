"""The appeal address of an appliance: what must agree, and the warning when it cannot work.

``APPEAL_BASE_URL`` decides the block page's form action, its CSP ``form-action``, the origin an
appeal may come from, the host the Wasm filter exempts (``appeal_bypass_host``) and the gateway
id of the licence page. A staff browser never sends a loopback address to its proxy, so on an
appliance the stack start gives the sidecars the data address
(scripts/appliance/stack-prepare/appeal-base.py; tests/scripts/test_appeal_base_url.py). Here:
the sidecar's own check, its agreement with that helper, and the pieces that follow the value.

The rule has two implementations (that helper and sidecar/app/appeal_base.py) and one table,
fixtures/appeal_base_cases.json, which both tests read.
"""

from __future__ import annotations

import html
import importlib.util
import json
import re
from pathlib import Path

import pytest

from sidecar.app import appeal_base, classifier_io, config, warn_proceed
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload
from sidecar.app.notifications import inbox
from sidecar.tests.test_ai_pack_wasm_payload import _helper, _modules, _wasm

ROOT = Path(__file__).resolve().parents[2]
TABLE = json.loads((Path(__file__).resolve().parent / "fixtures/appeal_base_cases.json").read_text(encoding="utf-8"))
CASES = TABLE["cases"]
DATA = TABLE["data"]         # TEST-NET-1: a data address that is nobody's
MGMT = TABLE["mgmt"]
BASE = f"http://{DATA}"
assert (DATA, MGMT) == ("192.0.2.10", "192.0.2.11")


def _stack_helper():
    spec = importlib.util.spec_from_file_location(
        "appeal_base_stack_helper", ROOT / "scripts/appliance/stack-prepare/appeal-base.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _appliance(monkeypatch, *, base, bypass=None, mode=True, data_ip=DATA, mgmt_ip=""):
    monkeypatch.setattr(config, "APPEAL_BASE_URL", base)
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", appeal_base.base_host(base) or "127.0.0.1" if bypass is None else bypass)
    monkeypatch.setattr(config, "SWG_APPLIANCE_MODE", mode)
    monkeypatch.setattr(config, "SWG_DATA_IP", data_ip)
    monkeypatch.setattr(config, "SWG_MGMT_IP", mgmt_ip)


def _addresses(case: dict) -> tuple[str, str]:
    return case.get("data", DATA), case.get("mgmt", MGMT)


def _printable(text: str) -> bool:
    return all(0x20 <= ord(c) < 0x7F for c in text)


# ---- the rule: one table for the stack start and the sidecar

@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_rule_gives_the_tables_verdict(case):
    data, mgmt = _addresses(case)
    want = "" if case["verdict"] == "usable" else case["verdict"]
    assert appeal_base.unusable(case["value"], data, mgmt) == want
    # ... and the stack start's helper gives the same one for the same value.
    assert _stack_helper().unusable(case["value"], data, mgmt) == want


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_sidecar_reports_every_value_that_is_not_usable_and_no_other(case):
    data, mgmt = _addresses(case)
    value = case["value"]
    exempt = appeal_base.base_host(value) or "127.0.0.1"
    why = appeal_base.problem(base_url=value, bypass_host=exempt, appliance=True, data_ip=data, mgmt_ip=mgmt)
    if case["verdict"] == "usable":
        assert why is None
    else:
        # One sentence that says what is wrong, never the value: no control character, no password.
        assert why and why == appeal_base._WHY[case["verdict"]]
        assert _printable(why) and "EVIL" not in why and "not-a-secret" not in why
    # Off an appliance (the developer layout) nothing is a problem.
    assert appeal_base.problem(base_url=value, bypass_host=exempt, appliance=False, data_ip=data, mgmt_ip=mgmt) is None


def test_every_reason_has_its_own_sentence():
    assert set(appeal_base._WHY) == set(appeal_base.REASONS)
    assert len(set(appeal_base._WHY.values())) == len(appeal_base.REASONS)
    said = {
        "empty": "is not set", "control": "control character", "scheme": "does not start with http:// or https://",
        "userinfo": "user name or a password", "host": "no host a browser accepts", "loopback": "loopback address",
        "management": "is the management address", "spelling": "a form a browser rewrites",
        "port": "not a number from 1 to 65535", "path": "has a path after the host", "query": "has a query",
        "fragment": "has a fragment", "ipv6": "is an IPv6 address",
    }  # fmt: skip
    assert set(said) == set(appeal_base.REASONS)
    for reason, words in said.items():
        assert words in appeal_base._WHY[reason], reason
        assert "APPEAL_BASE_URL" in appeal_base._WHY[reason] and _printable(appeal_base._WHY[reason])


# ---- the check

@pytest.mark.parametrize("base", [BASE, f"{BASE}:8080", "https://swg-gw.corp.example.com", "https://gw.example.com:8443"])
def test_a_reachable_appeal_address_is_no_problem(base):
    host = appeal_base.base_host(base)
    assert appeal_base.problem(base_url=base, bypass_host=host, appliance=True) is None


@pytest.mark.parametrize(
    "base",
    ["http://127.0.0.1", "http://127.0.0.1:8080", "http://localhost", "http://[::1]", "http://0.0.0.0",
     # The independent review's probes: short and numeric spellings a browser takes for loopback.
     "http://127.1", "http://127.0.1", "http://0", "http://2130706433", "http://0x7f.0.0.1"],
)  # fmt: skip
def test_a_loopback_appeal_address_is_a_problem_on_an_appliance_only(base):
    why = appeal_base.problem(base_url=base, bypass_host="127.0.0.1", appliance=True)
    assert why and "loopback" in why and "staff PC" in why
    # The developer single-profile layout: browser and proxy on one machine, loopback is right.
    assert appeal_base.problem(base_url=base, bypass_host="127.0.0.1", appliance=False) is None


def test_no_appeal_address_is_a_problem_on_an_appliance_only():
    why = appeal_base.problem(base_url="", bypass_host="127.0.0.1", appliance=True)
    assert why and "not set" in why
    assert appeal_base.problem(base_url="", bypass_host="127.0.0.1", appliance=False) is None


def test_a_filter_exemption_for_another_host_is_a_problem():
    why = appeal_base.problem(base_url=BASE, bypass_host="127.0.0.1", appliance=True)
    assert why and "127.0.0.1" in why and DATA in why and "refused" in why
    assert appeal_base.problem(base_url=BASE, bypass_host="", appliance=True)
    # An exemption host that is no host name is not repeated (the sentence goes to the log and the inbox).
    for junk in ("gw.example.com\nexport EVIL=1", "\x1b[31mgw", "a b"):
        why = appeal_base.problem(base_url=BASE, bypass_host=junk, appliance=True)
        assert why and "a value that is no host name" in why and _printable(why) and "EVIL" not in why


def test_the_management_address_a_path_and_an_odd_spelling_are_problems(monkeypatch):
    """What the stack start replaces, the sidecar reports: a layout that does not go through the
    stack start (the HA lab's plain compose) still says so, in the start log and the inbox."""
    _appliance(monkeypatch, base=f"http://{MGMT}", mgmt_ip=MGMT)
    assert "is the management address" in config.appeal_base_problem()
    _appliance(monkeypatch, base=f"http://{MGMT}", mgmt_ip="")          # not known as the management address
    assert config.appeal_base_problem() is None
    _appliance(monkeypatch, base=f"http://{DATA}", mgmt_ip=DATA)        # one address for both roles
    assert config.appeal_base_problem() is None
    _appliance(monkeypatch, base=f"{BASE}/path", mgmt_ip=MGMT)          # the review's probe
    assert "has a path after the host" in config.appeal_base_problem()
    _appliance(monkeypatch, base="http://127.1", mgmt_ip=MGMT)
    assert "loopback" in config.appeal_base_problem()
    _appliance(monkeypatch, base="http://3221225994", mgmt_ip=MGMT)     # the data address as one number
    assert "a form a browser rewrites" in config.appeal_base_problem()
    # IPv6: the filter cannot match an IPv6 Host header yet, so the form would be refused without a word.
    for base in ("http://[2001:db8::1]", "https://[2001:db8::1]:8443", f"http://[::ffff:{DATA}]"):
        _appliance(monkeypatch, base=base, mgmt_ip=MGMT)
        assert "is an IPv6 address" in config.appeal_base_problem(), base
    _appliance(monkeypatch, base="http://admin:not-a-secret@gw.example.com", mgmt_ip=MGMT)
    assert "not-a-secret" not in config.appeal_base_problem()
    # The developer layout: none of it is judged.
    _appliance(monkeypatch, base=f"{BASE}/path", mode=False, data_ip="")
    assert config.appeal_base_problem() is None


def test_an_appliance_is_the_appliance_flag_or_a_data_address(monkeypatch):
    _appliance(monkeypatch, base="http://127.0.0.1", mode=True, data_ip="")
    assert config.appeal_base_problem()
    _appliance(monkeypatch, base="http://127.0.0.1", mode=False, data_ip=DATA)   # the classify sidecars of the HA layout
    assert config.appeal_base_problem()
    _appliance(monkeypatch, base="http://127.0.0.1:8080", mode=False, data_ip="")   # the developer layout
    assert config.appeal_base_problem() is None
    _appliance(monkeypatch, base=BASE)
    assert config.appeal_base_problem() is None


# ---- the sidecar and the stack start use one rule

def test_the_stack_start_helper_and_the_sidecar_agree():
    helper = _stack_helper()
    hosts = ["", "localhost", "LOCALHOST.", "app.localhost", "127.0.0.1", "127.9.9.9", "[::1]", "0.0.0.0", "[::]",
             "127.1", "0", "2130706433", "0x7f.0.0.1", "0177.0.0.1", DATA, MGMT, f"{MGMT}.", "3221225995",
             f"[::ffff:{MGMT}]", "10.0.0.1", "gw.example.com", "localhost.example.com", "a b", "1.2.3.4.5"]  # fmt: skip
    for host in hosts:
        assert helper.host_verdict(host, DATA, MGMT) == appeal_base.host_verdict(host, DATA, MGMT), host
        assert helper.is_management_host(host, DATA, MGMT) == appeal_base.is_management_host(host, DATA, MGMT), host
    urls = ["", BASE, f"{BASE}:8080/", "https://GW.example.com:8443", "http://[::1]", "127.0.0.1", "ftp://x.example", "http://"]
    for url in urls + [case["value"] for case in CASES]:
        assert helper.base_host(url) == appeal_base.base_host(url), url
    assert helper.REASONS == appeal_base.REASONS


@pytest.mark.parametrize(
    ("base", "explicit", "want"),
    [
        (BASE, "", DATA),
        ("https://Swg-GW.corp.example.com:8443", "", "swg-gw.corp.example.com"),
        (BASE, " GW.Example.Com ", "gw.example.com"),
        ("", "", "127.0.0.1"),
        # Never the management address, from either setting, in any spelling: the next one in line.
        (BASE, MGMT, DATA),
        (BASE, f"{MGMT}:80", DATA),
        (BASE, "3221225995", DATA),
        (BASE, f"[::ffff:{MGMT}]", DATA),
        (f"http://{MGMT}", "", "127.0.0.1"),
        (f"http://{MGMT}:8080", "", "127.0.0.1"),
        ("http://0xc000020b", "", "127.0.0.1"),
        (f"http://[::ffff:{MGMT}]", "", "127.0.0.1"),
        (f"http://{MGMT}", MGMT, "127.0.0.1"),
        (f"http://{MGMT}", "gw.example.com", "gw.example.com"),
        # A bracket that never closes: no host, not an error.
        ("http://[::1", "", "127.0.0.1"),
    ],
)
def test_the_exemption_host_the_stack_start_expects_is_the_one_the_sidecar_derives(monkeypatch, base, explicit, want):
    """prep_envoy_fresh compares the rendered appeal_bypass_host with the helper's answer: if the two
    derivations differed, every stack start would re-render Envoy."""
    monkeypatch.setattr(config, "APPEAL_BASE_URL", base.strip().rstrip("/"))
    monkeypatch.setenv("APPEAL_BYPASS_HOST", explicit)
    monkeypatch.setenv("SWG_DATA_IP", DATA)
    monkeypatch.setenv("SWG_MGMT_IP", MGMT)
    assert config._resolve_appeal_bypass_host() == want
    assert _stack_helper().bypass_host(base, explicit, DATA, MGMT) == want


def test_the_management_address_is_the_exemption_host_only_when_it_is_not_known_as_such(monkeypatch):
    monkeypatch.setattr(config, "APPEAL_BASE_URL", f"http://{MGMT}")
    monkeypatch.delenv("APPEAL_BYPASS_HOST", raising=False)
    for data_ip, mgmt_ip, want in ((DATA, MGMT, "127.0.0.1"), ("", MGMT, "127.0.0.1"), (DATA, "", MGMT), (MGMT, MGMT, MGMT)):
        monkeypatch.setenv("SWG_DATA_IP", data_ip)
        monkeypatch.setenv("SWG_MGMT_IP", mgmt_ip)
        assert config._resolve_appeal_bypass_host() == want, (data_ip, mgmt_ip)
        assert _stack_helper().bypass_host(f"http://{MGMT}", "", data_ip, mgmt_ip) == want, (data_ip, mgmt_ip)


# ---- what follows the value: the filter's exemption host, the pages

def test_the_plugin_config_exempts_the_host_of_the_appeal_address(monkeypatch):
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", DATA)
    assert build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")["appeal_bypass_host"] == DATA


def test_the_stack_prepare_helper_writes_this_sidecars_exemption_host_not_the_snapshots(monkeypatch, capsys):
    """The snapshot on the policy volume is from before the appeal address changed (an upgrade from
    the loopback default, a new data address): the static Wasm config must carry today's host."""
    _modules(monkeypatch, "community", "core,ai-edge")
    stale = {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "appeal_bypass_host": "127.0.0.1"}
    helper = _helper(monkeypatch, stale)
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", DATA)
    monkeypatch.setattr(config, "SWG_DATA_IP", DATA)
    out = _wasm(helper, capsys)
    assert out["appeal_bypass_host"] == DATA
    assert out["appeal_tls_connect_ip"] == DATA
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="})})   # an older snapshot: no key
    out = _wasm(helper, capsys)
    assert out["appeal_bypass_host"] == DATA
    assert out["appeal_tls_connect_ip"] == DATA


def test_the_block_page_posts_to_the_appeal_address_and_its_csp_allows_it(monkeypatch, jwt_key_paths):
    monkeypatch.setattr(config, "APPEAL_BASE_URL", BASE)
    page = classifier_io.build_block_page_html("https://blocked.example/path", "global", "alice", "")
    action = re.search(r'<form[^>]*\baction="([^"]+)"', page).group(1)
    assert action == f"{BASE}/appeal"
    csp = html.unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1))
    assert f"form-action 'self' {BASE}/appeal" in csp
    # The host the form posts to is the host the filter exempts.
    assert appeal_base.base_host(action) == _stack_helper().bypass_host(BASE)


def test_the_warning_page_posts_to_the_appeal_address(monkeypatch, jwt_key_paths):
    monkeypatch.setattr(config, "APPEAL_BASE_URL", BASE)
    page = warn_proceed.build_warn_page_html("http://warned.example/", "global", "alice", "10.9.8.7")
    assert re.search(r'<form[^>]*\baction="([^"]+)"', page).group(1) == f"{BASE}/appeal"


# ---- saying so: once at start, and in the inbox

def test_the_sidecar_says_at_start_when_appeals_cannot_work(monkeypatch, caplog):
    from sidecar.app import main as app_main

    _appliance(monkeypatch, base="http://127.0.0.1")
    with caplog.at_level("WARNING", logger=app_main.logger.name):
        app_main._log_appeal_address_problem()
    lines = [r.getMessage() for r in caplog.records if "APPEAL_BASE_URL" in r.getMessage()]
    assert len(lines) == 1 and "loopback" in lines[0] and "restart the appliance's services" in lines[0], lines

    caplog.clear()
    _appliance(monkeypatch, base="")
    with caplog.at_level("WARNING", logger=app_main.logger.name):
        app_main._log_appeal_address_problem()
    assert [r for r in caplog.records if "APPEAL_BASE_URL is not set" in r.getMessage()]

    # The new classes: one line each that says what is wrong and what to do, and never the value.
    for base, words in ((f"http://{MGMT}", "is the management address"), (f"{BASE}/path", "has a path after the host"),
                        ("http://127.1", "loopback address"), ("http://0xc0.0.2.10", "a form a browser rewrites"),
                        ("http://gw.example.com\nexport EVIL=1", "control character"),
                        ("http://admin:not-a-secret@gw.example.com", "user name or a password")):  # fmt: skip
        caplog.clear()
        _appliance(monkeypatch, base=base, mgmt_ip=MGMT)
        with caplog.at_level("WARNING", logger=app_main.logger.name):
            app_main._log_appeal_address_problem()
        lines = [r.getMessage() for r in caplog.records if "APPEAL_BASE_URL" in r.getMessage()]
        assert len(lines) == 1 and words in lines[0], (base, lines)
        assert "Fix: remove APPEAL_BASE_URL" in lines[0] and "never the management address" in lines[0]
        assert "nothing after it" in lines[0] and "restart the appliance's services" in lines[0]
        assert _printable(lines[0]) and "EVIL" not in lines[0] and "not-a-secret" not in lines[0]


def test_a_working_appliance_and_the_developer_layout_say_nothing_at_start(monkeypatch, caplog):
    from sidecar.app import main as app_main

    for kwargs in ({"base": BASE}, {"base": "http://127.0.0.1:8080", "mode": False, "data_ip": ""},
                   {"base": "", "mode": False, "data_ip": ""}):  # fmt: skip
        _appliance(monkeypatch, **kwargs)
        with caplog.at_level("WARNING", logger=app_main.logger.name):
            app_main._log_appeal_address_problem()
    assert not [r for r in caplog.records if "APPEAL" in r.getMessage()]


def test_the_start_check_runs_when_the_app_module_loads():
    """The call that makes it "at start": module level in main.py (gunicorn preloads the module once in
    the master), not in the per-worker lifespan and not in config.py, which every worker of the image
    imports (dlp-worker, mail engine: they build no pages)."""
    main_src = (ROOT / "sidecar/app/main.py").read_text(encoding="utf-8")
    assert re.search(r"^_log_appeal_address_problem\(\)$", main_src, re.M)
    assert "_log_appeal_address_problem" not in main_src.split("async def lifespan", 1)[1]
    assert "Fix: remove APPEAL_BASE_URL" in main_src
    assert "Fix: remove APPEAL_BASE_URL" not in (ROOT / "sidecar/app/config.py").read_text(encoding="utf-8")
    assert "preload_app = True" in (ROOT / "sidecar/gunicorn_conf.py").read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_the_inbox_warns_while_appeals_cannot_work_and_clears_after(monkeypatch):
    fired: list[dict] = []
    resolved: list[str] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    async def _resolve(key):
        resolved.append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)

    _appliance(monkeypatch, base="http://127.0.0.1")
    await inbox.sync_appeal_base()
    assert [f["key"] for f in fired] == ["settings:appeal_base_unusable"] and not resolved
    assert fired[0]["name"] == "settings.appeal_base_unusable" and fired[0]["severity"] == "warning"
    assert "loopback" in fired[0]["summary"]
    title, todo = inbox.GUIDANCE[fired[0]["name"]]
    assert "appeals" in title.lower() and "APPEAL_BASE_URL" in todo and "restart" in todo.lower()
    # What to do covers every class of the rule: the form of a good value, and what it must not be.
    for words in ("http:// or https://", "a gateway name", "a port", "nothing after it", "not a loopback address",
                  "not the management address", "no path"):  # fmt: skip
        assert words in todo, words

    # The new classes reach the inbox with their own sentence, never the value.
    for base, words in ((f"http://{MGMT}", "is the management address"), (f"{BASE}/path", "has a path after the host"),
                        ("http://2130706433", "loopback address"), ("http://gw.example.com\nexport EVIL=1", "control character")):  # fmt: skip
        fired.clear()
        _appliance(monkeypatch, base=base, mgmt_ip=MGMT)
        await inbox.sync_appeal_base()
        assert [f["key"] for f in fired] == ["settings:appeal_base_unusable"], base
        assert words in fired[0]["summary"] and _printable(fired[0]["summary"]) and "EVIL" not in fired[0]["summary"]

    fired.clear()
    _appliance(monkeypatch, base=BASE)
    await inbox.sync_appeal_base()
    assert not fired and resolved == ["settings:appeal_base_unusable"]


# ---- W2-PF9 (proof attempt 3, r1-11): an APPEAL_BYPASS_HOST that names the management address

@pytest.mark.asyncio
async def test_a_management_exemption_host_that_is_passed_over_is_reported(monkeypatch, caplog):
    """The filter keeps the data address (the setting is passed over), so appeals work; but the admin set
    something the appliance ignores, and nothing said so on the proof box (no start line, no inbox row)."""
    from sidecar.app import main as app_main

    _appliance(monkeypatch, base=BASE, mgmt_ip=MGMT)          # the resolved exemption host is the data address
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST_SETTING", MGMT)
    why = config.appeal_base_problem()
    assert why and "APPEAL_BYPASS_HOST is the management address" in why and "ignored" in why, why
    assert MGMT not in why and _printable(why)
    # In any spelling a browser accepts.
    for spelled in (f"{MGMT}:80", "3221225995", f"[::ffff:{MGMT}]"):
        monkeypatch.setattr(config, "APPEAL_BYPASS_HOST_SETTING", spelled)
        assert "APPEAL_BYPASS_HOST is the management address" in (config.appeal_base_problem() or ""), spelled

    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST_SETTING", MGMT)
    with caplog.at_level("WARNING", logger=app_main.logger.name):
        app_main._log_appeal_address_problem()
    assert [r for r in caplog.records if "APPEAL_BYPASS_HOST is the management address" in r.getMessage()]

    fired: list[dict] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    async def _resolve(key):
        pass

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    await inbox.sync_appeal_base()
    assert [f["key"] for f in fired] == ["settings:appeal_base_unusable"]
    assert "APPEAL_BYPASS_HOST is the management address" in fired[0]["summary"]

    # Not the management address, or no management address known, or one address for both roles: nothing.
    for setting, mgmt, data in (("gw.example.com", MGMT, DATA), (MGMT, "", DATA), (DATA, DATA, DATA), ("", MGMT, DATA)):
        _appliance(monkeypatch, base=BASE, mgmt_ip=mgmt, data_ip=data)
        monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", "gw.example.com" if setting == "gw.example.com" else DATA)
        monkeypatch.setattr(config, "APPEAL_BYPASS_HOST_SETTING", setting)
        got = config.appeal_base_problem() or ""
        assert "APPEAL_BYPASS_HOST is the management address" not in got, (setting, mgmt, data, got)
