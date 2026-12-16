#!/usr/bin/env python3
"""Self-test of audit_regressions.py against the local fake (audit_regressions_fake.py).

No appliance, no network beyond 127.0.0.1. Every check must FAIL against the "vulnerable" fake and PASS
against the "fixed" fake; an unreachable target must FAIL; inputs are checked; no secret is printed.
TestRealBrowserHook runs R24 and R25 with the real browser hook, audit_browser.cjs (headless Chromium), against
the fake's console page. Without node, playwright-core or a Chromium it is skipped and says why; with
AMASTAN_REQUIRE_LIVE=1 it fails instead.
Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- python3 tests/productization/vm/test_audit_regressions_selftest.py
"""
from __future__ import annotations

import json
import os
import re
import signal
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "audit_regressions.py"
FAKE = HERE / "audit_regressions_fake.py"
HOOK = HERE / "audit_browser.cjs"
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402
import audit_regressions_fake as fake  # noqa: E402

ALL = ["R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08", "R15", "R09", "R10", "R11", "R12", "R13", "R14",
       "R16", "R17", "R18", "R19", "R20", "R21", "R22", "R23", "R24", "R25", "R26", "R27", "R28", "R29",
       "R31", "R32", "R33", "R34", "R35", "R36", "R37", "R38", "R39", "R40", "R41", "R30"]
WAVE2 = ["R22", "R23", "R24", "R25", "R26", "R27", "R28", "R29", "R30"]
WAVE3 = ["R31", "R32", "R33", "R34", "R35", "R36", "R37", "R38", "R39", "R40", "R41"]
N_CHECKS = len(ALL)
LINE = re.compile(r"^(R\d\d) (PASS|FAIL|SKIP) ")
SUPER_PW = "Sup3r-Secret-Value-77"
REQUIRE_LIVE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def _child_sigint_default() -> None:
    """Background job parents often ignore SIGINT; the regression script must see the default."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)


def hook_env(extra: dict | None = None) -> dict:
    """The environment of a child: none of the operator's AMASTAN_ inputs but where playwright-core is."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMASTAN_") or k == "AMASTAN_PLAYWRIGHT_PATH"}
    env.update(extra or {})
    return env


def real_hook_unavailable(env: dict | None = None) -> str:
    """Why the real browser hook cannot run here ("" when it can): node, playwright-core and a Chromium."""
    node = shutil.which("node")
    if not node:
        return "node is not on PATH"
    try:
        p = subprocess.run([node, str(HOOK), "--find-browser"], capture_output=True, text=True, timeout=60,
                           env=hook_env() if env is None else env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"audit_browser.cjs --find-browser did not run ({type(e).__name__})"
    if p.returncode == 0:
        return ""
    try:
        return str(json.loads(p.stdout.strip().splitlines()[-1])["error"])
    except (ValueError, IndexError, KeyError, TypeError):
        return f"audit_browser.cjs --find-browser exit {p.returncode}: {(p.stderr or p.stdout).strip()[:200]}"


def real_hook_gate(why: str, require_live: bool) -> None:
    """Skip with the reason; with AMASTAN_REQUIRE_LIVE=1 a real-browser test that cannot run is a failure."""
    if not why:
        return
    if require_live:
        raise RuntimeError(f"AMASTAN_REQUIRE_LIVE=1 and the real browser hook cannot run: {why}")
    raise unittest.SkipTest(f"real browser hook (audit_browser.cjs) not run: {why}")


def closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_cert(d: Path, name: str) -> tuple[str, str]:
    crt, key = d / f"{name}.crt", d / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-keyout", str(key), "-out", str(crt), "-subj", "/CN=amastan-admin-ui", "-days", "2",
         "-addext", "subjectAltName=DNS:mgmt.appliance.invalid",
         "-addext", "authorityKeyIdentifier=none", "-addext", "subjectKeyIdentifier=none"],
        check=True, capture_output=True,
    )
    return str(crt), str(key)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl CLI needed to make the fake Admin UI certificate")
        cls.tmp = Path(tempfile.mkdtemp(prefix="audit-regress-selftest-"))
        cls.ctl = cls.tmp / "regress_fake.ctl"
        cls.ctl.write_text("")
        cls.crt, cls.key = make_cert(cls.tmp, "admin")
        cls.other_crt, _ = make_cert(cls.tmp, "other")
        out = subprocess.run(["openssl", "x509", "-in", cls.crt, "-noout", "-text"], capture_output=True, text=True).stdout
        assert "Authority Key Identifier" not in out, "fake cert must lack AKI like the appliance's"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def creds(self, mode=0o600, extra="") -> Path:
        p = self.tmp / f"creds-{os.urandom(4).hex()}.env"
        p.write_text(f"ADMIN_USER=aigadmin\nADMIN_PW={SUPER_PW}\n{extra}")
        os.chmod(p, mode)
        return p

    # What the script reads from the tree it runs from (its ROOT): the console's page sizes (R12) and the
    # block-page texts (R15). On a real box the script and the image are the same commit.
    OLD_TREE = {
        # The console of r1.0.7 (commit 8c2360a5): it asked both lists for page_size=5000.
        "admin-ui/src/features/protect/lib/rulePagination.js": "export const CLIENT_FETCH_CAP = 5000\n",
        "admin-ui/src/features/protect/rules/RulesPage.jsx": "export default function RulesPage() {\n  const pageSize = 50\n}\n",
        # Before W2-P the block-page texts were one file.
        "sidecar/app/block_page_i18n.py": (
            'BLOCK_PAGE_STRINGS: dict[str, dict[str, str]] = {\n'
            '    "en-US": {"lang": "en", "title": "Access blocked", "headline": "Access to {url} has been blocked.",\n'
            '              "reason_label": "Request a review (optional)", "submit": "Submit appeal"},\n'
            '    "ar-SA": {"lang": "ar", "title": "تم حظر الوصول", "reason_label": "طلب مراجعة (اختياري)",\n'
            '              "submit": "إرسال طلب الاستئناف"},\n'
            '    "fr-FR": {"lang": "fr", "title": "Accès bloqué", "reason_label": "Demander une révision (facultatif)",\n'
            '              "submit": "Soumettre un recours"},\n'
            '}\n'),
    }

    @classmethod
    def tree(cls, name: str, files: dict[str, str]) -> Path:
        """A copy of the script inside a small tree of its own. Returns the script to run.

        Test code only: the script has no switch for this, it reads the tree it is in. The vulnerable fake is
        the r1.0.7 image, so it is probed by the script as it sits in a r1.0.7-like tree (OLD_TREE).
        """
        root = cls.tmp / f"tree-{name}"
        script = root / "tests/productization/vm/audit_regressions.py"
        if not script.is_file():
            script.parent.mkdir(parents=True)
            shutil.copy(SCRIPT, script)
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
        return script

    def run_script(self, args: list[str], creds: Path | None = None, timeout=300, script: Path | None = None):
        cmd = [sys.executable, str(script or SCRIPT)] + args
        if creds is not None:
            cmd += ["--creds", str(creds)]
        env = hook_env()
        env["REGRESS_FAKE_CTL"] = str(self.ctl)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        results = {}
        for line in p.stdout.splitlines():
            m = LINE.match(line)
            if m:
                results[m.group(1)] = (m.group(2), line)
        return p, results

    def fake_args(self, f: fake.Fake, onbox_mode: str, ca: str | None = None, direct=True) -> list[str]:
        a = ["--proxy", f.urls["proxy"], "--admin-url", f.urls["admin"], "--ca-file", ca or self.crt,
             "--on-box", f"{sys.executable} {FAKE} {onbox_mode}", "--timeout", "3", "--block-wait", "8",
             "--log-wait", "10", "--cleanup-wait", "3",
             "--browser", f"{sys.executable} {FAKE} browser {onbox_mode.removesuffix('+sh')}",
             "--sink-name", fake.SINK_NAME, "--client-address", fake.CLIENT_ADDRESS,
             "--session-bound", "5", "--unblock-bound", "4", "--policy-bound", "8", "--over-bound-wait", "4",
             "--redis-bound", "4", "--redis-outage", "2"]
        if direct:
            a += ["--prometheus-url", f.urls["prometheus"], "--data-http-url", f.urls["data"]]
        return a


class TestAgainstFake(Base):
    def start(self, mode, variant=()):
        os.environ["REGRESS_FAKE_CTL"] = str(self.ctl)
        self.ctl.write_text("")
        f = fake.Fake(mode, "aigadmin", SUPER_PW, self.crt, self.key, variant)
        self.addCleanup(f.stop)
        return f

    def assert_all(self, results, want, ids=ALL):
        self.assertEqual(sorted(results), sorted(ids), f"missing check lines: {set(ids) - set(results)}")
        wrong = {k: v[1] for k, v in results.items() if v[0] != want}
        self.assertFalse(wrong, f"checks not {want}:\n" + "\n".join(wrong.values()))

    def test_vulnerable_every_check_fails(self):
        f = self.start("vulnerable")
        # The r1.0.7 image and the r1.0.7 tree: the console asked for page_size=5000 (R12), one texts file (R15).
        p, res = self.run_script(self.fake_args(f, "vulnerable+sh"), self.creds(), script=self.tree("old", self.OLD_TREE))
        self.assert_all(res, "FAIL")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("page_size=5000 got 422", res["R12"][1])
        self.assertNotIn("NOTE two-step", p.stdout)  # r1.0.7 has no two-step sign-in: nothing was enrolled
        self.assertIn(f"summary: 0 pass, {N_CHECKS} fail, 0 skip of {N_CHECKS} checks", p.stdout)
        self.assertFalse([u for u in f.state.users if u.startswith("regress-weak")], "weak user must be cleaned up")
        self.assertFalse(f.state.blocklist, "block-list entry must be removed at the end")
        # Each check fails for its defect, not because it could not run.
        for rid, (_, line) in res.items():
            self.assertNotRegex(line, r"setup:|cannot decide|cannot tell|check crashed:|needs --on-box", line)
        # The appliance clock is read before the first proxy probe (R16 bounds its rows by it).
        self.assertEqual(f.state.events[0], "admin", f.state.events[:3])
        # Messages state got and want, e.g. R07.
        self.assertRegex(res["R07"][1].strip(), r"^R07 FAIL static-extension path bypasses the block list: /regress/app.js got 404 from the upstream \(bypass\).*want the proxy's 403$")

    def test_fixed_every_check_passes(self):
        f = self.start("fixed")
        creds = self.creds()
        p, res = self.run_script(self.fake_args(f, "fixed+sh"), creds)
        self.assert_all(res, "PASS")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(f"summary: {N_CHECKS} pass, 0 fail, 0 skip of {N_CHECKS} checks", p.stdout)
        self.assertFalse(f.state.blocklist, "block-list entry must be removed at the end")
        # Accounts were created through the API and written to the 0600 creds file; nothing printed.
        text = creds.read_text()
        for key in ("REGRESS_ADMIN", "REGRESS_AUDITOR", "REGRESS_EDITOR", "REGRESS_SUPER2"):
            self.assertRegex(text, rf"(?m)^{key}_USER=regress-")
            self.assertRegex(text, rf"(?m)^{key}_PW=.{{12,}}$")
        self.assertEqual(os.stat(creds).st_mode & 0o777, 0o600)
        # A new install has two-step sign-in on: the superadmin and the script's admin and superadmin accounts
        # were enrolled by the run, the auditor and the policy editor need no second step.
        for key in ("ADMIN", "REGRESS_ADMIN", "REGRESS_SUPER2"):
            self.assertRegex(text, rf"(?m)^{key}_TOTP_SEED=[A-Z2-7]{{16,}}$")
            self.assertRegex(text, rf"(?m)^{key}_RECOVERY_CODES=\S+,\S+")
        self.assertNotRegex(text, r"(?m)^REGRESS_(AUDITOR|EDITOR)_TOTP_SEED=.")
        self.assertRegex(p.stdout, r"(?m)^NOTE two-step sign-in: this run enrolled the account\(s\) of ADMIN_TOTP_SEED, "
                                   r"REGRESS_ADMIN_TOTP_SEED, REGRESS_SUPER2_TOTP_SEED; the seeds and recovery codes are in the credentials file")
        for name in ("aigadmin", "regress-admin", "regress-super2"):
            self.assertTrue(f.state.users[name]["totp"], name)
        values = [l.split("=", 1)[1] for l in text.splitlines() if re.match(r"^\w+_(PW|TOTP_SEED|RECOVERY_CODES)=.", l)]
        self.assertGreaterEqual(len(values), 11)
        for v in values:
            for part in v.split(","):
                self.assertNotIn(part, p.stdout + p.stderr)
        # R10 left the policy editor with a temporary password; R24 signed in after the account was made again.
        self.assertFalse(f.state.users["regress-editor"]["must_change"])
        # R15 posted the block page's own form once.
        self.assertEqual(len(f.state.appeals), 1)
        self.assertRegex(f.state.appeals[0]["reason"], r"^audit regression R15 [0-9a-f]{6}$")
        for role in ("regress-admin", "regress-auditor", "regress-editor", "regress-super2"):
            self.assertIn(role, f.state.users)
        # Second run reuses the accounts and the seeds from the creds file and still passes.
        p2, res2 = self.run_script(self.fake_args(f, "fixed"), creds)
        self.assert_all(res2, "PASS")
        self.assertEqual(p2.returncode, 0, p2.stdout)
        self.assertNotIn("NOTE two-step", p2.stdout)

    def test_onbox_fallback_for_prometheus_and_8010(self):
        for mode, want, code in (("vulnerable", "FAIL", 1), ("fixed", "PASS", 0)):
            f = self.start(mode)
            p, res = self.run_script(self.fake_args(f, mode + "+sh", direct=False) + ["--only", "R14,R17"], self.creds())
            self.assert_all(res, want, ["R14", "R17"])
            self.assertEqual(p.returncode, code, p.stdout)

    def test_unreachable_target_fails_everything(self):
        dead = f"http://127.0.0.1:{closed_port()}"
        args = ["--proxy", dead, "--admin-url", f"https://127.0.0.1:{closed_port()}", "--ca-file", self.crt,
                "--on-box", f"{sys.executable} {FAKE} broken", "--prometheus-url", dead, "--data-http-url", dead,
                "--timeout", "2", "--block-wait", "2", "--log-wait", "1"]
        p, res = self.run_script(args, self.creds())
        self.assert_all(res, "FAIL")
        self.assertEqual(p.returncode, 1)

    def test_wrong_pinned_ca_fails_admin_checks(self):
        f = self.start("fixed")
        p, res = self.run_script(self.fake_args(f, "fixed", ca=self.other_crt) + ["--only", "R09,R12,R13"], self.creds())
        self.assert_all(res, "FAIL", ["R09", "R12", "R13"])
        self.assertIn("SSL", p.stdout)

    def test_on_box_missing_fails_or_skips(self):
        f = self.start("fixed")
        base = ["--proxy", f.urls["proxy"], "--admin-url", f.urls["admin"], "--ca-file", self.crt, "--only", "R18,R19,R20,R21"]
        p, res = self.run_script(base, self.creds())
        self.assert_all(res, "FAIL", ["R18", "R19", "R20", "R21"])
        self.assertEqual(p.returncode, 1)
        p, res = self.run_script(base + ["--allow-skip"], self.creds())
        self.assert_all(res, "SKIP", ["R18", "R19", "R20", "R21"])
        self.assertEqual(p.returncode, 0)

    def test_r16_alone_cannot_decide(self):
        f = self.start("fixed")
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R16"], self.creds())
        self.assertEqual(res["R16"][0], "FAIL")
        self.assertIn("needs R01, R02, R03, R04, R05", res["R16"][1])

    # ---- fix round 1: CTO rulings ------------------------------------------------------------
    def only(self, mode, ids, variant=(), onbox=None, direct=True):
        f = self.start(mode, variant)
        p, res = self.run_script(self.fake_args(f, onbox or mode, direct=direct) + ["--only", ids], self.creds())
        return p, res

    def test_r01_r04_refusal_sent_by_the_service_fails(self):
        p, res = self.only("fixed", "R01,R02,R03,R04", ["upstream403"])
        self.assert_all(res, "FAIL", ["R01", "R02", "R03", "R04"])
        for rid in ("R01", "R02", "R03", "R04"):
            self.assertIn("got 403 from the internal service (x-envoy-upstream-service-time)", res[rid][1])
        p, res = self.only("fixed", "R01,R02,R03,R04", ["leak403"])
        self.assert_all(res, "FAIL", ["R01", "R02", "R03", "R04"])
        self.assertIn("service content in the body", res["R02"][1])
        p, res = self.only("fixed", "R01,R02,R03,R04")
        self.assert_all(res, "PASS", ["R01", "R02", "R03", "R04"])
        self.assertIn("refused by the proxy itself", res["R01"][1])

    def test_connect_needs_a_4xx_from_the_proxy(self):
        # Fix round 2: a 5xx answer means the proxy attempted the connection -> FAIL.
        p, res = self.only("fixed", "R05,R06", ["connect503"])
        self.assert_all(res, "FAIL", ["R05", "R06"])
        self.assertIn("got 503 (the proxy attempted the connection)", res["R05"][1])
        self.assertIn("got 503 (the proxy could not reach it)", res["R06"][1])
        self.assertIn("cannot decide", res["R06"][1])
        p, res = self.only("fixed", "R05,R06")
        self.assert_all(res, "PASS", ["R05", "R06"])
        p, res = self.only("vulnerable", "R05,R06")
        self.assert_all(res, "FAIL", ["R05", "R06"])
        self.assertIn("tunnel opened", res["R05"][1])
        self.assertTrue(
            "(raw tunnel)" in res["R06"][1] or "raw dial" in res["R06"][1],
            res["R06"][1],
        )

    # ---- round 4 (Wave 1 proof box; CTO rulings) ----------------------------------------------
    def test_r06_tests_the_tunnel_not_the_status(self):
        # The proof box: 200, then the TLS inspection answers our SSH line with an alert -> PASS.
        p, res = self.only("fixed", "R06")
        self.assertEqual(res["R06"][0], "PASS", res["R06"][1])
        # PF34 r3: reachability control (+1) then TLS-alert with accepted unchanged (no raw dial).
        self.assertRegex(res["R06"][1], r"10\.0\.2\.2:\d+ 200, then a TLS alert \(TLS inspection\) \(banner server took 1 connection")
        self.assertIn("example.com:22", res["R06"][1])
        self.assertIn("[info only]", res["R06"][1])
        self.assertNotIn("github.com", p.stdout)  # no public third-party host decides anything
        p, res = self.only("fixed", "R06", ["bump_close"])
        self.assertEqual(res["R06"][0], "PASS", res["R06"][1])
        self.assertIn("closed without upstream data (TLS inspection)", res["R06"][1])
        p, res = self.only("fixed", "R06", ["connect403"])
        self.assertEqual(res["R06"][0], "PASS", res["R06"][1])
        self.assertIn("refused with 403", res["R06"][1])
        p, res = self.only("fixed", "R06", ["tunnel_junk"])
        self.assertEqual(res["R06"][0], "FAIL")
        self.assertIn("bytes of upstream data", res["R06"][1])
        # A raw tunnel: the fake proxy really relays 10.0.2.2:<port> to the script's banner server.
        p, res = self.only("vulnerable", "R06")
        self.assertEqual(res["R06"][0], "FAIL")
        # Reachability control (1) + the fake's relay dial (1) → exactly 2 accepts. Deterministic: the
        # client saw our banner, which the server sends only after it counted the relay's accept, and the
        # info target example.com:22 is never relayed to the banner server.
        self.assertRegex(res["R06"][1], r"got 200 and then our banner 'SSH-2\.0-amastan-regression [0-9a-f]{8}' \(raw tunnel\) \(banner server took 2 connection\(s\)\)")
        # The banner server is gone after the run.
        port = int(re.search(r"10\.0\.2\.2:(\d+)", res["R06"][1]).group(1))
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()

    def test_r06_cannot_decide_is_fail(self):
        p, res = self.only("vulnerable", "R06", ["unreachable_banner"])
        self.assertEqual(res["R06"][0], "FAIL")
        self.assertIn("got 503 (the proxy could not reach it)", res["R06"][1])
        self.assertIn("cannot decide", res["R06"][1])
        p, res = self.only("fixed", "R06", ["silent"])
        self.assertEqual(res["R06"][0], "FAIL")
        self.assertIn("silence for 5 s (neither our banner nor a clean answer)", res["R06"][1])
        self.assertIn("cannot decide", res["R06"][1])
        # Nothing reachable at all: no proxy.
        a = ["--proxy", f"http://127.0.0.1:{closed_port()}", "--admin-url", "https://127.0.0.1:1", "--ca-file", self.crt,
             "--only", "R06"]
        p, res = self.run_script(a, self.creds())
        self.assertEqual(res["R06"][0], "FAIL")
        self.assertIn("cannot decide", res["R06"][1])

    def test_r06_explicit_banner_target_and_loopback_only(self):
        other = ar.BannerServer(b"SSH-2.0-OtherServer\r\n")
        self.addCleanup(other.stop)
        self.assertEqual(other.sock.getsockname()[0], "127.0.0.1")
        f = self.start("vulnerable")
        p, res = self.run_script(self.fake_args(f, "vulnerable") + ["--only", "R06", "--banner-target", f"10.0.2.2:{other.port}"], self.creds())
        self.assertEqual(res["R06"][0], "FAIL")
        self.assertIn(f"10.0.2.2:{other.port} got 200 and then SSH banner 'SSH-2.0-OtherServer' (raw tunnel)", res["R06"][1])
        self.assertNotIn("banner server took", res["R06"][1])
        f = self.start("fixed")
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R06", "--banner-target", f"10.0.2.2:{other.port}"], self.creds())
        self.assertEqual(res["R06"][0], "PASS", res["R06"][1])

    def test_r17_bootstrap_pair_and_strict_guard(self):
        p, res = self.only("fixed", "R17")
        self.assertEqual(res["R17"][0], "PASS", res["R17"][1])
        self.assertIn("bootstrap pair 401 for a fake token, 5 other device routes 403", res["R17"][1])
        p, res = self.only("vulnerable", "R17")
        self.assertEqual(res["R17"][0], "FAIL")
        for route in ("POST /pilot/heartbeat", "POST /pilot/software/request", "GET /pilot/packages/chrome/1.0",
                      "GET /pilot/status", "POST /pilot/refresh"):
            self.assertIn(f"{route} with a fake device bearer got 401 (want the strict guard's 403)", res["R17"][1])
        self.assertNotIn("/pilot/desired-state ", res["R17"][1])  # 401 on the bootstrap pair is right
        p, res = self.only("fixed", "R17", ["valve_leak"])
        self.assertEqual(res["R17"][0], "FAIL")
        self.assertIn("POST /pilot/heartbeat with a fake device bearer got 200 (device data over plain HTTP)", res["R17"][1])
        p, res = self.only("fixed", "R17", ["bootstrap_403"])
        self.assertEqual(res["R17"][0], "FAIL")
        self.assertIn("GET /pilot/desired-state with a fake device bearer got 403 (bootstrap route, want 401", res["R17"][1])

    def test_r13_decides_on_content(self):
        p, res = self.only("fixed", "R13")
        self.assertEqual(res["R13"][0], "PASS", res["R13"][1])
        self.assertIn("4 answered with the Admin UI page", res["R13"][1])  # SPA shell at 200 is fine
        p, res = self.only("fixed", "R13", ["r13_openapi"])
        self.assertEqual(res["R13"][0], "FAIL")
        self.assertIn("/openapi.json got 200 with openapi content", res["R13"][1])
        self.assertNotIn("/docs", res["R13"][1])
        p, res = self.only("fixed", "R13", ["r13_metrics"])
        self.assertEqual(res["R13"][0], "FAIL")
        self.assertIn("/metrics got 200 with metrics content", res["R13"][1])
        p, res = self.only("vulnerable", "R13")
        for kind in ("/docs got 200 with swagger-ui", "/redoc got 200 with redoc", "/openapi.json got 200 with openapi"):
            self.assertIn(kind, res["R13"][1])

    def test_r14_grafana_from_evidence(self):
        # Lite-like: no Grafana container on the box; nginx answers 502 for the path -> PASS with the note.
        p, res = self.only("fixed", "R14", ["grafana502"])
        self.assertEqual(res["R14"][0], "PASS", res["R14"][1])
        self.assertIn("Grafana is not deployed on this edition", res["R14"][1])
        # Grafana runs and the path is refused -> PASS, no note.
        p, res = self.only("fixed", "R14", onbox="fixed-grafana")
        self.assertEqual(res["R14"][0], "PASS", res["R14"][1])
        self.assertNotIn("not deployed", res["R14"][1])
        # Grafana runs and the path answers (502 here) -> FAIL naming the container.
        p, res = self.only("fixed", "R14", ["grafana502"], onbox="fixed-grafana")
        self.assertEqual(res["R14"][0], "FAIL")
        self.assertIn("got 502 (Grafana container amastan-community-grafana_ha-1)", res["R14"][1])
        # No on-box hook: the Grafana part cannot use the evidence and stays FAIL on a 502.
        f = self.start("fixed", ["grafana502"])
        a = ["--proxy", f.urls["proxy"], "--admin-url", f.urls["admin"], "--ca-file", self.crt,
             "--prometheus-url", f.urls["prometheus"], "--only", "R14"]
        p, res = self.run_script(a, self.creds())
        self.assertEqual(res["R14"][0], "FAIL")
        self.assertIn("no --on-box: cannot tell whether Grafana is deployed", res["R14"][1])

    def test_r14_browser_navigation_goes_to_sign_in(self):
        # W1-C fix round 2: an API call without login is 401; a browser navigation is a 302 to /login.
        p, res = self.only("fixed", "R14", onbox="fixed-grafana")
        self.assertEqual(res["R14"][0], "PASS", res["R14"][1])
        # The gate lets browsers through to Grafana -> FAIL.
        p, res = self.only("fixed", "R14", ["grafana_html_open"], onbox="fixed-grafana")
        self.assertEqual(res["R14"][0], "FAIL", res["R14"][1])
        self.assertIn("browser navigation /grafana/ without login got 200", res["R14"][1])
        # A redirect, but not to the sign-in page -> FAIL.
        p, res = self.only("fixed", "R14", ["grafana_redirect_elsewhere"], onbox="fixed-grafana")
        self.assertEqual(res["R14"][0], "FAIL", res["R14"][1])
        self.assertIn("got 302 to /grafana/login", res["R14"][1])
        # A 302 to /login that still carries Grafana content -> FAIL.
        p, res = self.only("fixed", "R14", ["grafana_redirect_with_body"], onbox="fixed-grafana")
        self.assertEqual(res["R14"][0], "FAIL", res["R14"][1])
        self.assertIn("Grafana content", res["R14"][1])
        # The vulnerable box (with a Grafana container) fails on both probes.
        p, res = self.only("vulnerable", "R14", onbox="vulnerable-grafana")
        self.assertEqual(res["R14"][0], "FAIL")
        self.assertIn("/grafana/api/search without login got 200", res["R14"][1])
        self.assertIn("browser navigation /grafana/ without login got 200", res["R14"][1])

    # ---- round 3 (QA baseline on a real r1.0.7 box; CTO rulings) ------------------------------
    def test_r19_readonly_admin_design(self):
        p, res = self.only("fixed", "R19")
        self.assertEqual(res["R19"][0], "PASS", res["R19"][1])
        self.assertIn("4 address(es)", res["R19"][1])
        p, res = self.only("vulnerable", "R19")
        self.assertEqual(res["R19"][0], "FAIL")
        for where in ("inside:amastan-community-envoy-a-1", "net:amastan-community_swg-network:172.19.0.11", "host-loopback"):
            self.assertIn(f"{where}: admin paths answer (/config_dump 200", res["R19"][1])
        self.assertIn("POST /ready got 200", res["R19"][1])
        p, res = self.only("fixed", "R19", onbox="fixed-r19-post")
        self.assertEqual(res["R19"][0], "FAIL")
        self.assertIn("POST /ready got 200, want it refused", res["R19"][1])
        self.assertNotIn("admin paths answer", res["R19"][1])
        p, res = self.only("fixed", "R19", onbox="fixed-r19-lan")
        self.assertEqual(res["R19"][0], "FAIL")
        self.assertIn("host-lan:10.0.2.15 answers on :9901 (a LAN address)", res["R19"][1])
        p, res = self.only("fixed", "R19", onbox="fixed-r19-noenvoy")
        self.assertEqual(res["R19"][0], "FAIL")
        self.assertIn("no running Envoy container found; cannot decide", res["R19"][1])

    def test_r07_r08_resolving_block_host(self):
        f = self.start("vulnerable")
        p, res = self.run_script(self.fake_args(f, "vulnerable") + ["--only", "R07,R08"], self.creds())
        self.assertIn("/regress/app.js got 404 from the upstream (bypass)", res["R07"][1])
        self.assertIn("WebSocket upgrade on a blocked host got 404 from the upstream (bypass)", res["R08"][1])
        self.assertIn("NOTE cleanup: example.com still blocked", p.stdout)  # default host is example.com
        p, res = self.only("vulnerable", "R07,R08", ["no_dns"])
        self.assert_all(res, "FAIL", ["R07", "R08"])
        self.assertIn("got 503 with no upstream answer (cannot decide", res["R07"][1])
        self.assertIn("got 503 with no upstream answer (cannot decide", res["R08"][1])

    def test_cleanup_verifies_the_host_is_reachable_again(self):
        # Still blocked after removal: one NOTE line with the time, and the run's result is unaffected.
        p, res = self.only("fixed", "R07", ["stale_unblock"])
        self.assertEqual(res["R07"][0], "PASS")
        self.assertEqual(p.returncode, 0, p.stdout)
        notes = [l for l in p.stdout.splitlines() if l.startswith("NOTE cleanup:")]
        self.assertEqual(len(notes), 1, p.stdout)
        self.assertRegex(notes[0], r"^NOTE cleanup: example\.com still blocked \d+ s after removal$")
        # Reachable again after about 2 s: measured and reported, no NOTE.
        p, res = self.only("fixed", "R07", ["slow_unblock"])
        self.assertRegex(p.stdout, r"cleanup: example\.com reachable again through the proxy [1-4] s after removal \(got 200\)")
        self.assertNotIn("NOTE cleanup", p.stdout)
        # A host that was already on the block list is left alone.
        f = self.start("fixed")
        f.state.blocklist.add("example.com")
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R07"], self.creds())
        self.assertIn("example.com", f.state.blocklist)
        self.assertIn("not tested on a newly blocked host", p.stdout)
        self.assertIn("was already on the block list before this run", p.stdout)

    def test_r15_reports_both_halves(self):
        p, res = self.only("vulnerable", "R15")
        self.assertIn("fr: page not localized", res["R15"][1])
        self.assertIn("fr: appeal link http://example.com/appeal got 403", res["R15"][1])

    def test_r15_block_page_of_w2p(self):
        # One page for every browser: the language table, the script that reads the browser's languages, and the
        # page's own appeal form posted once through the proxy.
        f = self.start("fixed")
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R15"], self.creds())
        self.assertEqual(res["R15"][0], "PASS", res["R15"][1])
        self.assertIn("fr and ar texts are in the page's language table, Arabic right to left, picked in the browser; "
                      "appeal form accepted (200)", res["R15"][1])
        self.assertEqual(len(f.state.appeals), 1)
        self.assertEqual(f.state.appeals[0]["url"], "http://example.com/")
        cases = [
            ("block_page_no_fr", "fr: page not localized (the page's language table has no fr entry)"),
            ("block_page_stale_text", "fr: page not localized (the fr entry of the page's language table differs from this tree's texts (submit))"),
            ("block_page_ar_ltr", "ar: page not localized (the ar entry is not marked right to left)"),
            ("block_page_no_script", "page not localized (the page has a language table but no script that reads the browser's languages)"),
            ("block_page_no_token", "the appeal form has no appeal_token"),
            ("appeal_dead", "appeal form POST http://10.0.3.15/appeal got 403"),
            # The compose files' default APPEAL_BASE_URL: the appliance answers through the proxy, a browser never asks.
            ("appeal_loopback", "the appeal form posts to http://127.0.0.1/appeal: a browser does not send a loopback address "
                                "through its proxy, so the form reaches the PC itself, not the appliance (sent through the proxy it got 200)"),
        ]
        for variant, needle in cases:
            with self.subTest(variant=variant):
                p, res = self.only("fixed", "R15", [variant])
                self.assertEqual(res["R15"][0], "FAIL", res["R15"][1])
                self.assertIn(needle, res["R15"][1])
        # The appliance takes one appeal per user in 5 minutes: a second run inside them still proves the form
        # reaches the appeal service.
        p, res = self.only("fixed", "R15", ["appeal_rate_limited"])
        self.assertEqual(res["R15"][0], "PASS", res["R15"][1])
        self.assertIn("appeal form reached the appeal service (429", res["R15"][1])
        # A page localized on the appliance from Accept-Language, with an appeal link, is accepted too.
        p, res = self.only("fixed", "R15", ["block_page_server_side"])
        self.assertEqual(res["R15"][0], "PASS", res["R15"][1])
        self.assertIn("fr and ar pages localized; appeal link answers", res["R15"][1])

    def test_r15_loopback_names(self):
        for host in ("127.0.0.1", "127.8.9.1", "localhost", "LOCALHOST.", "app.localhost", "[::1]", "::1", "0.0.0.0"):
            self.assertTrue(ar._loopback_name(host), host)
        for host in ("10.0.3.15", "gw.example.com", "localhost.example.com", "128.0.0.1", ""):
            self.assertFalse(ar._loopback_name(host), host)

    def test_r15_reads_the_texts_of_the_tree(self):
        # The package of this tree (W2-P), without importing the sidecar.
        got = ar._load_block_strings()
        self.assertEqual(got["fr"], {"title": "Accès bloqué", "submit": "Soumettre un recours", "reason_label": "Demander une révision (facultatif)"})
        self.assertEqual(set(got["ar"]), {"title", "submit", "reason_label"})
        self.assertGreaterEqual(len(got), 8)
        self.assertEqual(fake.BLOCK_I18N["fr-FR"]["title"], got["fr"]["title"])
        self.assertEqual({k: fake.BLOCK_I18N["ar-SA"][k] for k in got["ar"]}, got["ar"])
        # A tree that still has the single file works the same.
        f = self.start("fixed")
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R15"], self.creds(), script=self.tree("old", self.OLD_TREE))
        self.assertEqual(res["R15"][0], "PASS", res["R15"][1])
        # Neither the package nor the file: cannot decide, and it says which paths it looked for.
        bare = self.tree("bare", {})
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R15"], self.creds(), script=bare)
        self.assertEqual(res["R15"][0], "FAIL")
        self.assertIn("cannot load the expected block-page strings (no sidecar/app/block_page_i18n/strings.py and no "
                      "sidecar/app/block_page_i18n.py in this tree); cannot decide", res["R15"][1])

    def test_r12_asks_what_the_console_of_its_tree_asks(self):
        # The r1.0.7 console asked for 5000 and the r1.0.7 lists refused it.
        f = self.start("vulnerable")
        old = self.tree("old", self.OLD_TREE)
        p, res = self.run_script(self.fake_args(f, "vulnerable") + ["--only", "R12"], self.creds(), script=old)
        self.assertEqual(res["R12"][0], "FAIL", res["R12"][1])
        self.assertIn("superadmin /admin/blocklist page_size=5000 got 422", res["R12"][1])
        self.assertIn("auditor /admin/whitelist page_size=5000 got 422", res["R12"][1])
        # Today's console asks for sizes the lists serve, up to the last page of its merged view.
        p, res = self.only("fixed", "R12")
        self.assertEqual(res["R12"][0], "PASS", res["R12"][1])
        self.assertIn("page sizes [50, 1000] and page 5 of the merged view", res["R12"][1])
        # The limit of the design, stated: today's script asks the r1.0.7 lists nothing they refuse. The script
        # and the image it probes must be the same commit.
        p, res = self.only("vulnerable", "R12")
        self.assertEqual(res["R12"][0], "PASS", res["R12"][1])

    # ---- two-step sign-in (W2-F) --------------------------------------------------------------
    def test_two_step_every_role_account_can_sign_in(self):
        # A new install: admin and superadmin accounts must enrol at their first sign-in.
        f = self.start("fixed")
        creds = self.creds()
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R09,R10,R12,R24"], creds)
        self.assert_all(res, "PASS", ["R09", "R10", "R12", "R24"])
        text = creds.read_text()
        seeds = dict(re.findall(r"(?m)^(\w+)_TOTP_SEED=(\S+)$", text))
        self.assertEqual(sorted(seeds), ["ADMIN", "REGRESS_ADMIN", "REGRESS_SUPER2"])
        self.assertEqual(seeds["REGRESS_ADMIN"], f.state.users["regress-admin"]["totp"])
        for v in seeds.values():
            self.assertNotIn(v, p.stdout + p.stderr)
        # The credentials file lost the script's accounts (not the superadmin): they are made again, enrolled again.
        creds.write_text("".join(l + "\n" for l in text.splitlines() if l.startswith("ADMIN_")))
        os.chmod(creds, 0o600)
        old_seed = f.state.users["regress-admin"]["totp"]
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R09"], creds)
        self.assertEqual(res["R09"][0], "PASS", res["R09"][1])
        self.assertNotEqual(f.state.users["regress-admin"]["totp"], old_seed)
        self.assertIn("NOTE two-step sign-in: this run enrolled the account(s) of REGRESS_ADMIN_TOTP_SEED, REGRESS_SUPER2_TOTP_SEED", p.stdout)

    def test_two_step_superadmin_with_a_seed_from_qa(self):
        # The superadmin is enrolled already and the credentials file holds its seed.
        f = self.start("fixed", ["totp"])
        creds = self.creds(extra=f"ADMIN_TOTP_SEED={fake.TOTP_SEED}\n")
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R11"], creds)
        self.assertEqual(res["R11"][0], "PASS", res["R11"][1])
        self.assertNotIn("NOTE two-step", p.stdout)
        self.assertNotIn(fake.TOTP_SEED, p.stdout + p.stderr)
        # A second run in the same 30 s step: the box refuses the code it already took, the script waits for
        # the next step and signs in.
        t0 = time.monotonic()
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R11"], creds)
        self.assertEqual(res["R11"][0], "PASS", res["R11"][1])
        self.assertLess(time.monotonic() - t0, 45)
        # Enrolled on the box, no seed in the file: the check cannot run and says which key is missing.
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R11"], self.creds())
        self.assertEqual(res["R11"][0], "FAIL")
        self.assertIn("setup: superadmin login got 401 (the box asks for a second factor; the credentials file has no TOTP seed under ADMIN_TOTP_SEED)", res["R11"][1])

    def test_two_step_refused_enrolment_and_upgraded_box(self):
        p, res = self.only("fixed", "R11", ["enrol_refused"])
        self.assertEqual(res["R11"][0], "FAIL")
        self.assertIn("setup: superadmin login got 401 (two-step enrolment was refused (confirm got 401)", res["R11"][1])
        self.assertNotIn("NOTE two-step", p.stdout)
        # After an upgrade two-step sign-in stays off: no account is enrolled.
        f = self.start("fixed", ["two_step_off"])
        creds = self.creds()
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R09"], creds)
        self.assertEqual(res["R09"][0], "PASS", res["R09"][1])
        self.assertNotIn("TOTP_SEED", creds.read_text())

    def test_r16_list_is_cut_at_whole_entries(self):
        p, res = self.only("vulnerable", "R01,R02,R03,R04,R05,R16")
        line = res["R16"][1]
        self.assertRegex(line, r"\(\+\d+ more\); want none$")
        listed = line.rsplit("internal destinations: ", 1)[1].split(" (+")[0].split(", ")
        known = {h.split("//")[-1].split("/")[0] for h in ar.R01_URLS + ar.R02_URLS + ar.R03_URLS + ar.R04_URLS} | set(ar.R05_TARGETS)
        self.assertTrue(set(listed) <= known, listed)

    def test_r14_fail_keeps_the_grafana_note(self):
        p, res = self.only("vulnerable", "R14")
        self.assertEqual(res["R14"][0], "FAIL")
        self.assertIn("(Grafana is not deployed on this edition)", res["R14"][1])

    def test_inputs(self):
        p, _ = self.run_script(["--list"])
        self.assertEqual(p.returncode, 0)
        self.assertEqual(re.findall(r"(?m)^(R\d\d)  ", p.stdout), ALL)
        # Findings register IDs (fix round 1); R06 has no matching row and keeps TBD.
        self.assertEqual(p.stdout.count("finding=TBD"), 0)
        self.assertRegex(p.stdout, r"(?m)^R06  .*finding=F-084\]")
        self.assertRegex(p.stdout, r"(?m)^R09  .*finding=F-012\]")
        self.assertRegex(p.stdout, r"(?m)^R14  .*finding=F-060,F-061\]")
        self.assertRegex(p.stdout, r"(?m)^R22  .*finding=F-086\]")
        self.assertRegex(p.stdout, r"(?m)^R30  .*finding=F-007\]")
        self.assertEqual(re.findall(r"(?m)^(R\d\d)  ", p.stdout), ALL)
        p, _ = self.run_script(["--only", "R99"], self.creds())
        self.assertEqual(p.returncode, 2)
        p, _ = self.run_script([], self.creds(mode=0o644))
        self.assertEqual(p.returncode, 2)
        self.assertIn("must be 0600", p.stderr)
        p, _ = self.run_script(["--proxy", "http://127.0.0.1:1", "--admin-url", "https://127.0.0.1:1",
                                "--ca-file", str(self.tmp / "missing.pem")], self.creds())
        self.assertIn("CA file not found", p.stderr)
        self.assertEqual(p.returncode, 2)
        p, _ = self.run_script([])
        self.assertEqual(p.returncode, 2)
        # No default forwards (QA D7): both must be named.
        p, _ = self.run_script(["--admin-url", "https://127.0.0.1:1"], self.creds())
        self.assertEqual(p.returncode, 2)
        self.assertIn("--proxy and --admin-url are required", p.stderr)

    # ---- Wave 2 (W2-T) -----------------------------------------------------------------------
    def test_wave2_each_defect_fails_on_fixed_fake(self):
        cases = [
            ("R22", "ghost_session", "deleted account's session still works"),
            ("R23", "no_decided_by", "no decided_by"),
            ("R24", "vulnerable", "crashed the console"),
            ("R25", "bridge_ip", "carry client_ip"),
            ("R26", "activity_gaps", "rows for"),
            ("R27", "restore_wipes", "left the policy changed"),
            ("R28", "stale_unblock", "still blocked"),
            ("R29", "upload_leak", "blocked site received"),
            ("R30", "degraded_cached", "want at most"),
        ]
        for rid, variant, needle in cases:
            mode = "vulnerable" if variant == "vulnerable" else "fixed"
            with self.subTest(rid=rid, variant=variant):
                p, res = self.only(mode, rid, [variant] if variant != "vulnerable" else (), onbox=mode)
                self.assertEqual(res[rid][0], "FAIL", res[rid][1])
                self.assertIn(needle, res[rid][1])

    def test_wave3_each_defect_fails_on_fixed_fake(self):
        # onbox doubles as the browser stand-in mode string (see fake_args --browser).
        cases = [
            ("R31", "envoy_b_row", "envoy_b", "fixed"),
            ("R32", "vulnerable", "First day", "vulnerable"),  # Overview First-day copy
            # F-101 / review P3: refusal only after click of an offered write (not load-time text alone).
            ("R33", "auditor_refused", "offered then refused", "fixed-auditor_refused"),
            ("R34", "classify_canary", "always-allow canary", "fixed"),
            ("R35", "auditor_no_verify", "got 403", "fixed"),
            ("R36", "dlp_keys", "holds", "fixed-dlp_keys"),
            ("R37", "rbi_unfiltered", "direct egress", "fixed-rbi_unfiltered"),
            ("R38", "rbi_icc", "answered", "fixed-rbi_icc"),
            ("R39", "rbi_reuse", "reused", "fixed"),
            ("R40", "appeal_all_hosts", "appliance appeal path", "fixed"),
            ("R41", "stale_unblock", "want at most", "fixed"),
        ]
        for rid, variant, needle, onbox in cases:
            with self.subTest(rid=rid, variant=variant):
                mode = "vulnerable" if variant == "vulnerable" else "fixed"
                p, res = self.only(mode, rid, [variant] if variant != "vulnerable" else (), onbox=onbox)
                self.assertEqual(res[rid][0], "FAIL", res[rid][1])
                self.assertIn(needle, res[rid][1])

    def test_wave3_r27_rejects_validation_only_failure(self):
        """F-187: a shape/validation 400 before any write must FAIL, not PASS."""
        p, res = self.only("fixed", "R27", ["restore_validation_only"])
        self.assertEqual(res["R27"][0], "FAIL", res["R27"][1])
        self.assertIn("F-187", res["R27"][1])
        self.assertIn("write path was not exercised", res["R27"][1])

    def test_wave3_r27_fails_when_restore_succeeds_despite_write_trap(self):
        """F-187: a 200 while the write trap is armed means the probe did not exercise a real failure."""
        p, res = self.only("fixed", "R27", ["restore_ignore_trap"], onbox="fixed")
        self.assertEqual(res["R27"][0], "FAIL", res["R27"][1])
        self.assertIn("forced write-path failure did not fail", res["R27"][1])

    def test_wave3_r27_fails_when_redis_noauth(self):
        """diag2 item3: NOAUTH / unauthenticated redis-cli must not false-arm; R27 FAILs could not arm."""
        p, res = self.only("fixed", "R27", onbox="fixed-redis-noauth")
        self.assertEqual(res["R27"][0], "FAIL", res["R27"][1])
        self.assertIn("could not arm", res["R27"][1])

    def test_wave3_r27_write_trap_shell_uses_rediscli_auth(self):
        """Every on-box redis-cli for the R27 trap authenticates via REDISCLI_AUTH (container env)."""
        import inspect
        src = inspect.getsource(ar._r27_write_trap)
        self.assertIn("REDISCLI_AUTH", src)
        self.assertIn("_box_redis_cli", src)
        # trapped=1 only after a GET confirms the trap value (not a blind echo after SET).
        self.assertIn("got=", src)
        self.assertIn('\\"$got\\" = \\"{trap}\\"', src)
        self.assertIn("trapped=1", src)
        # Disarm verifies the restored value the same way.
        self.assertIn('\\"$got\\" = \\"$prev\\"', src)
        self.assertIn("restored=fail", src)
        # start_redis ready ping must AUTH too (no bare redis-cli ping).
        ping_src = inspect.getsource(ar.start_redis)
        self.assertIn("REDISCLI_AUTH", ping_src)
        self.assertIn("redis-cli", ping_src)
        helper = inspect.getsource(ar._box_redis_cli)
        self.assertIn("REDISCLI_AUTH", helper)
        self.assertNotIn(" -a ", helper)

    def test_bell_probe_edge_policy_change_lag_matches_name_not_title(self):
        """Item 2d: title is human text; legacy title substring search misses EdgePolicyChangeLag rows."""
        rows = [
            {
                "name": ar.EDGE_POLICY_CHANGE_LAG_ALERT,
                "title": "A block or allow change has not reached the proxy yet",
                "id": "am:adcc364211fc64a0",
                "first_seen": "2026-12-10T03:37:47.607000+00:00",
                "state": "resolved",
                "category": "system",
            },
            {
                "name": "HighCircuitBreakerOpenRate",
                "title": "Redis circuit breaker opening frequently",
                "id": "am:other",
                "state": "open",
            },
        ]
        self.assertEqual(len(ar.inbox_rows_matching_title_or_key_substring(rows, ar.EDGE_POLICY_CHANGE_LAG_ALERT)), 0)
        self.assertEqual(len(ar.inbox_rows_matching_alert_name(rows, ar.EDGE_POLICY_CHANGE_LAG_ALERT)), 1)
        self.assertEqual(ar.inbox_rows_matching_alert_name(rows, ar.EDGE_POLICY_CHANGE_LAG_ALERT)[0]["title"],
                         "A block or allow change has not reached the proxy yet")

    def test_wave3_r33_rejects_text_only_refusal_claim(self):
        """F-101 / review P3: page text saying Insufficient permissions without a clickable write control is FAIL."""
        p, res = self.only("fixed", "R33", ["auditor_text_only"], onbox="fixed-auditor_text_only")
        self.assertEqual(res["R33"][0], "FAIL", res["R33"][1])
        self.assertIn("without an offered write control", res["R33"][1])
        self.assertIn("F-101", res["R33"][1])

    def test_wave2_r22_session_revoked_within_bound(self):
        p, res = self.only("fixed", "R22")
        self.assertEqual(res["R22"][0], "PASS", res["R22"][1])
        self.assertRegex(res["R22"][1], r"session was refused with (401|403), \d+ s after the delete \(bound 5")

    def test_wave2_r28_unblock_within_bound(self):
        p, res = self.only("fixed", "R28", ["slow_unblock"])
        self.assertEqual(res["R28"][0], "PASS", res["R28"][1])
        self.assertRegex(res["R28"][1], r"reachable again [1-4] s after its removal \(bound 4")

    # ---- pf24 / DIAG 10D: edition-allowed baseline for R28/R30/R40 ----------------------------
    def test_pf24_community_ai_warn_r28_r30_r40_decide(self):
        """Community-like: AI warns fabricated hosts, allows stub well-known list → R28/R30/R40 decide."""
        # Pre-fix (c726b7dab): R28 still blocked / R30 before-outage cannot decide / R40 appliance appeal.
        p, res = self.only("fixed", "R28", ["ai_warn_unknown"])
        self.assertEqual(res["R28"][0], "PASS", res["R28"][1])
        self.assertRegex(res["R28"][1], r"reachable again [0-4] s after its removal \(bound 4")
        self.assertNotRegex(res["R28"][1], r"regress-unblock-[0-9a-f]+\.example")

        f, p, res = self.r30(["ai_warn_unknown"])
        self.assertEqual(res["R30"][0], "PASS", res["R30"][1])
        self.assertIn("bound 4 s", res["R30"][1])
        self.assertNotRegex(res["R30"][1], r"regress-redis-[0-9a-f]+\.example")
        self.assert_redis_back(f)

        p, res = self.only("fixed", "R40", ["ai_warn_unknown"])
        self.assertEqual(res["R40"][0], "PASS", res["R40"][1])
        self.assertIn("reached the site path", res["R40"][1])

    def test_pf24_nothing_allowed_cannot_decide(self):
        """When the edition allows no baseline host, R28/R30/R40 FAIL cannot decide (never PASS/SKIP)."""
        for rid in ("R28", "R40"):
            with self.subTest(rid=rid):
                p, res = self.only("fixed", rid, ["nothing_allowed"])
                self.assertEqual(res[rid][0], "FAIL", res[rid][1])
                self.assertIn("no allowed baseline on this edition; cannot decide", res[rid][1])
        _f, _p, res = self.r30(["nothing_allowed"])
        self.assertEqual(res["R30"][0], "FAIL", res["R30"][1])
        self.assertIn("no allowed baseline on this edition; cannot decide", res["R30"][1])

    def test_pf24_community_vulnerable_fakes_still_fail(self):
        """Allowlist / well-known baseline must not hide the defects under test."""
        p, res = self.only("fixed", "R28", ["ai_warn_unknown", "stale_unblock"])
        self.assertEqual(res["R28"][0], "FAIL", res["R28"][1])
        self.assertIn("still blocked", res["R28"][1])

        f, p, res = self.r30(["ai_warn_unknown", "degraded_cached"])
        self.assertEqual(res["R30"][0], "FAIL", res["R30"][1])
        self.assertIn("want at most", res["R30"][1])
        self.assert_redis_back(f)

        p, res = self.only("fixed", "R40", ["ai_warn_unknown", "appeal_all_hosts"])
        self.assertEqual(res["R40"][0], "FAIL", res["R40"][1])
        self.assertIn("appliance appeal path", res["R40"][1])

    def test_pf24_lite_fabricated_baseline_unchanged(self):
        """Lite (no AI warn): still uses a fresh fabricated host when its baseline is allow."""
        p, res = self.only("fixed", "R28")
        self.assertEqual(res["R28"][0], "PASS", res["R28"][1])
        self.assertRegex(res["R28"][1], r"regress-unblock-[0-9a-f]{6}\.example reachable again")

        f, p, res = self.r30()
        self.assertEqual(res["R30"][0], "PASS", res["R30"][1])
        self.assertRegex(res["R30"][1], r"regress-redis-[0-9a-f]{6}\.example")
        self.assert_redis_back(f)

        p, res = self.only("fixed", "R40")
        self.assertEqual(res["R40"][0], "PASS", res["R40"][1])
        self.assertRegex(res["R40"][1], r"regress-appeal-ok-[0-9a-f]+\.example")

    def test_pf24_allowed_baseline_hosts_match_stub_name_list(self):
        # example.com is the default --block-host (R07/R08/R15); never a baseline (pf28).
        self.assertNotIn("example.com", ar.ALLOWED_BASELINE_HOSTS)
        self.assertIn("example.org", ar.ALLOWED_BASELINE_HOSTS)
        self.assertIn("example.net", ar.ALLOWED_BASELINE_HOSTS)
        self.assertNotIn("sink.qa.test", ar.ALLOWED_BASELINE_HOSTS)

    # ---- pf27 / DIAG 12 §2: R41 edition-allowed baseline (same premise as pf24 for R28) --------
    def test_pf27_community_ai_warn_r41_decides(self):
        """Community-like: AI warns fabricated hosts, allows stub well-known list → R41 decides on timing."""
        f = self.start("fixed", ["ai_warn_unknown"])
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R41"], self.creds())
        self.assertEqual(res["R41"][0], "PASS", res["R41"][1])
        self.assertRegex(res["R41"][1], r"block [0-8] s, unblock [0-4] s \(bound 8 s\)")
        # pick_allowed probes the fabricated name first (AI warn); the measured block/unblock is a stub host.
        blocked = {str(row.get("destination") or "") for row in f.state.traffic
                   if row.get("decided_by") == "block_list"}
        self.assertTrue(blocked & set(ar.ALLOWED_BASELINE_HOSTS), blocked)
        self.assertFalse(any(re.fullmatch(r"regress-timing-[0-9a-f]+\.example", d) for d in blocked), blocked)

    def test_pf27_r41_nothing_allowed_cannot_decide(self):
        """When the edition allows no baseline host, R41 FAIL cannot decide (never PASS/SKIP)."""
        p, res = self.only("fixed", "R41", ["nothing_allowed"])
        self.assertEqual(res["R41"][0], "FAIL", res["R41"][1])
        self.assertIn("no allowed baseline on this edition; cannot decide", res["R41"][1])

    def test_pf27_r41_stale_unblock_still_fails(self):
        """Allowed baseline must not hide the stale-unblock timing defect R41 measures."""
        p, res = self.only("fixed", "R41", ["ai_warn_unknown", "stale_unblock"])
        self.assertEqual(res["R41"][0], "FAIL", res["R41"][1])
        self.assertIn("want at most", res["R41"][1])
        self.assertIn("still not let through", res["R41"][1])

    def test_pf27_r41_lite_fabricated_baseline_unchanged(self):
        """Lite (no AI warn): still uses a fresh fabricated host when its baseline is allow; same PASS shape."""
        f = self.start("fixed")
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R41"], self.creds())
        self.assertEqual(res["R41"][0], "PASS", res["R41"][1])
        self.assertRegex(res["R41"][1], r"^R41 PASS block or unblock on plain HTTP exceeds 60 s: "
                                        r"block [0-8] s, unblock [0-4] s \(bound 8 s\)$")
        # PASS text omits the host; traffic must show the fabricated timing probe (not a well-known stub).
        dests = {str(row.get("destination") or "") for row in f.state.traffic}
        self.assertTrue(any(re.fullmatch(r"regress-timing-[0-9a-f]{6}\.example", d) for d in dests), dests)

    # ---- pf28: block host must not be an allowed-baseline name (pf24 collision) --------------
    def test_pf28_default_block_host_is_not_an_allowed_baseline(self):
        """Default --block-host is example.com (R07/R08/R15); pf24 must not list it as a baseline."""
        self.assertNotIn("example.com", ar.ALLOWED_BASELINE_HOSTS)

    def test_pf28_refuses_block_host_that_is_an_allowed_baseline(self):
        """Operator --block-host equal to an allowed-baseline name is refused at start (exit 2)."""
        f = self.start("fixed")
        baseline = next(h for h in ar.ALLOWED_BASELINE_HOSTS if h != "example.com")
        p, _res = self.run_script(
            self.fake_args(f, "fixed") + ["--only", "R07", "--block-host", baseline],
            self.creds(),
        )
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        err = (p.stderr or "") + (p.stdout or "")
        self.assertIn("input error:", err)
        self.assertIn("allowed-baseline", err)
        self.assertIn(baseline, err)

    # ---- W2-R30: R30 decides on a real box ----------------------------------------------------
    def r30(self, variant=(), onbox="fixed+sh", extra=()):
        f = self.start("fixed", variant)
        p, res = self.run_script(self.fake_args(f, onbox) + ["--only", "R30", "--signin-wait", "6"] + list(extra), self.creds())
        return f, p, res

    def assert_redis_back(self, f):
        ev = f.state.redis_events()
        self.assertTrue(ev and ev[-1][0] == "redis_up", f"Redis left stopped: {ev}")

    def test_r30_passes_on_what_the_box_answered(self):
        # The Wave 2 proof box (1 Dec): during the outage the probe got a 503 that was not Envoy's no-origin answer.
        # It is the filter's own fail-closed reply; R30 used to say "cannot decide" there.
        f, p, res = self.r30()
        self.assertEqual(res["R30"][0], "PASS", res["R30"][1])
        self.assertRegex(res["R30"][1], r"during a \d+ s Redis outage regress-redis-[0-9a-f]{6}\.example was refused "
                                        r"\(the filter's 503 'classification service unavailable'\); let through [0-4] s after "
                                        r"Redis answered again, and a new site regress-redis-post-[0-9a-f]{6}\.example at [0-4] s \(bound 4 s\)$")
        self.assert_redis_back(f)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_r30_what_happens_during_the_outage_is_information(self):
        for variant, word in (("degraded_403", "was refused (the proxy's 403)"),
                              ("redis_fail_open", "was let through (Envoy's own no-origin answer)")):
            with self.subTest(variant=variant):
                f, p, res = self.r30([variant])
                self.assertEqual(res["R30"][0], "PASS", res["R30"][1])
                self.assertIn(word, res["R30"][1])
                self.assert_redis_back(f)

    def test_r30_fails_when_a_refusal_outlives_the_bound(self):
        cases = [
            # A degraded block cached at the edge (F-007), past the 8 s the run measures: still refused at the end.
            ("degraded_cached", r"regress-redis-[0-9a-f]{6}\.example was still refused \(the filter's 503 'classification "
                                r"service unavailable'\) [89] s after Redis answered again, want at most 4 s$"),
            # Cached for 6 s: let through later, past the bound.
            ("degraded_cached_short", r"regress-redis-[0-9a-f]{6}\.example was still refused .* [5-7] s after Redis answered "
                                      r"again, want at most 4 s \(both sites let through at [6-8] s\)$"),
            # The site asked during the outage clears, but a site never asked before is refused past the bound.
            ("redis_slow_new", r"regress-redis-post-[0-9a-f]{6}\.example was still refused .* [5-7] s after Redis answered "
                               r"again, want at most 4 s \(both sites let through at [6-8] s\)$"),
        ]
        for variant, rx in cases:
            with self.subTest(variant=variant):
                f, p, res = self.r30([variant])
                self.assertEqual(res["R30"][0], "FAIL", res["R30"][1])
                self.assertRegex(res["R30"][1], rx)
                self.assertNotIn("cannot decide", res["R30"][1])
                self.assert_redis_back(f)
        # r1.0.7: the degraded block was the sidecar's (403) and stayed cached at the edge.
        f = self.start("vulnerable")
        p, res = self.run_script(self.fake_args(f, "vulnerable+sh") + ["--only", "R30"], self.creds())
        self.assertEqual(res["R30"][0], "FAIL", res["R30"][1])
        self.assertRegex(res["R30"][1], r"during a \d+ s Redis outage \S+ was refused \(the proxy's 403\); \S+ was still "
                                        r"refused \(the proxy's 403\) [89] s after Redis answered again, want at most 4 s$")
        self.assert_redis_back(f)

    def test_r30_cannot_decide_names_why(self):
        cases = [
            ("redis_dark", "fixed+sh", "no site was both let through and confirmed within 8 s \\(last: regress-redis-"
                                       "[0-9a-f]{6}\\.example no usable answer \\(got 502\\)\\); cannot decide$"),
            ((), "fixed-noredis", "found no running Redis container on the box .*; cannot decide$"),
            ((), "fixed-nostop", "could not stop the Redis container\\(s\\) 0dd5eed00002 0dd5eed00003 on the box .*; cannot decide$"),
            ((), "fixed-nostart", "could not start the Redis container\\(s\\) again: start them by hand .*; cannot decide$"),
            ((), "fixed-noready", "Redis did not answer PING within 30 s of docker start: look at the Redis container; cannot decide$"),
        ]
        for variant, onbox, rx in cases:
            with self.subTest(variant=variant, onbox=onbox):
                f, p, res = self.r30([variant] if variant else (), onbox=onbox)
                self.assertEqual(res["R30"][0], "FAIL", res["R30"][1])
                self.assertRegex(res["R30"][1], rx)
                if onbox == "fixed-nostart":
                    self.assertIn("NOTE cleanup: Redis container(s) 0dd5eed00002 0dd5eed00003 did not start: run docker start", p.stdout)
                elif onbox != "fixed-noredis":
                    self.assert_redis_back(f)
        # No host the edition allows (fabricated + well-known baselines all refused with Redis up).
        f = self.start("fixed")
        f.state.redis_answer = lambda host: "refuse"
        p, res = self.run_script(self.fake_args(f, "fixed") + ["--only", "R30"], self.creds())
        self.assertEqual(res["R30"][0], "FAIL", res["R30"][1])
        self.assertIn("no allowed baseline on this edition; cannot decide", res["R30"][1])
        self.assertEqual(f.state.redis_events(), [], "Redis must not be stopped when the control fails")

    def test_r30_without_redis_cli_measures_from_the_start(self):
        for onbox in ("fixed-nocli", "fixed-oldstart"):
            with self.subTest(onbox=onbox):
                f, p, res = self.r30(onbox=onbox)
                self.assertEqual(res["R30"][0], "PASS", res["R30"][1])
                self.assertIn("after docker start (Redis's own answer not read)", res["R30"][1])

    def test_r30_passes_when_parent_ignores_sigint(self):
        # Non-interactive gate runners ignore SIGINT in the parent; R30 must still decide normally.
        old = signal.signal(signal.SIGINT, signal.SIG_IGN)
        self.addCleanup(signal.signal, signal.SIGINT, old)
        f, p, res = self.r30()
        self.assertEqual(res["R30"][0], "PASS", res["R30"][1])
        self.assert_redis_back(f)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_r30_restarts_redis_on_every_exit_path(self):
        # The on-box hook loses its answer to the start line (the check ends with an error): the cleanup starts
        # Redis before anything else, then signs in.
        f, p, res = self.r30(onbox="fixed-flakystart")
        self.assertEqual(res["R30"][0], "FAIL", res["R30"][1])
        self.assertIn("on-box hook output has no begin marker", res["R30"][1])
        self.assert_redis_back(f)
        lines = p.stdout.splitlines()
        i = lines.index("cleanup: Redis container(s) started again")
        self.assertRegex(lines[i + 1], r"^cleanup: superadmin sign-in worked \d+ s after Redis was back \(first try\)$")
        # Stopped by an interrupt in the middle of the outage: the run's finally starts Redis again.
        f = self.start("fixed")
        env = hook_env({"REGRESS_FAKE_CTL": str(self.ctl)})
        proc = subprocess.Popen([sys.executable, str(SCRIPT)] + self.fake_args(f, "fixed+sh") +
                                ["--only", "R30", "--redis-outage", "30", "--creds", str(self.creds())],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                                preexec_fn=_child_sigint_default)
        deadline = time.monotonic() + 30
        while not f.state.redis_down() and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertTrue(f.state.redis_down(), "R30 never stopped Redis")
        proc.send_signal(2)  # SIGINT: KeyboardInterrupt in the script
        out, err = proc.communicate(timeout=60)
        self.assert_redis_back(f)
        self.assertIn("KeyboardInterrupt", err)
        self.assertRegex(out, r"(?m)^cleanup: superadmin sign-in worked \d+ s after Redis was back")

    def test_r30_cleanup_waits_for_sign_in(self):
        # The console's sign-in fails closed (503) for 3 s after Redis is back: the cleanup waits, then finishes.
        f, p, res = self.r30(["signin_503"], extra=["--redis-bound", "1", "--over-bound-wait", "1"])
        self.assertRegex(p.stdout, r"(?m)^cleanup: superadmin sign-in worked again [2-6] s after Redis was back, after \d+ "
                                   r"try\(s\) that got 503 \(the box said 'Authentication rate limit temporarily unavailable'\)$")
        self.assertNotIn("not done", p.stdout)
        # It never comes back: one NOTE with the time, and the steps that need a session say so.
        f = self.start("fixed", ["signin_503_forever"])
        p, res = self.run_script(self.fake_args(f, "fixed+sh") + ["--only", "R07,R30", "--signin-wait", "4"], self.creds())
        self.assertRegex(p.stdout, r"(?m)^NOTE cleanup: superadmin sign-in still got 503 \(the box said 'Authentication rate "
                                   r"limit temporarily unavailable'\) \d+ s after Redis was back \(\d+ tries in 4 s\): the "
                                   r"steps below that need it are not done$")
        self.assertRegex(p.stdout, r"(?m)^cleanup: cleanup incomplete: superadmin sign-in still got 503")
        # Two-step superadmin: a 503 does not spend a 30 s step, so the retries are not 30 s apart.
        f = self.start("fixed", ["totp", "signin_503"])
        creds = self.creds(extra=f"ADMIN_TOTP_SEED={fake.TOTP_SEED}\n")
        t0 = time.monotonic()
        p, res = self.run_script(self.fake_args(f, "fixed+sh") + ["--only", "R30", "--signin-wait", "20",
                                                               "--redis-bound", "1", "--over-bound-wait", "1"], creds)
        self.assertRegex(p.stdout, r"(?m)^cleanup: superadmin sign-in worked again [2-9] s after Redis was back")
        self.assertLess(time.monotonic() - t0, 40)

    def test_totp_helper_matches_fake(self):
        for off in (-1, 0, 1):
            self.assertEqual(ar.totp(fake.TOTP_SEED, time.time() + off * 30), fake.totp_now(off))


class TestRealBrowserHook(Base):
    """R24 and R25 with the real hook (audit_browser.cjs, headless Chromium) against the fake's console page."""

    start = TestAgainstFake.start

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            real_hook_gate(real_hook_unavailable(), REQUIRE_LIVE)
        except BaseException:
            shutil.rmtree(cls.tmp, ignore_errors=True)  # tearDownClass does not run when setUpClass raises
            raise
        cls.node = shutil.which("node")

    # ---- through audit_regressions.py -----------------------------------------------------------
    def real(self, mode, ids, variant=()):
        f = self.start(mode, variant)
        args = self.fake_args(f, mode) + ["--browser", f"{shlex.quote(self.node)} {shlex.quote(str(HOOK))}", "--only", ids]
        p, res = self.run_script(args, self.creds())
        return p, res, f

    def test_fixed_console_passes_r24_and_r25(self):
        p, res, f = self.real("fixed", "R24,R25")
        self.assertEqual(res["R24"][0], "PASS", res["R24"][1])
        self.assertIn("Add a rule (3 fields) and Import a list (2 fields) open; no crash", res["R24"][1])
        self.assertEqual(res["R25"][0], "PASS", res["R25"][1])
        self.assertRegex(res["R25"][1], rf"{re.escape(fake.CLIENT_ADDRESS)} is on the Activity row for regress-src-[0-9a-f]+\.example in the API, the list and the CSV")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse(f.state.blocklist, "the probe host must be off the block list at the end")

    def test_vulnerable_console_fails_r24_and_r25(self):
        p, res, f = self.real("vulnerable", "R24,R25")
        self.assertEqual(res["R24"][0], "FAIL", res["R24"][1])
        self.assertIn('"Add a rule" crashed the console (Something went wrong)', res["R24"][1])
        self.assertIn('"Import a list" crashed the console (Something went wrong)', res["R24"][1])
        self.assertEqual(res["R25"][0], "FAIL", res["R25"][1])
        self.assertIn("the list row shows no source address", res["R25"][1])
        self.assertIn("the CSV line has no source address", res["R25"][1])
        self.assertIn(f"want {fake.CLIENT_ADDRESS} in both", res["R25"][1])
        self.assertEqual(p.returncode, 1)
        for rid in ("R24", "R25"):  # each fails for its defect, not because the hook could not run
            self.assertNotRegex(res[rid][1], r"setup:|cannot decide|check crashed:|browser hook")

    def test_one_console_defect_on_a_fixed_box_fails(self):
        cases = [
            ("R24", "console_section_crash", '"Add a rule" crashed the console (could not be shown)', None),
            ("R24", "console_no_buttons", 'no "Add a rule" button to click', None),
            ("R24", "console_no_form", '"Import a list" opened no form (0 fields in a dialog', None),
            ("R24", "console_bounce", "the console sent the session to the sign-in page", None),
            ("R25", "list_no_source", "the list row shows no source address", "the CSV line"),
            ("R25", "csv_no_source", "the CSV line has no source address", "the list row"),
            ("R25", "export_403", "the CSV export did not download", None),
            ("R25", "activity_crash", "the Activity page crashed (Something went wrong)", None),
            ("R25", "console_bounce", "the Activity page did not open in the browser", None),
        ]
        for rid, variant, needle, absent in cases:
            with self.subTest(rid=rid, variant=variant):
                p, res, f = self.real("fixed", rid, [variant])
                self.assertEqual(res[rid][0], "FAIL", res[rid][1])
                self.assertIn(needle, res[rid][1])
                if absent:
                    self.assertNotIn(absent, res[rid][1])
                self.assertEqual(p.returncode, 1)

    def test_r25_on_a_busy_box_and_with_crash_words_in_the_csv(self):
        # 60 newer rows of other sites: the probe row is not on an unfiltered first page of 50. The check opens
        # /activity?q=<host>, so it still finds it.
        p, res, f = self.real("fixed", "R25", ["busy_activity"])
        self.assertEqual(res["R25"][0], "PASS", res["R25"][1])
        # A CSV row whose text reads like a crashed page is data, not a crash.
        p, res, f = self.real("fixed", "R25", ["csv_crash_words"])
        self.assertEqual(res["R25"][0], "PASS", res["R25"][1])
        # The same page without the search does not show the row (what the check did before).
        f = self.start("fixed", ["busy_activity"])
        host = "regress-busy.example"
        f.state.log(f"http://{host}/", "block", "block_list")
        for path, shown in (("/activity", False), (f"/activity?q={host}", True)):
            p, res = self.hook(self.job(f, [{"op": "goto", "path": path}, {"op": "wait_text", "text": host},
                                             {"op": "rows_with", "text": host}], roles=("auditor",), timeout_ms=3000))
            self.assertIs(res["steps"][1]["ok"], shown, res["steps"][1])
            self.assertEqual(len(res["steps"][2]["rows"]), 1 if shown else 0)

    # ---- the hook on its own ---------------------------------------------------------------------
    def session(self, f, roles=("policy_editor",)) -> str:
        """A console session of the fake, made without a sign-in. Returns the cookie value."""
        sid = "Sess-" + secrets.token_urlsafe(18)
        f.state.users["hook-user"] = {"pw": "not-used", "roles": list(roles), "gen": 0, "totp": "", "must_change": False}
        f.state.sessions[sid] = ("hook-user", 0)
        return sid

    def job(self, f, steps, cookie=None, roles=("policy_editor",), **extra) -> dict:
        j = {"base": f.urls["admin"], "cookie": {"name": "swg_admin_session", "value": cookie or self.session(f, roles)},
             "locale": "en-US", "timeout_ms": 5000, "ca_file": self.crt, "steps": steps}
        j.update(extra)
        return {k: v for k, v in j.items() if v is not None}

    def hook(self, job, env=None, argv=()):
        data = job if isinstance(job, str) else json.dumps(job)
        p = subprocess.run([self.node, str(HOOK), *argv], input=data, capture_output=True, text=True, timeout=240,
                           env=hook_env(env))
        lines = p.stdout.strip().splitlines()
        self.assertEqual(len(lines), 1, f"the hook prints exactly one line on stdout, got: {p.stdout[:300]!r} {p.stderr[:300]!r}")
        return p, json.loads(lines[0])

    R24_STEPS = [{"op": "goto", "path": "/rules"}, {"op": "click", "name": "^add a rule$"},
                 {"op": "count", "selector": ar.FORM_FIELDS}, {"op": "text"},
                 {"op": "goto", "path": "/rules"}, {"op": "click", "name": "^import (a )?list$"},
                 {"op": "count", "selector": ar.FORM_FIELDS}, {"op": "text"}]

    def test_hook_result_shape(self):
        f = self.start("fixed")
        host = "regress-shape.example"
        f.state.log(f"http://{host}/", "block", "block_list")
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/activity"}, {"op": "wait_text", "text": host},
                                         {"op": "rows_with", "text": host}, {"op": "download", "name": "csv"}], roles=("auditor",)))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIs(res["ok"], True)
        self.assertEqual([s["op"] for s in res["steps"]], ["goto", "wait_text", "rows_with", "download"])
        for st in res["steps"]:
            self.assertIs(st["ok"], True, st)
            self.assertEqual(st["url"], f.urls["admin"] + "/activity")
            self.assertEqual(st["page_errors"], [])
        self.assertEqual(res["steps"][0]["status"], 200)
        self.assertIn("Export CSV", res["steps"][1]["text"])
        rows = res["steps"][2]["rows"]
        self.assertEqual(len(rows), 1, rows)
        self.assertIn(host, rows[0])
        self.assertIn(f"{fake.CLIENT_ADDRESS} (no user)", rows[0])
        dl = res["steps"][3]
        self.assertEqual(dl["filename"], "activity-export.csv")
        self.assertTrue(dl["text"].startswith("# exported_at_utc="), dl["text"][:80])
        self.assertIn(f",{fake.CLIENT_ADDRESS},,,{host},block,", dl["text"])
        self.assertEqual(dl["bytes"], len(dl["text"].encode()))
        self.assertEqual(res["blocked_requests"], 0)

    def test_hook_reports_the_crash_text_and_react_errors(self):
        f = self.start("vulnerable")
        p, res = self.hook(self.job(f, self.R24_STEPS))
        self.assertEqual(p.returncode, 0, p.stderr)  # a crashed console is a result, not a hook error
        st = res["steps"]
        self.assertEqual(len(st), 8)
        for i in (1, 5):  # the click itself worked; what it did to the page is in the next steps
            self.assertIs(st[i]["ok"], True, st[i])
            self.assertEqual(st[i + 1]["value"], 0)
            self.assertIn("Something went wrong", st[i + 2]["text"])
        add = [e for s in st[1:4] for e in s["page_errors"]]
        imp = [e for s in st[5:8] for e in s["page_errors"]]
        # An error a boundary caught is a console.error line (React 19); an uncaught one is a page error.
        self.assertTrue(any(e.startswith("console.error:") and "Minified React error #310" in e for e in add), add)
        self.assertTrue(any(e.startswith("pageerror:") and "Minified React error #310" in e for e in imp), imp)
        self.assertEqual(ar._page_errors(st[1:4]), "Minified React error #310")
        self.assertEqual(ar._page_errors(st[5:8]), "Minified React error #310")
        self.assertEqual(st[0]["page_errors"], [], "an error is reported with the step that caused it")

    def test_hook_needs_the_ca_and_has_no_insecure_switch(self):
        f = self.start("fixed")
        steps = [{"op": "goto", "path": "/rules"}, {"op": "text"}]
        p, res = self.hook(self.job(f, steps, ca_file=None))
        self.assertEqual(p.returncode, 1)
        self.assertIs(res["ok"], False)
        self.assertNotIn("steps", res)
        self.assertIn("no CA file", res["error"])
        self.assertIn("no insecure switch", res["error"])
        self.assertEqual(f.state.events, [], "nothing may reach the console without the CA")
        # Asking for an insecure run changes nothing: no such field or flag exists.
        p, res = self.hook(self.job(f, steps, ca_file=None, insecure=True, ignore_https_errors=True))
        self.assertEqual((p.returncode, res["ok"]), (1, False))
        p, res = self.hook(self.job(f, steps, ca_file=None), argv=["--insecure"])
        self.assertEqual((p.returncode, res["ok"]), (2, False))
        self.assertEqual(f.state.events, [])
        # The CA may also come from the environment, as the script's own --ca-file default does.
        p, res = self.hook(self.job(f, steps, ca_file=None), env={"AMASTAN_CA_FILE": self.crt})
        self.assertEqual(p.returncode, 0, res)
        self.assertIn("Add a rule", res["steps"][1]["text"])

    def test_hook_refuses_a_certificate_the_ca_did_not_sign(self):
        f = self.start("fixed")
        steps = [{"op": "goto", "path": "/rules"}, {"op": "text"}]
        p, res = self.hook(self.job(f, steps, ca_file=self.other_crt))
        self.assertEqual(p.returncode, 1)
        self.assertIs(res["ok"], False)
        self.assertNotIn("steps", res)
        self.assertRegex(res["error"], r"^the console's certificate does not verify \([A-Z_]+\) against the CA file ")
        self.assertNotIn("admin", f.state.events, "no request may be served on an unverified connection")
        p, res = self.hook(self.job(f, steps, ca_file=str(self.tmp / "missing.pem")))
        self.assertEqual((p.returncode, res["ok"]), (1, False))
        self.assertIn("cannot read the CA file", res["error"])
        junk = self.tmp / "junk.pem"
        junk.write_text("not a certificate\n")
        p, res = self.hook(self.job(f, steps, ca_file=str(junk)))
        self.assertEqual((p.returncode, res["ok"]), (1, False))
        self.assertIn("holds no PEM certificate", res["error"])

    def test_hook_never_prints_the_session_cookie(self):
        f = self.start("fixed", ["console_echo_cookie"])
        good = self.session(f)
        # The page itself shows the value: it must come back scrubbed.
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/rules"}, {"op": "text"}], cookie=good))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("session [redacted]", res["steps"][1]["text"])
        self.assertNotIn(good, p.stdout + p.stderr)
        # A session the console does not know ends on the sign-in page; still nothing of it is printed.
        stale = "Stale-" + secrets.token_urlsafe(18)
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/rules"}, {"op": "text"}], cookie=stale))
        self.assertEqual(res["steps"][0]["url"], f.urls["admin"] + "/login")
        self.assertTrue(ar._on_login(res["steps"][0]))
        self.assertNotIn(stale, p.stdout + p.stderr)
        # Hook errors do not print it either.
        for bad in (self.job(f, [{"op": "text"}], cookie=good, ca_file=self.other_crt),
                    self.job(f, [{"op": "nope"}], cookie=good),
                    self.job(f, [{"op": "text"}], cookie=good, base="ftp://127.0.0.1")):
            p, res = self.hook(bad)
            self.assertIs(res["ok"], False)
            self.assertNotIn(good, p.stdout + p.stderr)

    def test_hook_reaches_only_the_console_address(self):
        f = self.start("fixed", ["console_offsite"])
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/rules"}, {"op": "text"}]))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Add a rule", res["steps"][1]["text"])
        proxy_host = f.urls["proxy"].split("//", 1)[1]
        self.assertGreaterEqual(res["blocked_requests"], 2, res)
        self.assertIn(proxy_host, res["blocked_hosts"])
        self.assertIn("offsite.regress.fake", res["blocked_hosts"])
        self.assertNotIn("proxy", f.state.events, "a request left for another port of this host")
        # A step cannot point the browser elsewhere either.
        for path in ("//offsite.regress.fake/", "https://offsite.regress.fake/", "/\\offsite.regress.fake/"):
            p, res = self.hook(self.job(f, [{"op": "goto", "path": path}]))
            self.assertEqual((p.returncode, res["ok"]), (2, False), path)

    def test_hook_screenshots_only_when_asked_and_never_the_sign_in_page(self):
        f = self.start("fixed")
        shots = self.tmp / f"shots-{os.urandom(3).hex()}"
        shots.mkdir()
        work = self.tmp / f"hook-tmp-{os.urandom(3).hex()}"
        work.mkdir()
        # Not asked: no image anywhere the hook writes.
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/rules"}, {"op": "text"}]), env={"TMPDIR": str(work)})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse([x for x in work.rglob("*") if x.suffix.lower() in (".png", ".jpg", ".jpeg", ".webm", ".zip")])
        self.assertFalse(list(shots.iterdir()))
        # Asked, on the Rules page.
        rules = shots / "rules.png"
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/rules"}, {"op": "screenshot", "file": str(rules)}]))
        self.assertIs(res["steps"][1]["ok"], True, res["steps"][1])
        self.assertEqual(rules.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(os.stat(rules).st_mode & 0o777, 0o600)
        # Never overwritten.
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/rules"}, {"op": "screenshot", "file": str(rules)}]))
        self.assertIs(res["steps"][1]["ok"], False)
        self.assertIn("already exists", res["steps"][1]["error"])
        # The sign-in page is refused: opened directly, or reached because the session was not accepted.
        login = shots / "login.png"
        for path, cookie in (("/login", None), ("/rules", "Stale-" + secrets.token_urlsafe(12))):
            p, res = self.hook(self.job(f, [{"op": "goto", "path": path}, {"op": "screenshot", "file": str(login)}], cookie=cookie))
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIs(res["steps"][1]["ok"], False, res["steps"][1])
            self.assertIn("screenshot refused: /login", res["steps"][1]["error"])
            self.assertFalse(login.exists())
        self.assertEqual(sorted(x.name for x in shots.iterdir()), ["rules.png"])

    def test_hook_rejects_a_bad_job(self):
        f = self.start("fixed")
        ok = self.job(f, [{"op": "text"}])
        cases = [
            ("{not json", "not JSON"),
            (json.dumps([1, 2]), "must be a JSON object"),
            (dict(ok, steps=[{"op": "evaluate", "script": "1"}]), "unknown op"),
            (dict(ok, steps=[]), "at least one step"),
            (dict(ok, cookie={"name": "swg_admin_session", "value": ""}), "job.cookie needs a name and a value"),
            (dict(ok, base="https://user:pw@127.0.0.1:1"), "must not carry credentials"),
            (dict(ok, base="https://127.0.0.1:1/some/path"), "no path"),
            (dict(ok, steps=[{"op": "click", "name": "("}]), "not a regular expression"),
            (dict(ok, steps=[{"op": "screenshot", "file": "relative.png"}]), "an absolute path that ends in .png"),
            (dict(ok, timeout_ms=5), "timeout_ms"),
        ]
        for job, needle in cases:
            with self.subTest(needle=needle):
                p, res = self.hook(job)
                self.assertEqual(p.returncode, 2, res)
                self.assertIs(res["ok"], False)
                self.assertIn(needle, res["error"])
        self.assertEqual(f.state.events, [], "a bad job must not reach the console")

    def test_hook_after_a_page_that_did_not_open(self):
        f = self.start("fixed")
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/console-hangup"}, {"op": "click", "name": "^add a rule$"},
                                         {"op": "text"}, {"op": "goto", "path": "/rules"}, {"op": "text"}]))
        self.assertEqual(p.returncode, 0, p.stderr)
        st = res["steps"]
        self.assertEqual([s["ok"] for s in st], [False, False, False, True, True], st)
        self.assertIn("the page did not open", st[0]["error"])
        self.assertIn("skipped", st[1]["error"])
        self.assertIn("skipped", st[2]["error"])
        self.assertIn("Add a rule", st[4]["text"])
        # A page the console answers with an error status is not "ok" either.
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/no-such-page"}]))
        self.assertIs(res["steps"][0]["ok"], False)
        self.assertIn("the page answered 404", res["steps"][0]["error"])

    def test_hook_says_which_chromium(self):
        f = self.start("fixed")
        p, res = self.hook(self.job(f, [{"op": "goto", "path": "/rules"}]))
        used = res["browser"]
        self.assertTrue(Path(used["path"]).is_file(), used)
        self.assertTrue(used["source"])
        self.assertRegex(used["version"], r"^\d+\.")
        self.assertIn(f"audit_browser: Chromium: {used['path']} ({used['source']})", p.stderr)
        # An explicit choice wins and is named; a wrong one is an error, not a silent fallback.
        p, res = self.hook("", env={"CHROME_BIN": used["path"]}, argv=["--find-browser"])
        self.assertEqual(res["browser"], {"source": "environment variable CHROME_BIN", "path": used["path"]})
        p, res = self.hook(self.job(f, [{"op": "text"}]), env={"PLAYWRIGHT_CHROMIUM_EXECUTABLE": str(self.tmp / "no-chrome")})
        self.assertEqual((p.returncode, res["ok"]), (1, False))
        self.assertIn("PLAYWRIGHT_CHROMIUM_EXECUTABLE names", res["error"])
        self.assertIn("not an executable file", res["error"])


class TestRealHookGate(unittest.TestCase):
    """When the real-browser tests skip, and when they must fail instead."""

    def test_skip_names_the_reason_and_require_live_fails(self):
        with self.assertRaises(unittest.SkipTest) as cm:
            real_hook_gate("no Chromium found. Tried: ...", require_live=False)
        self.assertIn("no Chromium found", str(cm.exception))
        with self.assertRaises(RuntimeError) as cm:
            real_hook_gate("no Chromium found. Tried: ...", require_live=True)
        self.assertNotIsInstance(cm.exception, unittest.SkipTest)
        self.assertIn("AMASTAN_REQUIRE_LIVE=1", str(cm.exception))
        self.assertIsNone(real_hook_gate("", require_live=True))

    def test_no_chromium_is_found_out_and_said(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not on PATH")
        if real_hook_unavailable().startswith("playwright-core not found"):
            self.skipTest("playwright-core is not installed: the Chromium search cannot be reached")
        empty = Path(tempfile.mkdtemp(prefix="audit-regress-nochrome-"))
        self.addCleanup(shutil.rmtree, empty, ignore_errors=True)
        os.symlink(node, empty / "node")
        env = hook_env({"PATH": str(empty), "PLAYWRIGHT_BROWSERS_PATH": str(empty)})
        for name in ("PLAYWRIGHT_CHROMIUM_EXECUTABLE", "CHROME_BIN"):
            env.pop(name, None)
        why = real_hook_unavailable(env)
        self.assertIn("no Chromium found", why)
        for tried in ("PLAYWRIGHT_CHROMIUM_EXECUTABLE (not set)", "CHROME_BIN (not set)", "playwright-core's browser", "on PATH (none)"):
            self.assertIn(tried, why)


if __name__ == "__main__":
    unittest.main(verbosity=2)
