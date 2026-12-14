#!/usr/bin/env python3
"""W3-PF35 (CTO): five checks that answered "cannot decide" on a correct product in proof attempt 27.

Each check passed on attempts 23-26 and was tightened by pf34 in a way the real product cannot meet:

* R15 - the appeal answer is localized (fr on attempt 27); the English-only wording test missed it.
* R16 - internal destinations are refused by the destination guard BEFORE the Wasm filter
  (config/envoy-a.yaml.tmpl __AMASTAN_PROXY_DEST_GUARD__ precedes the wasm filter), so they never get an
  Activity row. Requiring one can never be met.
* R27 - the product refuses an un-INCR-able policy_generation before the atomic swap with 400
  "Restore refused, nothing was changed" (sidecar/app/backup_api.py _assert_generation_incrable, the F-187 fix).
* R33 - for the auditor /test-site and /backup render RequireRole's role-denied notice, which has no <h1>.
* R39 - opening a second host ends the same user's session on another host
  (sidecar/app/rbi_service.py _end_other_host_sessions), so session 1 must be read before session 2 exists.

Every test runs the real check code. Negatives stay FAIL; positives are the real product's answers.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= tests/productization/vm/test_audit_regressions_pf35.py
"""
from __future__ import annotations

import datetime as dt
import html
import importlib.util
import inspect
import json
import sys
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402


def _sidecar_appeal_ok() -> dict[str, str]:
    path = REPO / "sidecar" / "app" / "block_page_i18n" / "strings.py"
    spec = importlib.util.spec_from_file_location("bp_strings_pf35", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    table = next(v for v in vars(mod).values()
                 if isinstance(v, dict) and v and all(isinstance(x, dict) and "appeal_ok" in x for x in v.values()))
    return {lang: d["appeal_ok"] for lang, d in table.items()}


# ---------------- R15: the appeal answer in any of the product's languages ----------------
class R15AppealRecordedLocalized(unittest.TestCase):
    def test_harness_list_matches_the_product_strings(self):
        self.assertEqual(sorted(ar.APPEAL_OK_TEXTS), sorted(_sidecar_appeal_ok().values()))

    def test_positive_french_answer_attempt27(self):
        fr = _sidecar_appeal_ok()["fr-FR"]
        page = f'<!DOCTYPE html> <html lang="fr"><body><p>{html.escape(fr)}</p></body></html>'
        self.assertTrue(ar._appeal_recorded(page))

    def test_positive_every_language_even_html_escaped(self):
        for lang, text in _sidecar_appeal_ok().items():
            with self.subTest(lang=lang):
                page = "<html><body><strong>" + html.escape(text).replace("é", "&eacute;") + "</strong></body></html>"
                self.assertTrue(ar._appeal_recorded(page))

    def test_negative_a_page_that_only_says_appeal(self):
        # The old regex took any 2xx body containing "appeal" (e.g. the form re-rendered) as recorded.
        self.assertFalse(ar._appeal_recorded('<form action="/appeal"><button>Submit appeal</button></form>'))
        self.assertFalse(ar._appeal_recorded(""))


# ---------------- R16: no internal row is required ----------------
SINCE = dt.datetime(2026, 12, 14, 10, 0, tzinfo=dt.timezone.utc)


def _row(host, verdict, minute=5):
    return {"timestamp": f"2026-12-14T10:{minute:02d}:00Z", "destination": host, "verdict": verdict}


class _R16Ctx:
    def __init__(self, rows):
        self.rows = rows
        self.args = types.SimpleNamespace(log_wait=0)

    def admin(self, method, path, body=None, auth=None):
        return types.SimpleNamespace(status=200, json=lambda: {"items": self.rows, "has_more": False})


class R16NoInternalRowRequired(unittest.TestCase):
    INTERNAL = {"127.0.0.1", "10.0.0.78"}
    FLUSH = "regress-r16-flush-ab12.example"

    def test_positive_flush_row_and_no_internal_rows_attempt27(self):
        res = ar._r16_decide_after_flush(_R16Ctx([_row(self.FLUSH, "allow")]), None, SINCE, self.INTERNAL, self.FLUSH)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("refused before the filter", res.detail)

    def test_negative_internal_allow_still_fails(self):
        rows = [_row(self.FLUSH, "allow"), _row("10.0.0.78", "allow")]
        res = ar._r16_decide_after_flush(_R16Ctx(rows), None, SINCE, self.INTERNAL, self.FLUSH)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("Allow for internal", res.detail)

    def test_negative_no_flush_row_still_cannot_decide(self):
        res = ar._r16_decide_after_flush(_R16Ctx([]), None, SINCE, self.INTERNAL, self.FLUSH)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)


# ---------------- R27: a pre-swap refusal tied to the armed trap ----------------
PRE_SWAP = ("Restore refused, nothing was changed: policy_generation is not an integer; "
            "INCR would fail after the swap")


class R27PreSwapRefusal(unittest.TestCase):
    def test_positive_product_answer_attempt27(self):
        res = ar._decide_r27_refusal(400, PRE_SWAP, write_trap=True)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("before the swap", res.detail)

    def test_positive_exec_time_failure(self):
        res = ar._decide_r27_refusal(503, "Restore failed, nothing was changed: ResponseError: value is not an integer",
                                     write_trap=True)
        self.assertEqual(res.status, "PASS", res.detail)

    def test_negative_trap_not_armed(self):
        res = ar._decide_r27_refusal(400, PRE_SWAP, write_trap=False)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("not armed", res.detail)

    def test_negative_other_pre_swap_refusal(self):
        res = ar._decide_r27_refusal(400, "Restore refused, nothing was changed: blocklist has Redis type 'hash', need 'set'",
                                     write_trap=True)
        self.assertEqual(res.status, "FAIL", res.detail)

    def test_negative_400_without_nothing_changed(self):
        res = ar._decide_r27_refusal(400, "policy_generation is not an integer", write_trap=True)
        self.assertEqual(res.status, "FAIL", res.detail)

    def test_negative_unrelated_refusals(self):
        for st, detail in ((403, "Forbidden"), (422, "policy_generation"), (409, "busy"), (429, "slow down"),
                           (503, "Service unavailable")):
            with self.subTest(status=st):
                self.assertEqual(ar._decide_r27_refusal(st, detail, write_trap=True).status, "FAIL")


# ---------------- R33: the role-denied page counts as rendered ----------------
class _R33Ctx:
    def __init__(self, *, auditor_ready="role_denied", auditor_count=0, admin_ready="heading"):
        self.browser_cmd = "stub"
        self.auditor_ready, self.auditor_count, self.admin_ready = auditor_ready, auditor_count, admin_ready

    def fresh_session(self, role):
        return "auditor-session"

    def super_session(self):
        return "admin-session"

    def admin(self, method, path, body=None, auth=None):
        return types.SimpleNamespace(status=403, text="")

    def browser(self, auth, steps, roles=None):
        admin = auth == "admin-session"
        out, url = [], ""
        for st in steps:
            op = st["op"]
            if op == "goto":
                url = "https://console.example" + st["path"]
                out.append({"ok": True, "url": url})
            elif op == "ready":
                v = self.admin_ready if admin else self.auditor_ready
                out.append({"ok": True, "url": url, "value": v} if v else
                           {"ok": False, "url": url, "error": "the page heading never became visible"})
            elif op == "find":
                out.append({"ok": True, "value": 1 if admin else self.auditor_count})
            else:
                out.append({"ok": True, "url": url, "text": "This page is not allowed for your role" if not admin else "Page"})
        return out


class R33RoleDeniedPage(unittest.TestCase):
    def test_positive_auditor_sees_the_role_denied_notice_attempt27(self):
        res = ar.r33(_R33Ctx())
        self.assertEqual(res.status, "PASS", res.detail)

    def test_negative_nothing_rendered_is_still_cannot_decide(self):
        res = ar.r33(_R33Ctx(auditor_ready=None))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("never rendered", res.detail)

    def test_negative_admin_role_denied_is_cannot_decide(self):
        res = ar.r33(_R33Ctx(admin_ready="role_denied"))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_negative_control_beside_a_denied_notice_fails(self):
        res = ar.r33(_R33Ctx(auditor_count=1))
        self.assertEqual(res.status, "FAIL", res.detail)

    def test_browser_ready_op_accepts_only_the_role_denied_title(self):
        src = (HERE / "audit_browser.cjs").read_text(encoding="utf-8")
        start = src.index("case 'ready':")
        body = src[start:src.index("case 'find':", start)]
        self.assertIn("This page is not allowed for your role", body)
        self.assertIn("role_denied", body)
        self.assertIn('[role="alert"]', body)


# ---------------- R39: read session 1 before session 2 exists ----------------
def _pol(url):
    return json.dumps({"policies": {"Homepage": {"URL": url, "Locked": True}}})


H1, H2 = "one.example", "two.example"


class R39SessionOneReadFirst(unittest.TestCase):
    def decide(self, out):
        return ar._decide_r39(h1=H1, h2=H2, id1="s1", id2="s2", box_out=out)

    def test_positive_session_one_ended_by_the_second_attempt27(self):
        out = ["SID1 s1", f"POLICIES1 {_pol(f'https://{H1}/')}",
               "NOSESSION 1b", "SID2 s2", f"POLICIES2 {_pol(f'https://{H2}/')}"]
        res = self.decide(out)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("ended", res.detail)

    def test_positive_session_one_still_open_on_h1(self):
        out = ["SID1 s1", f"POLICIES1 {_pol(f'https://{H1}/')}", "SID1b s1", f"POLICIES1b {_pol(f'https://{H1}/')}",
               "SID2 s2", f"POLICIES2 {_pol(f'https://{H2}/')}"]
        self.assertEqual(self.decide(out).status, "PASS")

    def test_negative_session_one_retargeted_to_h2(self):
        out = ["SID1 s1", f"POLICIES1 {_pol(f'https://{H1}/')}", "SID1b s1", f"POLICIES1b {_pol(f'https://{H2}/')}",
               "SID2 s2", f"POLICIES2 {_pol(f'https://{H2}/')}"]
        res = self.decide(out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("F-048", res.detail)

    def test_negative_second_session_opens_h1(self):
        out = ["SID1 s1", f"POLICIES1 {_pol(f'https://{H1}/')}", "NOSESSION 1b",
               "SID2 s2", f"POLICIES2 {_pol(f'https://{H1}/')}"]
        res = self.decide(out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("F-048", res.detail)

    def test_negative_session_two_missing_is_cannot_decide(self):
        out = ["SID1 s1", f"POLICIES1 {_pol(f'https://{H1}/')}", "NOSESSION 1b", "NOSESSION 2"]
        res = self.decide(out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_negative_session_one_missing_before_is_cannot_decide(self):
        out = ["NOSESSION 1", "NOSESSION 1b", "SID2 s2", f"POLICIES2 {_pol(f'https://{H2}/')}"]
        res = self.decide(out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_negative_session_one_after_not_probed_is_cannot_decide(self):
        out = ["SID1 s1", f"POLICIES1 {_pol(f'https://{H1}/')}", "SID2 s2", f"POLICIES2 {_pol(f'https://{H2}/')}"]
        res = self.decide(out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_r39_reads_session_one_before_creating_session_two(self):
        src = inspect.getsource(ar.r39)
        first_probe = src.index('_r39_probe_script(("1", id1))')
        second_create = src.index('"url": f"https://{h2}/"')
        self.assertLess(first_probe, second_create)

    def test_probe_script_labels(self):
        s = ar._r39_probe_script(("1b", "gbl_a"), ("2", "gbl_b"))
        self.assertIn("1b:gbl_a", s)
        self.assertIn("2:gbl_b", s)


if __name__ == "__main__":
    unittest.main()
