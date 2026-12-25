//! W11 (CTO ruling W11 S5): the filter never forwards the client's `Authorization`, `Proxy-Authorization` or
//! `Cookie` to the sidecar. Its only credential is its own `classify_jwt`; with none, no sidecar call goes out and
//! each takes the path a failed dispatch takes (the fail mode, the scoped rule, the local page). The filter's log
//! lines print the normalised host only (for an unparseable authority: its byte length and a parse-error class).
//! Driven through the fake host (`host_fake.rs`): the real request path and the real outgoing calls.

use crate::bundle_response_tests::bare_root;
use crate::edge_decisions::FLUSH_AFTER_MS;
use crate::host_fake::{self as host, Call, Reply};
use crate::scoped_tests::exact_b64;
use crate::Root;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use proxy_wasm::traits::{HttpContext, RootContext};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The filter's own service token in these tests (a made-up JWT shape, not a key).
const SVC: &str = "svc-header.svc-claims.svc-signature";
/// The client's credentials as the brief writes them.
const BRIEF_CLIENT: [(&str, &str); 2] = [("Authorization", "Bearer abc"), ("Cookie", "s=1")];
/// Marked client credentials: `zq9x` is in no hex id, no JSON key and no log word.
const MARK: &str = "zq9x";
const MARKED_CLIENT: [(&str, &str); 3] = [
    ("authorization", "Bearer zq9x-client-token"),
    ("proxy-authorization", "Basic zq9x-proxy-creds"),
    ("cookie", "session=zq9x-cookie"),
];
/// The secret part of a userinfo authority (`u5er:pw9k@host`).
const USERINFO_MARK: &str = "pw9k";
const EMPTY_JWT_LINE: &str = "classify_jwt empty; sidecar calls will fail";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sc {
    PlainClassify,
    PlainUploadInlineTap,
    StreamTapOnL1Allow,
    ConnectClassify,
    ConnectL1BlockAudit,
    EdgeBlockPage,
    EdgeDecisionBatch,
    BundleFetch,
    ScopedFallbackAllow,
    ScopedFallbackBlock,
    ConnectUserinfo,
    PlainUserinfo,
}

const ALL: [Sc; 12] = [
    Sc::PlainClassify,
    Sc::PlainUploadInlineTap,
    Sc::StreamTapOnL1Allow,
    Sc::ConnectClassify,
    Sc::ConnectL1BlockAudit,
    Sc::EdgeBlockPage,
    Sc::EdgeDecisionBatch,
    Sc::BundleFetch,
    Sc::ScopedFallbackAllow,
    Sc::ScopedFallbackBlock,
    Sc::ConnectUserinfo,
    Sc::PlainUserinfo,
];

/// The sidecar paths each scenario calls when the filter has its token and the sidecar answers.
fn paths_with_a_token(sc: Sc) -> &'static [&'static str] {
    match sc {
        Sc::PlainClassify | Sc::ScopedFallbackAllow | Sc::ScopedFallbackBlock | Sc::PlainUserinfo => &["/classify"],
        Sc::PlainUploadInlineTap => &["/classify/fast", "/dlp/tap/chunk"],
        Sc::StreamTapOnL1Allow => &["/dlp/tap/enqueue"],
        Sc::ConnectClassify | Sc::ConnectUserinfo => &["/classify/fast", "/audit/tunnel"],
        Sc::ConnectL1BlockAudit => &["/audit/tunnel"],
        Sc::EdgeBlockPage => &["/block-page"],
        Sc::EdgeDecisionBatch => &["/audit/edge-decisions"],
        Sc::BundleFetch => &["/edge-policy/bundle"],
    }
}

#[derive(Clone, Copy)]
struct Cfg {
    jwt: &'static str,
    fail_open: bool,
    enforce: bool,
    stream_tap: bool,
    tls_inspect: bool,
}

impl Cfg {
    fn new(jwt: &'static str, fail_open: bool) -> Self {
        Cfg { jwt, fail_open, enforce: false, stream_tap: false, tls_inspect: false }
    }

    fn bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "policy_dir": "/nonexistent/w11-no-client-auth",
            "shadow": false,
            "enforce": self.enforce,
            "fail_open": self.fail_open,
            "classify_jwt": self.jwt,
            "dlp_tap_redis_stream": self.stream_tap,
            "tls_inspect": self.tls_inspect,
            "policy_bundle": bundle(),
        })
        .to_string()
        .into_bytes()
    }
}

fn empty_suffix_b64() -> String {
    let mut out = b"SWGSUF1\0".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(std::iter::repeat_n(0u8, 14));
    B64.encode(out)
}

/// Lists: `blocked.test` blocked, `allowed.test` allowed; scoped `scoped-allow.test` (fallback allow) and
/// `scoped-block.test` (fallback block).
fn bundle() -> String {
    serde_json::json!({
        "version": 9,
        "suffix_b64": empty_suffix_b64(),
        "block_exact": ["blocked.test"],
        "allow_exact": ["allowed.test"],
        "scoped_exact_b64": exact_b64(&["scoped-allow.test", "scoped-block.test"]),
        "scoped_rev": 3,
        "scoped_fallback": {"scoped-allow.test": "allow", "scoped-block.test": "block"},
    })
    .to_string()
}

fn configure(cfg: Cfg) -> Root {
    let bytes = cfg.bytes();
    host::set_plugin_config(&bytes);
    let mut root = bare_root(None);
    assert!(root.on_configure(bytes.len()));
    root
}

#[derive(Debug)]
struct Outcome {
    actions: Vec<String>,
    calls: Vec<Call>,
    replies: Vec<Reply>,
    resumed: u32,
    request_headers: Vec<(String, String)>,
    queued: Vec<Vec<u8>>,
    logs: Vec<String>,
}

impl Outcome {
    /// What the request saw (its answer, whether it went on, the headers it went on with): the part a failed
    /// dispatch and a missing token must agree on.
    fn seen_by_the_request(&self) -> (Vec<String>, Vec<Reply>, u32, Vec<(String, String)>) {
        let mut headers = self.request_headers.clone();
        headers.sort();
        (self.actions.clone(), self.replies.clone(), self.resumed, headers)
    }

    fn paths(&self) -> Vec<&str> {
        self.calls.iter().map(Call::path).collect()
    }
}

const CLASSIFY_ALLOW: &str = r#"{"verdict":"allow","score":0.1}"#;
const CLASSIFY_ALLOW_INSPECT: &str = r#"{"verdict":"allow","score":0.1,"inspect":true}"#;
const BLOCK_PAGE: &str = r#"{"block_html":"<!DOCTYPE html><html><body>sidecar page</body></html>"}"#;

/// Answer every call the stream made (and the calls those answers make), as a healthy sidecar would.
fn answer_calls(f: &mut dyn HttpContext, classify_answer: &str) {
    let mut done = 0;
    for _ in 0..8 {
        let calls = host::calls();
        if done >= calls.len() {
            return;
        }
        for c in &calls[done..] {
            done += 1;
            if c.refused {
                continue;
            }
            let body = match c.path() {
                "/classify" | "/classify/fast" => classify_answer,
                "/block-page" => BLOCK_PAGE,
                "/audit/tunnel" => r#"{"ok":true}"#,
                "/dlp/tap/chunk" => r#"{"verdict":"allow"}"#,
                _ => continue,
            };
            host::set_call_response("200", body.as_bytes());
            f.on_http_call_response(c.token, 1, body.len(), 0);
        }
    }
}

/// One request (or the root's own call) on a fresh host; `answer` makes the sidecar answer every call.
fn run_with(sc: Sc, mut cfg: Cfg, client: &[(&str, &str)], answer: bool, refuse: bool) -> Outcome {
    host::reset();
    let (mut req, body): (Vec<(&str, &str)>, Option<&[u8]>) = match sc {
        Sc::PlainClassify => (plain("unlisted.test", "/page"), None),
        Sc::PlainUploadInlineTap => (
            [plain("unlisted.test", "/upload"), vec![
                (":method", "POST"),
                ("content-length", "100000"),
                ("content-type", "text/plain"),
            ]]
            .concat(),
            Some(b"name=report&total=42"),
        ),
        Sc::StreamTapOnL1Allow => {
            cfg.enforce = true;
            cfg.stream_tap = true;
            (
                [plain("allowed.test", "/api"), vec![(":method", "POST"), ("content-type", "application/json")]].concat(),
                Some(br#"{"note":"quarterly figures"}"#),
            )
        }
        Sc::ConnectClassify => (connect("unlisted.test:443"), None),
        Sc::ConnectL1BlockAudit => (connect("blocked.test:443"), None),
        Sc::EdgeBlockPage => (plain("blocked.test", "/"), None),
        Sc::EdgeDecisionBatch => ([plain("blocked.test", "/"), vec![("sec-fetch-mode", "no-cors")]].concat(), None),
        Sc::BundleFetch => (Vec::new(), None),
        Sc::ScopedFallbackAllow => (plain("scoped-allow.test", "/"), None),
        Sc::ScopedFallbackBlock => (plain("scoped-block.test", "/"), None),
        Sc::ConnectUserinfo => (connect("u5er:pw9k@unlisted.test:443"), None),
        Sc::PlainUserinfo => (plain("u5er:pw9k@unlisted.test", "/page"), None),
    };
    let mut root = configure(cfg);
    host::refuse_calls(refuse);
    let mut actions = Vec::new();
    if sc == Sc::BundleFetch {
        root.dispatch_policy_bundle_fetch();
    } else {
        // A later `:method` wins (the upload scenarios override GET).
        dedupe_method(&mut req);
        req.extend_from_slice(client);
        host::set_request_headers(&req);
        host::set_property(&["source", "address"], b"192.0.2.50:51000");
        let mut f = root.create_http_context(7).expect("http context");
        actions.push(format!("headers {:?}", f.on_http_request_headers(req.len(), body.is_none())));
        if let Some(b) = body {
            host::set_request_body(b);
            actions.push(format!("body {:?}", f.on_http_request_body(b.len(), true)));
        }
        if answer {
            answer_calls(&mut *f, CLASSIFY_ALLOW);
        }
        f.on_log();
        if sc == Sc::EdgeDecisionBatch {
            root.drain_edge_queue(1_000);
            root.flush_edge_decisions_if_due(1_000 + FLUSH_AFTER_MS);
        }
    }
    Outcome {
        actions,
        calls: host::calls(),
        replies: host::replies(),
        resumed: host::resumed(),
        request_headers: host::request_headers(),
        queued: host::queued_items(),
        logs: host::logs().into_iter().map(|(_, l)| l).collect(),
    }
}

fn run(sc: Sc, jwt: &'static str, fail_open: bool, client: &[(&str, &str)]) -> Outcome {
    run_with(sc, Cfg::new(jwt, fail_open), client, true, false)
}

fn plain<'a>(authority: &'a str, path: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![(":method", "GET"), (":authority", authority), (":path", path), (":scheme", "http")]
}

fn connect(authority: &str) -> Vec<(&str, &str)> {
    vec![(":method", "CONNECT"), (":authority", authority)]
}

fn dedupe_method(req: &mut Vec<(&str, &str)>) {
    if let Some(last) = req.iter().rposition(|(k, _)| *k == ":method") {
        let keep = req[last];
        req.retain(|(k, _)| *k != ":method");
        req.insert(0, keep);
    }
}

fn json_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| json_strings(x, out)),
        Value::Object(m) => m.iter().for_each(|(k, x)| {
            out.push(k.clone());
            json_strings(x, out)
        }),
        _ => {}
    }
}

/// No call carries any of `needles` (upstream, any header name or value, the body), no JSON string in a body is
/// one of `exact`, no call carries a `cookie` or `proxy-authorization` header, and an `authorization` header or a
/// body `jwt_token` is only ever the filter's own token.
fn assert_no_client_credential(calls: &[Call], needles: &[&str], exact: &[&str], what: &str) {
    for c in calls {
        let body = String::from_utf8_lossy(&c.body);
        for n in needles {
            assert!(!c.upstream.contains(n), "{what}: {} upstream carries {n:?}", c.path());
            for (k, v) in &c.headers {
                assert!(!k.contains(n) && !v.contains(n), "{what}: {} header {k} carries {n:?}", c.path());
            }
            assert!(!body.contains(n), "{what}: {} body carries {n:?}: {body}", c.path());
        }
        for (k, v) in &c.headers {
            let k = k.to_ascii_lowercase();
            assert!(k != "cookie" && k != "proxy-authorization", "{what}: {} sends a {k} header", c.path());
            if k == "authorization" {
                assert_eq!(v, &format!("Bearer {SVC}"), "{what}: {} authorization header", c.path());
            }
        }
        if let Some(v) = c.json() {
            let mut strings = Vec::new();
            json_strings(&v, &mut strings);
            for s in &strings {
                assert!(!exact.contains(&s.as_str()), "{what}: {} body has the string {s:?}", c.path());
            }
            if let Some(t) = v.get("jwt_token") {
                assert_eq!(t, SVC, "{what}: {} body jwt_token", c.path());
            }
        }
    }
}

// ---- 1. classify_jwt empty: nothing of the client's goes out, and nothing goes out at all

#[test]
fn with_classify_jwt_empty_no_sidecar_call_carries_the_client_authorization_or_cookie() {
    for sc in ALL {
        for fail_open in [false, true] {
            let what = format!("{sc:?} fail_open={fail_open}");
            let o = run(sc, "", fail_open, &BRIEF_CLIENT);
            assert_no_client_credential(&o.calls, &["Bearer abc", "s=1"], &["abc", "Bearer abc"], &what);
            let o = run(sc, "", fail_open, &MARKED_CLIENT);
            assert_no_client_credential(&o.calls, &[MARK], &[], &what);
        }
    }
}

// ---- 2. classify_jwt empty: each call takes the path a failed dispatch takes

#[test]
fn with_classify_jwt_empty_each_call_takes_its_dispatch_failure_path() {
    for sc in ALL {
        for fail_open in [false, true] {
            let what = format!("{sc:?} fail_open={fail_open}");
            let empty = run(sc, "", fail_open, &BRIEF_CLIENT);
            assert!(empty.calls.is_empty(), "{what}: no sidecar call without the filter's token: {:?}", empty.paths());
            // The same request with the token, when every dispatch fails (the existing failure path).
            let failed = run_with(sc, Cfg::new(SVC, fail_open), &BRIEF_CLIENT, false, true);
            assert!(failed.calls.iter().all(|c| c.refused), "{what}");
            assert_eq!(empty.seen_by_the_request(), failed.seen_by_the_request(), "{what}");
        }
    }
}

/// The failure paths named: the fail mode for classify (plain and CONNECT), the scoped fallback, the local page.
#[test]
fn the_failure_paths_are_the_fail_mode_the_scoped_rule_and_the_local_page() {
    let degraded = |o: &Outcome| o.request_headers.iter().any(|(k, v)| k == "x-swg-degraded" && v == "1");
    let status = |o: &Outcome| o.replies.iter().map(|r| r.status).collect::<Vec<_>>();
    for sc in [Sc::PlainClassify, Sc::PlainUploadInlineTap, Sc::PlainUserinfo] {
        let closed = run(sc, "", false, &BRIEF_CLIENT);
        assert_eq!(status(&closed), [503], "{sc:?} fail closed: the unavailable page");
        let open = run(sc, "", true, &BRIEF_CLIENT);
        assert!(status(&open).is_empty() && open.resumed == 1 && degraded(&open), "{sc:?} fail open: degraded allow");
    }
    for sc in [Sc::ConnectClassify, Sc::ConnectUserinfo] {
        assert_eq!(status(&run(sc, "", false, &BRIEF_CLIENT)), [503], "{sc:?} fail closed");
        let open = run(sc, "", true, &BRIEF_CLIENT);
        assert!(open.replies.is_empty() && open.actions == ["headers Continue"], "{sc:?} fail open: the tunnel goes on");
    }
    for fail_open in [false, true] {
        let allow = run(Sc::ScopedFallbackAllow, "", fail_open, &BRIEF_CLIENT);
        assert!(allow.replies.is_empty() && allow.resumed == 1 && degraded(&allow), "scoped fallback allow");
        assert_eq!(status(&run(Sc::ScopedFallbackBlock, "", fail_open, &BRIEF_CLIENT)), [403], "scoped fallback block");
        for sc in [Sc::ConnectL1BlockAudit, Sc::EdgeBlockPage, Sc::EdgeDecisionBatch] {
            assert_eq!(status(&run(sc, "", fail_open, &BRIEF_CLIENT)), [403], "{sc:?}: the local block page");
        }
    }
    // Detect-and-alert tap: the upload goes on, nothing is sent.
    let tap = run(Sc::StreamTapOnL1Allow, "", false, &BRIEF_CLIENT);
    assert_eq!(tap.actions, ["headers Continue", "body Continue"]);
    assert!(tap.replies.is_empty());
    // The edge record of a request decided at the edge is dropped (no token), never queued for a batch.
    assert!(run(Sc::EdgeDecisionBatch, "", false, &BRIEF_CLIENT).queued.is_empty());
}

// ---- 3. classify_jwt set: every call carries it, as today, and nothing of the client's

#[test]
fn with_classify_jwt_set_every_sidecar_call_carries_it_and_nothing_of_the_client() {
    for sc in ALL {
        for fail_open in [false, true] {
            let what = format!("{sc:?} fail_open={fail_open}");
            let client: Vec<(&str, &str)> = [&BRIEF_CLIENT[..], &MARKED_CLIENT[..]].concat();
            let o = run(sc, SVC, fail_open, &client);
            assert_eq!(o.paths(), paths_with_a_token(sc), "{what}");
            assert_no_client_credential(&o.calls, &["Bearer abc", "s=1", MARK], &["abc"], &what);
            for c in &o.calls {
                match c.path() {
                    "/audit/edge-decisions" | "/edge-policy/bundle" => {
                        assert_eq!(c.header("authorization"), Some(format!("Bearer {SVC}").as_str()), "{what}")
                    }
                    // As today: the token is in the body, there is no authorization header.
                    p => assert_eq!(c.header("authorization"), None, "{what}: {p}"),
                }
                if c.path() != "/edge-policy/bundle" {
                    assert_eq!(c.json().expect("a JSON body")["jwt_token"], SVC, "{what}: {}", c.path());
                }
            }
        }
    }
}

// ---- 4. a client header named authorization (or cookie) in any case is never copied

#[test]
fn a_client_credential_header_in_any_case_or_spelling_is_never_copied() {
    const SPELLINGS: [&str; 10] = [
        "authorization",
        "Authorization",
        "AUTHORIZATION",
        "aUtHoRiZaTiOn",
        "proxy-authorization",
        "Proxy-Authorization",
        "PROXY-AUTHORIZATION",
        "cookie",
        "Cookie",
        "COOKIE",
    ];
    for name in SPELLINGS {
        for jwt in ["", SVC] {
            for sc in [Sc::PlainClassify, Sc::PlainUploadInlineTap, Sc::StreamTapOnL1Allow, Sc::ConnectClassify,
                       Sc::ConnectL1BlockAudit, Sc::EdgeBlockPage, Sc::EdgeDecisionBatch]
            {
                let o = run(sc, jwt, false, &[(name, "Bearer zq9x-spelled")]);
                assert_no_client_credential(&o.calls, &[MARK], &[], &format!("{name} jwt={:?} {sc:?}", !jwt.is_empty()));
            }
        }
    }
}

/// No request-header read in the filter names a client credential (so none can be copied anywhere), and the
/// only `authorization` literal is the filter's own header on its root calls.
#[test]
fn the_filter_reads_no_client_credential_header() {
    let src = include_str!("lib.rs");
    let mut reads = 0;
    // W11 round 2: the filter reads headers as bytes (`request_header`, `request_header_lossy`).
    for reader in [
        ".get_http_request_header(",
        ".get_http_request_header_bytes(",
        ".request_header(",
        ".request_header_lossy(",
    ] {
        for (i, _) in src.match_indices(reader) {
            let arg: String = src[i + reader.len()..].chars().take_while(|c| *c != ')').collect();
            reads += 1;
            let arg_l = arg.to_ascii_lowercase();
            assert!(!arg_l.contains("authorization") && !arg_l.contains("cookie"), "lib.rs reads the client's {arg}");
        }
    }
    assert!(reads > 10, "the scan saw the filter's header reads ({reads})");
    for (n, line) in src.lines().enumerate() {
        let l = line.to_ascii_lowercase();
        for lit in ["\"cookie\"", "\"proxy-authorization\""] {
            assert!(!l.contains(lit), "lib.rs:{}: {}", n + 1, line.trim());
        }
        if l.contains("\"authorization\"") {
            assert!(line.contains("(\"authorization\", auth_header.as_str())"), "lib.rs:{}: {}", n + 1, line.trim());
        }
    }
}

// ---- 5. once per configure

fn empty_jwt_lines() -> usize {
    host::logs().iter().filter(|(_, l)| l == EMPTY_JWT_LINE).count()
}

#[test]
fn an_empty_classify_jwt_is_said_once_per_configure() {
    for raw in [Cfg::new("", false).bytes(), b"{not json".to_vec()] {
        host::reset();
        host::set_plugin_config(&raw);
        let mut root = bare_root(None);
        assert!(root.on_configure(raw.len()));
        assert_eq!(empty_jwt_lines(), 1);
        assert!(root.on_configure(raw.len()));
        assert_eq!(empty_jwt_lines(), 2, "once per configure");
        // Requests and root ticks never say it again.
        host::set_request_headers(&plain("unlisted.test", "/"));
        let mut f = root.create_http_context(3).expect("http context");
        f.on_http_request_headers(4, true);
        f.on_log();
        root.dispatch_policy_bundle_fetch();
        root.flush_edge_decisions_if_due(1_000_000);
        assert_eq!(empty_jwt_lines(), 2);
        assert!(host::calls().is_empty());
        assert!(!host::logs().iter().any(|(_, l)| l.contains("HTTP bundle refresh disabled")));
    }
    // No configuration at all is an empty token too.
    host::reset();
    let mut root = bare_root(None);
    assert!(root.on_configure(0));
    assert_eq!(empty_jwt_lines(), 1);
    // With the token: never.
    host::reset();
    configure(Cfg::new(SVC, false));
    assert_eq!(empty_jwt_lines(), 0);
}

// ---- 6. the filter's own log lines

/// The 2615 path (s5 head): a CONNECT authority the edge cannot parse is refused, and its log line says its byte
/// length and the parse-error class, never its bytes (grok P3 on W11-S05).
#[test]
fn a_refused_unparseable_connect_authority_logs_its_length_and_class_only() {
    let cases = [
        ("u5er:pw9k@[::1", "bad_ipv6"),
        ("u5er:pw9k@[zz]", "bad_ipv6"),
        ("u5er:pw9k@[::1]x", "bad_ipv6"),
        ("u5er:pw9k@host.test:99999", "bad_port"),
        ("u5er:pw9k@host.test:", "bad_port"),
        ("u5er:pw9k@", "empty_host"),
        ("u5er:pw9k@:443", "empty_host"),
        ("@pw9k.test:443", "empty_userinfo"),
        ("u5er:pw9k@ho%73t.test:443", "percent"),
        ("u5er%3Apw9k%40host.test:443", "percent"),
        ("u5er:pw9k@host\u{7}.test:443", "control_char"),
    ];
    for jwt in ["", SVC] {
        for (authority, class) in cases {
            host::reset();
            let root = configure(Cfg::new(jwt, false));
            host::set_request_headers(&connect(authority));
            let mut f = root.create_http_context(5).expect("http context");
            f.on_http_request_headers(2, true);
            f.on_log();
            let replies = host::replies();
            assert_eq!(replies.len(), 1, "{authority:?}");
            assert_eq!(replies[0].status, 403, "{authority:?}: refused");
            assert!(host::calls().is_empty(), "{authority:?}: never reaches the sidecar");
            let logs = host::logs();
            let want = format!(
                "CONNECT refused before classification: unparseable authority len={} class={class}",
                authority.len()
            );
            assert!(logs.iter().any(|(_, l)| *l == want), "{authority:?}: {logs:?}");
            for (_, l) in &logs {
                assert!(!l.contains(USERINFO_MARK) && !l.contains("u5er"), "{authority:?} reached a log line: {l}");
            }
        }
    }
}

/// Every filter log line that prints an authority, a URL or a host prints the normalised host: no userinfo, no
/// percent-encoded name, no path or query, no client credential, on every path these requests take.
#[test]
fn no_log_line_prints_a_raw_authority_a_url_or_a_client_credential() {
    let authorities = ["u5er:pw9k@unlisted.test", "u5er%3Apw9k%40unlisted.test", "u5er:pw9k@blocked.test"];
    let check = |what: &str, o: &Outcome| {
        for l in &o.logs {
            for n in [USERINFO_MARK, "u5er", MARK, "Bearer abc", "q9tok"] {
                assert!(!l.contains(n), "{what}: {n:?} in the log line {l:?}");
            }
        }
    };
    for jwt in ["", SVC] {
        for fail_open in [false, true] {
            for sc in ALL {
                let client: Vec<(&str, &str)> = [&BRIEF_CLIENT[..], &MARKED_CLIENT[..]].concat();
                check(&format!("{sc:?}"), &run(sc, jwt, fail_open, &client));
            }
            for authority in authorities {
                for (enforce, tls_inspect) in [(false, false), (true, true)] {
                    let mut cfg = Cfg::new(jwt, fail_open);
                    cfg.enforce = enforce;
                    cfg.tls_inspect = tls_inspect;
                    let what = format!("{authority:?} jwt={} enforce={enforce}", !jwt.is_empty());
                    check(&what, &request_logs(cfg, &plain(authority, "/p?q9tok=1"), None, CLASSIFY_ALLOW));
                    check(&what, &request_logs(cfg, &[plain(authority, "/up?q9tok=1"), vec![(":method", "POST"), ("content-length", "100000")]].concat(), None, CLASSIFY_ALLOW));
                    let with_port = format!("{authority}:443");
                    check(&what, &request_logs(cfg, &connect(&with_port), None, CLASSIFY_ALLOW_INSPECT));
                    // A TLS server name that differs from the authority (SNI/Host mismatch line).
                    check(&what, &request_logs(cfg, &plain(authority, "/p?q9tok=1"), Some("other.test"), CLASSIFY_ALLOW));
                    // A drill marker on an untagged request (its refusal line names the host).
                    check(&what, &request_logs(cfg, &[plain(authority, "/p?q9tok=1"), vec![("amastan-drill", "x")]].concat(), None, CLASSIFY_ALLOW));
                }
            }
        }
    }
}

/// The sidecar's answer is not printed: it can carry a URL (an RBI redirect, a page) with a path and a query.
#[test]
fn the_sidecar_answer_is_not_printed() {
    let answer = r#"{"verdict":"rbi","score":0.9,"redirect_url":"https://rbi.test/s?target=http%3A%2F%2Fu5er%3Apw9k%40unlisted.test%2Fq9tok"}"#;
    for fail_open in [false, true] {
        let o = request_logs(Cfg::new(SVC, fail_open), &plain("unlisted.test", "/p"), None, answer);
        assert_eq!(o.paths(), ["/classify"]);
        assert!(o.logs.iter().any(|l| l.starts_with("Verdict: rbi")), "{:?}", o.logs);
        for l in &o.logs {
            for n in ["rbi.test", "q9tok", USERINFO_MARK, "redirect_url"] {
                assert!(!l.contains(n), "{n:?} in the log line {l:?}");
            }
        }
    }
}

/// One request with the logs it wrote; `sni` sets `connection.requested_server_name`.
fn request_logs(cfg: Cfg, req: &[(&str, &str)], sni: Option<&str>, classify_answer: &str) -> Outcome {
    host::reset();
    let root = configure(cfg);
    let mut req = req.to_vec();
    dedupe_method(&mut req);
    host::set_request_headers(&req);
    host::set_property(&["source", "address"], b"192.0.2.50:51000");
    if let Some(name) = sni {
        host::set_property(&["connection", "requested_server_name"], name.as_bytes());
    }
    let mut f = root.create_http_context(9).expect("http context");
    f.on_http_request_headers(req.len(), true);
    answer_calls(&mut *f, classify_answer);
    f.on_log();
    Outcome {
        actions: Vec::new(),
        calls: host::calls(),
        replies: host::replies(),
        resumed: host::resumed(),
        request_headers: host::request_headers(),
        queued: host::queued_items(),
        logs: host::logs().into_iter().map(|(_, l)| l).collect(),
    }
}

// ---- 7. equivalence: with classify_jwt set, the calls and the answers are the parent's (4aa445dc9)

fn scrub(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if k == "record_id" && x.is_string() {
                    *x = Value::from("<record_id>");
                } else {
                    scrub(x);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(scrub),
        _ => {}
    }
}

fn body_text(b: &[u8]) -> String {
    match serde_json::from_slice::<Value>(b) {
        Ok(mut v) => {
            scrub(&mut v);
            v.to_string()
        }
        Err(_) => format!("raw {:?}", String::from_utf8_lossy(b)),
    }
}

fn short_sha(b: &[u8]) -> String {
    Sha256::digest(b).iter().take(8).map(|x| format!("{x:02x}")).collect()
}

/// Everything the filter sent and answered, with the per-worker record id masked.
fn transcript() -> String {
    let mut s = String::new();
    let client: Vec<(&str, &str)> = [&BRIEF_CLIENT[..], &MARKED_CLIENT[..]].concat();
    for sc in ALL {
        for fail_open in [false, true] {
            let o = run(sc, SVC, fail_open, &client);
            s += &format!("== {sc:?} fail_open={fail_open}\n");
            for a in &o.actions {
                s += &format!("action {a}\n");
            }
            for c in &o.calls {
                s += &format!("call {} timeout_ms={} refused={}\n", c.upstream, c.timeout_ms, c.refused);
                for (k, v) in &c.headers {
                    s += &format!("  header {k}: {v}\n");
                }
                s += &format!("  body {}\n", body_text(&c.body));
            }
            for r in &o.replies {
                s += &format!("reply {} body_sha256_8={}\n", r.status, short_sha(&r.body));
                for (k, v) in &r.headers {
                    s += &format!("  header {k}: {v}\n");
                }
            }
            s += &format!("resumed {}\n", o.resumed);
            let mut headers = o.request_headers.clone();
            headers.sort();
            for (k, v) in headers {
                s += &format!("request {k}: {v}\n");
            }
            for q in &o.queued {
                s += &format!("queued {}\n", body_text(q));
            }
        }
    }
    s
}

/// The golden is the parent's transcript (4aa445dc9 filter, these scenarios), printed by `print_the_transcript`.
#[test]
fn with_classify_jwt_set_the_calls_and_answers_equal_the_parents() {
    let golden = include_str!("no_client_auth_golden.txt");
    let now = transcript();
    if now != golden {
        let line = now.lines().zip(golden.lines()).position(|(a, b)| a != b);
        panic!(
            "transcript differs from the parent's at line {:?}: now {:?} / parent {:?} (lines {} / {})",
            line.map(|n| n + 1),
            line.and_then(|n| now.lines().nth(n)),
            line.and_then(|n| golden.lines().nth(n)),
            now.lines().count(),
            golden.lines().count()
        );
    }
}

#[test]
#[ignore = "prints the transcript; run on the parent to write no_client_auth_golden.txt"]
fn print_the_transcript() {
    print!("{}", transcript());
}
