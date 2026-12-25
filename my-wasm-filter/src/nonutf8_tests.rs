//! W11 round 2 (CTO ruling W11 HEADS, item 3): a header value that is not UTF-8 (a client may send any byte, for
//! example 0xFF) must not stop the filter. The SDK's string getters unwrap the UTF-8 decode and panic, which traps
//! the Wasm VM. Expected: a non-UTF-8 `:authority` is refused by the parse gate (class `bad_utf8`); a header whose
//! presence is a gate (`upgrade`, the drill marker) is present and unreadable, as a value of U+FFFD is, so the gate
//! still sees it; any other header is treated as absent; the next request works. Driven through the fake host
//! (`host_fake.rs`).

use crate::bundle_response_tests::bare_root;
use crate::edge_decisions::FLUSH_AFTER_MS;
use crate::host_fake::{self as host, Reply};
use crate::Root;
use proxy_wasm::traits::{Context, HttpContext, RootContext};
use serde_json::Value;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// W11 round 2b: the fail-closed outcomes of an unreadable `upgrade` header or drill marker. Declared here, not in
/// lib.rs: lib.rs is part of the Wasm build, and this round leaves config/my_wasm_filter.wasm as it is.
#[path = "fail_closed_gate_tests.rs"]
mod fail_closed_gate_tests;

const SVC: &str = "svc-header.svc-claims.svc-signature";
const BAD: &[u8] = b"\xff";
/// Headers whose presence is a gate: absent would weaken it (an Upgrade header keeps a request off the static-asset
/// local allow and refuses a non-GET to an AI host; a drill marker that does not verify is refused, never forwarded).
const PRESENT_UNREADABLE: [&str; 2] = ["upgrade", "amastan-drill"];

/// Every request header the filter reads by name (lib.rs), and some it reads only through the all-headers read
/// (`strip_and_tag_ai`): `host`, `x-forwarded-for`, a shadow header, `cookie`, an unrelated one.
const REQUEST_HEADERS: [&str; 23] = [
    ":method",
    ":authority",
    ":path",
    ":scheme",
    "accept-language",
    "sec-fetch-mode",
    "content-type",
    "transfer-encoding",
    "content-length",
    "connection",
    ":protocol",
    "upgrade",
    "x-amastan-device-id",
    "x-amastan-user-id",
    "x-forwarded-user",
    "amastan-drill",
    "traceparent",
    "tracestate",
    "host",
    "x-forwarded-for",
    "x-wasm-shadow-compare",
    "cookie",
    "x-other",
];

fn configure() -> Root {
    host::reset();
    let bytes = serde_json::json!({
        "policy_dir": "/nonexistent/w11-nonutf8",
        "shadow": false,
        "enforce": false,
        "fail_open": false,
        "classify_jwt": SVC,
    })
    .to_string()
    .into_bytes();
    host::set_plugin_config(&bytes);
    let mut root = bare_root(None);
    assert!(root.on_configure(bytes.len()));
    host::set_property(&["source", "address"], b"192.0.2.50:51000");
    root
}

fn plain_upload() -> Vec<(&'static str, &'static str)> {
    vec![
        (":method", "POST"),
        (":authority", "unlisted.test"),
        (":path", "/upload"),
        (":scheme", "http"),
        ("content-type", "text/plain"),
        ("content-length", "100000"),
        ("accept-language", "en"),
        ("sec-fetch-mode", "navigate"),
        ("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"),
        ("tracestate", "vendor=1"),
    ]
}

fn connect() -> Vec<(&'static str, &'static str)> {
    vec![(":method", "CONNECT"), (":authority", "unlisted.test:443")]
}

#[derive(Debug, PartialEq)]
struct Outcome {
    calls: Vec<(String, Option<Value>)>,
    replies: Vec<Reply>,
    resumed: u32,
    request_headers: Vec<(String, String)>,
    queued: Vec<Value>,
}

fn answer(f: &mut dyn HttpContext, from: usize) {
    let mut done = from;
    for _ in 0..8 {
        let calls = host::calls();
        if done >= calls.len() {
            return;
        }
        for c in &calls[done..] {
            done += 1;
            let body = match c.path() {
                "/classify" | "/classify/fast" => r#"{"verdict":"allow","score":0.1}"#,
                "/audit/tunnel" => r#"{"ok":true}"#,
                "/dlp/tap/chunk" => r#"{"verdict":"allow"}"#,
                _ => continue,
            };
            host::set_call_response("200", body.as_bytes());
            f.on_http_call_response(c.token, 1, body.len(), 0);
        }
    }
}

/// One request through headers, body, the sidecar's answers and `on_log`, on the current host. `value`: the header
/// `name` set to these bytes; `None`: the header left out.
fn request(root: &Root, base: &[(&str, &str)], name: &str, value: Option<&[u8]>) -> Outcome {
    let before = host::calls().len();
    let mut req: Vec<(&str, &str)> = base.iter().copied().filter(|(k, _)| *k != name).collect();
    req.sort_by_key(|(k, _)| !k.starts_with(':'));
    host::set_request_headers(&req);
    if let Some(v) = value {
        host::set_request_header_bytes(name, v);
    }
    let mut f = root.create_http_context(21).expect("http context");
    let is_connect = req.iter().any(|(k, v)| *k == ":method" && *v == "CONNECT");
    f.on_http_request_headers(req.len(), is_connect);
    if !is_connect {
        host::set_request_body(b"quarterly figures");
        f.on_http_request_body(17, true);
    }
    answer(&mut *f, before);
    f.on_log();
    outcome(before, name)
}

/// What the request did, to compare two runs. Every `record_id` is left out, the decision batch's `records`
/// included: each run's root mints its own (the worker prefix is seeded from the clock and the root's address).
fn outcome(from: usize, leave_out: &str) -> Outcome {
    let mut request_headers: Vec<(String, String)> =
        host::request_headers().into_iter().filter(|(k, _)| !k.eq_ignore_ascii_case(leave_out)).collect();
    request_headers.sort();
    let no_id = |mut v: Value| {
        if let Some(o) = v.as_object_mut() {
            o.remove("record_id");
            for r in o.get_mut("records").and_then(Value::as_array_mut).into_iter().flatten() {
                if let Some(r) = r.as_object_mut() {
                    r.remove("record_id");
                }
            }
        }
        v
    };
    Outcome {
        calls: host::calls()[from..].iter().map(|c| (c.path().to_string(), c.json().map(no_id))).collect(),
        replies: host::replies(),
        resumed: host::resumed(),
        request_headers,
        queued: host::queued_items().iter().map(|b| no_id(serde_json::from_slice(b).expect("record"))).collect(),
    }
}

/// The next request on the same host and root: a plain GET (no TLS server name) that goes to the sidecar.
fn next_request_works(root: &Root, what: &str) {
    let before = host::calls().len();
    host::set_property(&["connection", "requested_server_name"], b"");
    host::set_request_headers(&[(":method", "GET"), (":authority", "next.test"), (":path", "/"), (":scheme", "http")]);
    let mut f = root.create_http_context(22).expect("http context");
    f.on_http_request_headers(4, true);
    let calls = host::calls();
    assert_eq!(calls.len(), before + 1, "{what}: the next request reaches the sidecar");
    assert_eq!(calls[before].path(), "/classify", "{what}");
}

#[test]
fn a_non_utf8_request_header_value_is_absent_or_refused_and_the_next_request_works() {
    for (kind, base) in [("plain", plain_upload()), ("connect", connect())] {
        for name in REQUEST_HEADERS {
            let what = format!("{kind} {name}=0xFF");
            let got = catch_unwind(AssertUnwindSafe(|| {
                let root = configure();
                let o = request(&root, &base, name, Some(BAD));
                next_request_works(&root, &what);
                o
            }));
            let got = got.unwrap_or_else(|_| panic!("{what}: the filter panicked (a Wasm trap)"));
            if name == ":authority" {
                // The parse gate: refused like any authority the edge cannot parse, before any sidecar call.
                assert_eq!(got.replies.iter().map(|r| r.status).collect::<Vec<_>>(), [403], "{what}");
                assert!(got.calls.is_empty(), "{what}: {:?}", got.calls);
                assert_eq!(got.queued.len(), 1, "{what}");
                assert!(
                    got.queued[0]["response_flags"].as_str().is_some_and(|f| f.ends_with("=bad_utf8")),
                    "{what}: {}",
                    got.queued[0]
                );
            } else if PRESENT_UNREADABLE.contains(&name) {
                let root = configure();
                let unreadable = request(&root, &base, name, Some("\u{FFFD}".as_bytes()));
                assert_eq!(got, unreadable, "{what}: present and unreadable");
                if name == "amastan-drill" && kind == "plain" {
                    assert_eq!(got.replies.iter().map(|r| r.status).collect::<Vec<_>>(), [403], "{what}: refused");
                    assert!(got.calls.is_empty(), "{what}: {:?}", got.calls);
                }
            } else {
                // Any other header: as if the client had not sent it.
                let root = configure();
                let absent = request(&root, &base, name, None);
                assert_eq!(got, absent, "{what}: treated as absent");
            }
        }
    }
}

/// The upstream's `:status` (read at `on_log` for the record) and the sidecar's `:status` on the tunnel audit, the
/// block page and the decision batch: a non-UTF-8 value is read as absent.
#[test]
fn a_non_utf8_status_on_a_response_is_absent() {
    // The upstream answer, on a request refused for its port (the record reads the status).
    let run_refused = |status: Option<&[u8]>| {
        catch_unwind(AssertUnwindSafe(|| {
            let root = configure();
            host::set_request_headers(&[(":method", "GET"), (":authority", "unlisted.test:9999"), (":path", "/"), (":scheme", "http")]);
            if let Some(s) = status {
                host::set_response_header_bytes(":status", s);
            }
            let mut f = root.create_http_context(23).expect("http context");
            f.on_http_request_headers(4, true);
            f.on_log();
            let o = outcome(0, "");
            next_request_works(&root, "response :status");
            o
        }))
        .unwrap_or_else(|_| panic!("response :status={status:?}: the filter panicked"))
    };
    assert_eq!(run_refused(Some(BAD)), run_refused(None));

    // The sidecar's answer to a call the filter reads the status of.
    let run_call = |path: &str, status: &[u8]| {
        catch_unwind(AssertUnwindSafe(|| {
            let mut root = configure();
            match path {
                "/audit/tunnel" => host::set_request_headers(&connect()),
                "/block-page" => {
                    host::set_request_headers(&[(":method", "GET"), (":authority", "unlisted.test"), (":path", "/"), (":scheme", "http")]);
                    host::set_property(&["connection", "requested_server_name"], b"other.test");
                }
                _ => host::set_request_headers(&[(":method", "GET"), (":authority", "unlisted.test:9999"), (":path", "/"), (":scheme", "http")]),
            }
            let mut f = root.create_http_context(24).expect("http context");
            f.on_http_request_headers(2, true);
            if path == "/audit/tunnel" {
                let classify = host::calls()[0].token;
                host::set_call_response("200", br#"{"verdict":"allow","score":0.1}"#);
                f.on_http_call_response(classify, 1, 31, 0);
            }
            if path == "/audit/edge-decisions" {
                f.on_log();
                root.drain_edge_queue(1_000);
                root.flush_edge_decisions_if_due(1_000 + FLUSH_AFTER_MS);
            }
            let call = host::calls().into_iter().find(|c| c.path() == path).expect("the call");
            let body = if path == "/block-page" { &br#"{"block_html":"<html>x</html>"}"#[..] } else { &br#"{"ok":true}"#[..] };
            host::set_call_response_bytes(status, body);
            if path == "/audit/edge-decisions" {
                root.on_http_call_response(call.token, 1, body.len(), 0);
                root.flush_edge_decisions_if_due(1_000 + 2 * FLUSH_AFTER_MS);
            } else {
                f.on_http_call_response(call.token, 1, body.len(), 0);
                f.on_log();
            }
            let o = outcome(0, "");
            next_request_works(&root, path);
            o
        }))
        .unwrap_or_else(|_| panic!("{path} :status={status:?}: the filter panicked"))
    };
    for path in ["/audit/tunnel", "/block-page", "/audit/edge-decisions"] {
        assert_eq!(run_call(path, BAD), run_call(path, b""), "{path}");
    }
}

/// No string getter of the SDK (each unwraps the UTF-8 decode) is used on a header in the filter.
#[test]
fn the_filter_reads_headers_as_bytes() {
    let src = include_str!("lib.rs");
    for getter in [
        "get_http_request_header(",
        "get_http_request_headers(",
        "get_http_response_header(",
        "get_http_response_headers(",
        "get_http_call_response_header(",
        "get_http_call_response_headers(",
        "get_http_request_trailer(",
        "get_http_response_trailer(",
    ] {
        for (n, line) in src.lines().enumerate() {
            assert!(!line.contains(getter), "lib.rs:{}: {}", n + 1, line.trim());
        }
    }
}
