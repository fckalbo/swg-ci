//! W11 round 2b (CTO ruling W11 NO-CLIENT-AUTH ROUND 2 IN, (a)): an `upgrade` header or a drill marker whose value
//! is not UTF-8 is present and unreadable, never absent (fail closed). Each outcome is pinned against the same
//! request without the header:
//! 1. a static-asset GET with a cached static Allow does not take the local allow (request_plan.rs:358);
//! 2. a non-GET to an AI host is refused with the invalid-upgrade answer, nothing tagged (ai_tag.rs:115);
//! 3. a drill marker on a plain request is refused, tagged host or not (lib.rs:2591, 2619); on CONNECT the filter
//!    never reads it and the CONNECT goes on as without it, untagged (lib.rs:2535): every CONNECT route terminates
//!    the CONNECT (`connect_config: {}`), so its headers reach no upstream.
//! Driven through the fake host (`host_fake.rs`).

use crate::ai_drill::{DRILL_MARKER_HEADER, DRILL_OK_HEADER, DRILL_REFUSED_VALUE};
use crate::ai_tag::{AI_APP_HEADER, AI_FAIL_HEADER, CLIENT_IP_HEADER, INVALID_UPGRADE_BODY};
use crate::bundle_response_tests::bare_root;
use crate::edge_decisions::{DECIDED_BY_DEFAULT_BLOCK, DECIDED_BY_L2};
use crate::host_fake::{self as host, Reply};
use crate::policy_snapshot::LocalVerdict;
use crate::request_plan::{l2_key_port, l2_static_method};
use crate::scoped_tests::exact_b64;
use crate::verdict_cache;
use crate::Root;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use proxy_wasm::traits::RootContext;
use serde_json::Value;

const SVC: &str = "svc-header.svc-claims.svc-signature";
const BAD: &[u8] = b"\xff";
const AI_HOST: &str = "chat.ai.test";
const STATIC_HOST: &str = "static.test";

fn empty_suffix_b64() -> String {
    let mut out = b"SWGSUF1\0".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(std::iter::repeat_n(0u8, 14));
    B64.encode(out)
}

/// Enforce on, a loaded bundle (no list names the test hosts; a readable scoped set without them), one AI app.
fn configure() -> Root {
    host::reset();
    let bundle = serde_json::json!({
        "version": 9,
        "suffix_b64": empty_suffix_b64(),
        "block_exact": ["blocked.test"],
        "allow_exact": ["allowed.test"],
        "scoped_exact_b64": exact_b64(&["scoped.test"]),
        "scoped_rev": 3,
        "scoped_fallback": {"scoped.test": "allow"},
    })
    .to_string();
    let bytes = serde_json::json!({
        "policy_dir": "/nonexistent/w11-fail-closed-gates",
        "shadow": false,
        "enforce": true,
        "fail_open": false,
        "classify_jwt": SVC,
        "policy_bundle": bundle,
        "ai_guard": {"enabled": true, "apps": [{"id": "chat", "hosts": [AI_HOST], "fail_mode": "closed"}]},
    })
    .to_string()
    .into_bytes();
    host::set_plugin_config(&bytes);
    let mut root = bare_root(None);
    assert!(root.on_configure(bytes.len()));
    assert!(root.snapshot.version() > 0, "the bundle is loaded");
    assert_eq!(root.ai_apps.len(), 1, "the AI app is configured");
    host::set_property(&["source", "address"], b"192.0.2.50:51000");
    root
}

/// A cached static Allow for `GET` on this host (the key `plan_plain_request`'s `l2_static` reads).
fn plant_static_allow(root: &Root, authority: &str) {
    let key = verdict_cache::cache_key_for(
        authority,
        l2_key_port(authority, Some("http")),
        &l2_static_method("GET"),
        "",
        root.snapshot.version(),
        &root.l2_unloaded_ns,
        root.snapshot.scoped_rev(),
    );
    verdict_cache::set(&key, LocalVerdict::Allow, 600_000, None, None);
    assert_eq!(verdict_cache::get(&key), Some(LocalVerdict::Allow));
}

#[derive(Debug, PartialEq)]
struct Outcome {
    action: String,
    /// The sidecar calls: path and body (`record_id` left out: each root mints its own).
    calls: Vec<(String, Option<Value>)>,
    /// Header names of every sidecar call.
    call_header_names: Vec<String>,
    replies: Vec<Reply>,
    resumed: u32,
    /// The request headers the filter leaves for the upstream (the header under test left out).
    forwarded: Vec<(String, String)>,
    queued: Vec<Value>,
}

impl Outcome {
    fn statuses(&self) -> Vec<u32> {
        self.replies.iter().map(|r| r.status).collect()
    }

    fn paths(&self) -> Vec<&str> {
        self.calls.iter().map(|(p, _)| p.as_str()).collect()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.forwarded.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn tagged(&self) -> bool {
        [AI_APP_HEADER, AI_FAIL_HEADER, CLIENT_IP_HEADER].iter().any(|h| self.header(h).is_some())
    }
}

fn no_id(mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.remove("record_id");
    }
    v
}

/// One request through its headers, the sidecar's answers (allow) and `on_log`, on a fresh root. `extra`: one more
/// header set to these bytes.
fn run(req: &[(&str, &str)], extra: Option<(&str, &[u8])>, plant: bool) -> Outcome {
    let root = configure();
    if plant {
        plant_static_allow(&root, STATIC_HOST);
    }
    host::set_request_headers(req);
    if let Some((name, value)) = extra {
        host::set_request_header_bytes(name, value);
    }
    let mut f = root.create_http_context(31).expect("http context");
    let action = format!("{:?}", f.on_http_request_headers(req.len() + 1, true));
    let mut done = 0;
    for _ in 0..4 {
        let calls = host::calls();
        for c in &calls[done..] {
            let body = match c.path() {
                "/classify" | "/classify/fast" => r#"{"verdict":"allow","score":0.1}"#,
                "/audit/tunnel" => r#"{"ok":true}"#,
                _ => continue,
            };
            host::set_call_response("200", body.as_bytes());
            f.on_http_call_response(c.token, 1, body.len(), 0);
        }
        done = calls.len();
    }
    f.on_log();
    let leave_out = extra.map(|(n, _)| n).unwrap_or("");
    let mut forwarded: Vec<(String, String)> =
        host::request_headers().into_iter().filter(|(k, _)| !k.eq_ignore_ascii_case(leave_out)).collect();
    forwarded.sort();
    let calls = host::calls();
    Outcome {
        action,
        calls: calls.iter().map(|c| (c.path().to_string(), c.json().map(no_id))).collect(),
        call_header_names: calls.iter().flat_map(|c| c.headers.iter().map(|(k, _)| k.to_ascii_lowercase())).collect(),
        replies: host::replies(),
        resumed: host::resumed(),
        forwarded,
        queued: host::queued_items().iter().map(|b| no_id(serde_json::from_slice(b).expect("record"))).collect(),
    }
}

fn get(authority: &'static str, path: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![(":method", "GET"), (":authority", authority), (":path", path), (":scheme", "http")]
}

/// 1. request_plan.rs:358 (`!req.upgrade && static_asset(..)`): an Upgrade header keeps a request off the
/// static-asset local allow. Unreadable is present: the request goes to the sidecar.
#[test]
fn an_unreadable_upgrade_header_never_takes_the_static_local_allow() {
    let req = get(STATIC_HOST, "/app.js");
    let without = run(&req, None, true);
    assert_eq!(without.paths(), Vec::<&str>::new(), "no upgrade header: the cached static allow, no sidecar call");
    assert_eq!(without.action, "Continue");
    assert_eq!(without.queued.len(), 1);
    assert_eq!(without.queued[0]["decided_by"], DECIDED_BY_L2, "{}", without.queued[0]);
    assert_eq!(without.queued[0]["verdict"], "allow");

    let unreadable = run(&req, Some(("upgrade", BAD)), true);
    assert_eq!(unreadable.paths(), ["/classify"], "upgrade 0xFF: the sidecar decides, never the local allow");
    assert_eq!(unreadable.action, "Pause", "held for the sidecar");
    assert!(unreadable.queued.iter().all(|r| r["decided_by"] != DECIDED_BY_L2), "{:?}", unreadable.queued);
    // As any Upgrade header that is not a websocket one does.
    assert_eq!(unreadable, run(&req, Some(("upgrade", b"h2c")), true));
}

/// 2. ai_tag.rs:115 (`upgrade_check`): a non-GET to an AI host with an Upgrade header is refused with 400
/// "Invalid upgrade request" (lib.rs:2551-2573) before anything is tagged or forwarded.
#[test]
fn an_unreadable_upgrade_header_on_an_ai_host_post_is_refused_untagged() {
    let req = vec![(":method", "POST"), (":authority", AI_HOST), (":path", "/v1/chat"), (":scheme", "https")];
    let without = run(&req, None, false);
    assert!(without.tagged(), "no upgrade header: tagged for the AI guard: {:?}", without.forwarded);
    assert_eq!(without.header(AI_APP_HEADER), Some("chat"));
    assert_eq!(without.header(AI_FAIL_HEADER), Some("closed"));
    assert_eq!(without.paths(), ["/classify"], "and it goes on to the sidecar");
    assert_eq!(without.statuses(), Vec::<u32>::new());

    let unreadable = run(&req, Some(("upgrade", BAD)), false);
    assert_eq!(unreadable.statuses(), [400], "upgrade 0xFF: refused");
    assert_eq!(unreadable.replies[0].body, INVALID_UPGRADE_BODY);
    assert!(unreadable.calls.is_empty(), "no sidecar call: {:?}", unreadable.calls);
    assert_eq!(unreadable.resumed, 0, "never forwarded");
    assert!(!unreadable.tagged(), "nothing tagged: {:?}", unreadable.forwarded);
    assert_eq!(unreadable.queued.len(), 1);
    assert_eq!(unreadable.queued[0]["decided_by"], DECIDED_BY_DEFAULT_BLOCK);
    assert_eq!(unreadable.queued[0]["host"], AI_HOST);
}

/// 3. A drill marker that is not UTF-8 is present: on a plain request it is refused with the drill 403
/// (lib.rs:2632), on an untagged host (lib.rs:2619, any marker) and on an AI host (lib.rs:2591, a marker that does
/// not verify). Nothing goes to the sidecar or the site.
#[test]
fn an_unreadable_drill_marker_on_a_plain_request_is_refused_and_never_forwarded() {
    for (authority, tagged_host) in [("unlisted.test", false), (AI_HOST, true)] {
        let req = get(authority, "/");
        let without = run(&req, None, false);
        assert_eq!(without.paths(), ["/classify"], "{authority}: no marker: the sidecar decides");
        assert_eq!(without.tagged(), tagged_host, "{authority}");

        let unreadable = run(&req, Some((DRILL_MARKER_HEADER, BAD)), false);
        let what = format!("{authority} {DRILL_MARKER_HEADER}=0xFF");
        assert_eq!(unreadable.statuses(), [403], "{what}: refused");
        let refused = unreadable.replies[0].headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(DRILL_OK_HEADER));
        assert_eq!(refused.map(|(_, v)| v.as_str()), Some(DRILL_REFUSED_VALUE), "{what}");
        assert!(unreadable.calls.is_empty(), "{what}: no sidecar call: {:?}", unreadable.calls);
        assert_eq!(unreadable.resumed, 0, "{what}: never forwarded");
        assert_eq!(unreadable.action, "Pause", "{what}");
        assert_eq!(unreadable.queued.len(), 1, "{what}");
        assert_eq!(unreadable.queued[0]["decided_by"], DECIDED_BY_DEFAULT_BLOCK, "{what}");
    }
}

/// 3, CONNECT: the filter does not read a drill marker on CONNECT (lib.rs:2535 returns before it) and does not tag a
/// CONNECT. With an unreadable marker the CONNECT goes on exactly as without one, untagged, and no sidecar call
/// carries the marker. Every CONNECT route terminates the CONNECT (`connect_config: {}`), so the marker reaches no
/// upstream; the requests inside an inspected tunnel are plain requests, refused as above.
#[test]
fn an_unreadable_drill_marker_on_connect_changes_nothing_and_is_never_tagged() {
    // `chat.ai.test` has three labels: the tunnel audit skips it as subdomain/CDN noise (lib.rs:2417).
    for (authority, paths) in [
        ("unlisted.test:443", &["/classify/fast", "/audit/tunnel"][..]),
        ("chat.ai.test:443", &["/classify/fast"][..]),
    ] {
        let req = vec![(":method", "CONNECT"), (":authority", authority)];
        let without = run(&req, None, false);
        let unreadable = run(&req, Some((DRILL_MARKER_HEADER, BAD)), false);
        let what = format!("CONNECT {authority} {DRILL_MARKER_HEADER}=0xFF");
        assert_eq!(unreadable, without, "{what}: as without the marker");
        assert_eq!(unreadable.paths(), paths, "{what}");
        assert_eq!(unreadable.resumed, 1, "{what}: the CONNECT goes on (Envoy terminates it)");
        assert!(!unreadable.tagged(), "{what}: a CONNECT is never tagged: {:?}", unreadable.forwarded);
        assert!(
            !unreadable.call_header_names.iter().any(|h| h == DRILL_MARKER_HEADER),
            "{what}: no sidecar call carries the marker"
        );
    }
}
