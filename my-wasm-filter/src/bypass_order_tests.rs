//! F-005, F-009, W2-A review P3-2 / P3-4 (W2-B1): the order of checks on a plain request, the held
//! upload, the port in the L2 key, and the bundle's port list. Host-side: `request_plan` is pure.

use crate::policy_snapshot::{
    L1HitKind, LocalVerdict, PolicySnapshot, INSPECTION_CRL_HEX_MIN,
    INSPECTION_CRL_PATH_PREFIX, INSPECTION_CRL_PATH_SUFFIX,
};
use crate::request_plan::{
    body_action, parse_http_ports, plan_plain_request, ports_from_shared, ports_to_shared, Decision, EdgePolicy,
    PlainRequest, DEFAULT_HTTP_PORTS, PORT_NOT_ALLOWED, l2_static_method,
};
use crate::verdict_cache::cache_key;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use proxy_wasm::types::Action;

/// An empty `swg-suffix-v1` table (32-byte header, no entry): a loaded snapshot with only exact lists.
fn empty_suffix_b64() -> String {
    let mut out = b"SWGSUF1\0".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(std::iter::repeat_n(0u8, 14));
    B64.encode(out)
}

fn snapshot(block: &[&str], allow: &[&str]) -> PolicySnapshot {
    let json = serde_json::json!({"version": 3, "suffix_b64": empty_suffix_b64(), "block_exact": block,
                                  "allow_exact": allow});
    PolicySnapshot::try_parse_plugin_policy(json.to_string().as_bytes()).expect("test snapshot")
}

/// Every host "might be" on the block list (a block bloom with every bit set): L1 says Miss/BlockBloom.
fn bloom_everything() -> PolicySnapshot {
    let json = serde_json::json!({"version": 4, "suffix_b64": empty_suffix_b64(), "bloom_bits": 64,
                                  "bloom_hashes": 3, "block_bloom_b64": B64.encode([0xffu8; 8])});
    PolicySnapshot::try_parse_plugin_policy(json.to_string().as_bytes()).expect("bloom snapshot")
}

fn get<'a>(authority: &'a str, path: &'a str) -> PlainRequest<'a> {
    PlainRequest { method: "GET", path, authority, scheme: Some("http"), upgrade: false, content_length: None,
                   chunked: false }
}

fn edge<'a>(snap: &'a PolicySnapshot, enforce: bool, ports: &'a [u16]) -> EdgePolicy<'a> {
    EdgePolicy {
        snapshot: snap,
        http_ports: ports,
        enforce,
        appeal_bypass_host: "192.0.2.10",
        appeal_tls_connect_ip: "192.0.2.10",
        saas_rbi_hosts: "",
        now_ms: 0,
    }
}

fn decide(req: &PlainRequest, e: &EdgePolicy, l2: Option<LocalVerdict>, l2s: Option<LocalVerdict>) -> Decision {
    plan_plain_request(req, e, || l2, || l2s).decision
}

fn classify(large: bool, static_pol: bool) -> Decision {
    Decision::Classify {
        large_upload: large,
        static_policy: static_pol,
    }
}

const STATIC_PATHS: [&str; 6] = ["/app.js", "/doc.pdf", "/robots.txt", "/style.css", "/regress/logo.png?x=1",
                                 "/report.PDF"];

#[test]
fn a_blocked_host_gets_the_block_whatever_its_static_path() {
    let snap = snapshot(&["blocked.test"], &[]);
    for path in STATIC_PATHS {
        for method in ["GET", "HEAD"] {
            let mut r = get("blocked.test", path);
            r.method = method;
            // Enforce off: the local block page. Enforce on (FA-063): the sidecar's block page, so classify.
            assert_eq!(decide(&r, &edge(&snap, false, &DEFAULT_HTTP_PORTS), None, None), Decision::L1Block, "{method} {path}");
            let on = decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), None, None);
            assert_eq!(on, classify(false, false), "{method} {path}");
            assert!(on.holds_request());
        }
    }
    // A cached block (the first GET / was blocked by the sidecar) also covers the static paths.
    let none = snapshot(&[], &[]);
    let r = get("sideblock.test", "/app.js");
    assert_eq!(decide(&r, &edge(&none, true, &DEFAULT_HTTP_PORTS), Some(LocalVerdict::Block), None), Decision::L2Block);
}

#[test]
fn a_blocked_host_gets_the_block_with_a_websocket_upgrade() {
    let snap = snapshot(&["blocked.test"], &[]);
    let mut r = get("blocked.test", "/ws");
    r.upgrade = true;
    assert_eq!(decide(&r, &edge(&snap, false, &DEFAULT_HTTP_PORTS), None, None), Decision::L1Block);
    assert_eq!(decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), None, None), classify(false, false));
    assert_eq!(decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), Some(LocalVerdict::Block), None), Decision::L2Block);
}

#[test]
fn an_unlisted_host_with_an_upgrade_is_classified_and_held() {
    let snap = snapshot(&[], &["allowed.test"]);
    for path in ["/ws", "/chat.js"] {
        let mut r = get("chat.unlisted.test", path);
        r.upgrade = true;
        let d = decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), None, None);
        assert_eq!(d, classify(false, false), "{path}: a bypass is not a verdict");
        assert!(d.holds_request());
    }
    // The lists and the cache still decide an upgrade (no sidecar call).
    let mut r = get("allowed.test", "/ws");
    r.upgrade = true;
    assert_eq!(decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), None, None), Decision::L1Allow);
    let mut r = get("chat.unlisted.test", "/ws");
    r.upgrade = true;
    assert_eq!(decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), Some(LocalVerdict::Allow), None), Decision::L2Allow);
}

#[test]
fn a_host_the_bloom_might_block_is_never_bypassed() {
    let snap = bloom_everything();
    let r = get("maybe.blocked.test", "/app.js");
    assert_eq!(decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), None, None), classify(false, false));
}

#[test]
fn a_static_path_on_a_host_no_list_blocks_is_held_for_full_classify() {
    // F-119: unknown hosts never take the static/policy-only bypass; first visit is host-level classify.
    let snap = snapshot(&["blocked.test"], &[]);
    let e = edge(&snap, true, &DEFAULT_HTTP_PORTS);
    assert_eq!(decide(&get("cdn.unlisted.test", "/app.js"), &e, None, None), classify(false, false));
    // IP literals, numeric shorthands, a trailing dot, single labels: the sidecar decides (connect_policy's rule).
    for host in ["198.51.100.7", "198.51.100.7:80", "127.1", "0x7f.1", "0x7f.0x0.0x0.0x1", "blocked.test.",
                 "intranet", "[2001:db8::1]", "user@blocked.test"] {
        assert_eq!(decide(&get(host, "/app.js"), &e, None, None), classify(false, false), "{host}");
    }
    // No snapshot loaded: nobody knows whether the host is blocked.
    let empty = PolicySnapshot::empty();
    assert_eq!(decide(&get("cdn.unlisted.test", "/app.js"), &edge(&empty, true, &DEFAULT_HTTP_PORTS), None, None),
               classify(false, false));
    // Not GET/HEAD, or not a static path: classified.
    let mut post = get("cdn.unlisted.test", "/app.js");
    post.method = "POST";
    assert_eq!(decide(&post, &e, None, None), classify(false, false));
    assert_eq!(decide(&get("cdn.unlisted.test", "/index.html"), &e, None, None), classify(false, false));
}

#[test]
fn a_70_kib_post_is_held_until_the_verdict() {
    let snap = snapshot(&[], &[]);
    let e = edge(&snap, true, &DEFAULT_HTTP_PORTS);
    for method in ["POST", "PUT", "PATCH"] {
        let r = PlainRequest { method, path: "/upload", authority: "files.unlisted.test", scheme: Some("http"),
                               upgrade: false, content_length: Some("71680"), chunked: false };
        let d = decide(&r, &e, None, None);
        assert_eq!(d, classify(true, false), "{method}");
        assert!(d.holds_request(), "{method}: the headers wait for the verdict");
    }
    // Small, chunked or unknown-size bodies are held the same way.
    for (cl, chunked) in [(Some("10"), false), (None, true), (None, false)] {
        let r = PlainRequest { method: "POST", path: "/u", authority: "files.unlisted.test", scheme: Some("http"),
                               upgrade: false, content_length: cl, chunked };
        assert!(decide(&r, &e, None, None).holds_request(), "{cl:?} chunked={chunked}");
    }
    assert_eq!(body_action(true), Action::Pause);
    assert_eq!(body_action(false), Action::Continue);
}

#[test]
fn a_cached_allow_or_a_list_allow_never_waits() {
    let snap = snapshot(&[], &["allowed.test"]);
    let r = PlainRequest { method: "POST", path: "/u", authority: "allowed.test", scheme: Some("http"),
                           upgrade: false, content_length: Some("71680"), chunked: false };
    let d = decide(&r, &edge(&snap, true, &DEFAULT_HTTP_PORTS), None, None);
    assert_eq!(d, Decision::L1Allow);
    assert!(!d.holds_request());
}

#[test]
fn a_port_not_in_the_bundle_list_is_refused_before_classification() {
    let snap = snapshot(&[], &["allowed.test"]);
    let e = edge(&snap, true, &DEFAULT_HTTP_PORTS);
    let mut ws = get("203.0.113.10:2222", "/");
    ws.upgrade = true;
    assert_eq!(decide(&ws, &e, None, None), Decision::RefusePort);
    assert_eq!(decide(&get("site.test:2222", "/"), &e, None, None), Decision::RefusePort);
    assert_eq!(decide(&get("allowed.test:2222", "/"), &e, Some(LocalVerdict::Allow), None), Decision::RefusePort);
    for a in ["site.test:0", "site.test:99999", "site.test:x", "site.test:", "[2001:db8::1]:22", "::1"] {
        assert_eq!(decide(&get(a, "/"), &e, None, None), Decision::RefusePort, "{a}");
    }
    for a in ["site.test", "site.test:80", "[2001:db8::1]", "[2001:db8::1]:80"] {
        assert_ne!(decide(&get(a, "/"), &e, None, None), Decision::RefusePort, "{a}");
    }
  let mut tls = get("site.test:2222", "/");
    tls.scheme = Some("https");
    assert_eq!(decide(&tls, &e, None, None), Decision::RefusePort, "P2-1: https scheme does not skip the port rule");
    let ports = parse_http_ports(&serde_json::json!([80, 443, 2222])).unwrap();
    assert_eq!(decide(&ws, &edge(&snap, true, &ports), None, None), classify(false, false));
    assert_eq!(PORT_NOT_ALLOWED, "port_not_allowed");
}

#[test]
fn an_upgrade_and_plain_http_share_the_port_rule_on_every_scheme() {
    let snap = snapshot(&[], &[]);
    let e = edge(&snap, true, &DEFAULT_HTTP_PORTS);
    let mut xfp = get("site.test:2222", "/");
    xfp.scheme = Some("https");
    assert_eq!(decide(&xfp, &e, None, None), Decision::RefusePort);
    let mut abs = get("site.test:2222", "https://site.test:2222/");
    abs.scheme = Some("https");
    assert_eq!(decide(&abs, &e, None, None), Decision::RefusePort);
}

#[test]
fn inside_an_inspected_tunnel_the_port_rule_applies_to_every_request() {
    let snap = snapshot(&[], &[]);
    let e = edge(&snap, true, &DEFAULT_HTTP_PORTS);
    let mut inner = get("site.test:8443", "/");
    inner.scheme = Some("https");
    assert_eq!(decide(&inner, &e, None, None), Decision::RefusePort);
    inner.upgrade = true;
    assert_eq!(decide(&inner, &e, None, None), Decision::RefusePort);
    let ports = parse_http_ports(&serde_json::json!([8443])).unwrap();
    assert_eq!(decide(&inner, &edge(&snap, true, &ports), None, None), classify(false, false));
}

#[test]
fn the_appeal_post_on_the_appeal_vhost_stays_an_exception() {
    let snap = snapshot(&["192.0.2.10"], &[]);
    let e = edge(&snap, true, &DEFAULT_HTTP_PORTS);
    let mut r = get("192.0.2.10:8010", "/appeal");
    r.method = "POST";
    assert_eq!(decide(&r, &e, None, None), Decision::Exception);
    let mut other = get("blocked.test:8010", "/appeal");
    other.method = "POST";
    assert_eq!(decide(&other, &e, None, None), Decision::RefusePort);
    let lab = get("sidecar-a", "/lab/benchmark/x");
    assert_eq!(decide(&lab, &e, None, None), Decision::Exception);
}

/// The block page's form posts to `{APPEAL_BASE_URL}/appeal`: on an appliance the data address, and the
/// sidecar writes that host into the plugin config (`appeal_bypass_host`). The exemption must be for the
/// request a staff browser sends through the proxy for it (with or without the port), blocked host or not.
/// The old default exempted loopback, a host no browser sends to its proxy: every appeal was classified.
#[test]
fn the_appeal_exemption_is_for_the_host_the_sidecar_writes_in_the_plugin_config() {
    let cfg = crate::policy_snapshot::parse_plugin_config(
        br#"{"enforce":true,"shadow":false,"appeal_bypass_host":"192.0.2.79","classify_jwt":"a.b.c"}"#,
    );
    assert_eq!(cfg.appeal_bypass_host, "192.0.2.79");
    let snap = snapshot(&["192.0.2.79"], &[]);
    let e = EdgePolicy {
        snapshot: &snap,
        http_ports: &DEFAULT_HTTP_PORTS,
        enforce: true,
        appeal_bypass_host: &cfg.appeal_bypass_host,
        appeal_tls_connect_ip: "192.0.2.79",
        saas_rbi_hosts: "",
        now_ms: 0,
    };
    for authority in ["192.0.2.79", "192.0.2.79:80"] {
        let mut post = get(authority, "/appeal");
        post.method = "POST";
        assert_eq!(decide(&post, &e, None, None), Decision::Exception, "{authority}");
        // Only the form's POST: a GET of the same URL is decided like any request (here: on the block list).
        assert_ne!(decide(&get(authority, "/appeal"), &e, None, None), Decision::Exception, "{authority}");
        let mut other_path = get(authority, "/appeal/x");
        other_path.method = "POST";
        assert_ne!(decide(&other_path, &e, None, None), Decision::Exception, "{authority}");
    }
    let mut loopback = get("127.0.0.1", "/appeal");
    loopback.method = "POST";
    assert_ne!(decide(&loopback, &e, None, None), Decision::Exception);
    // A config rendered with the old loopback default does not pass the form's real request.
    let old = EdgePolicy {
        snapshot: &snap,
        http_ports: &DEFAULT_HTTP_PORTS,
        enforce: true,
        appeal_bypass_host: "127.0.0.1",
        appeal_tls_connect_ip: "",
        saas_rbi_hosts: "",
        now_ms: 0,
    };
    let mut post = get("192.0.2.79", "/appeal");
    post.method = "POST";
    assert_ne!(decide(&post, &old, None, None), Decision::Exception);
}

/// W5F-REV (B10): the CDP of every bump leaf is `http://<data ip>/amastan/pki/<hex CA key id>.crl`. Envoy's
/// route sends GET/HEAD of exactly that to the bump's fixed CRL cluster with both guards off; the Wasm
/// exception is for the same literal set (CTO ruling 6), so the request is not classified.
const CRL_DATA_IP: &str = "192.0.2.79";
/// 40 lowercase hex: a SHA-1 key id (SKI or RFC 5280 method 1).
const CRL_KEY_ID: &str = "0123456789abcdef0123456789abcdef01234567";

fn crl_path(id: &str) -> String {
    format!("/amastan/pki/{id}.crl")
}

/// The appliance plugin config: the appeal host and the CONNECT/CRL address are both the data address.
fn crl_edge<'a>(snap: &'a PolicySnapshot, enforce: bool, data_ip: &'a str) -> EdgePolicy<'a> {
    EdgePolicy {
        snapshot: snap,
        http_ports: &DEFAULT_HTTP_PORTS,
        enforce,
        appeal_bypass_host: CRL_DATA_IP,
        appeal_tls_connect_ip: data_ip,
        saas_rbi_hosts: "",
        now_ms: 0,
    }
}

/// Not the exception, and planned exactly as with no CRL address in the config (what the filter did before).
fn planned_as_today(r: &PlainRequest, on: &EdgePolicy, today: &EdgePolicy, why: &str) {
    let got = decide(r, on, None, None);
    assert_ne!(got, Decision::Exception, "{why}");
    assert_eq!(got, decide(r, today, None, None), "{why}: plans exactly as today");
}

#[test]
fn the_inspection_crl_path_constants_match_go_and_the_renderer() {
    assert_eq!(INSPECTION_CRL_PATH_PREFIX, "/amastan/pki/");
    assert_eq!(INSPECTION_CRL_PATH_SUFFIX, ".crl");
    assert_eq!(INSPECTION_CRL_HEX_MIN, 16);
}

#[test]
fn the_inspection_crl_get_on_the_data_address_is_an_exception() {
    // The data address is on the block list and the sidecar treats it as SSRF: the exception decides first.
    let snap = snapshot(&[CRL_DATA_IP], &[]);
    let ids = [CRL_KEY_ID.to_string(), "0".repeat(16), "f".repeat(128), "a".repeat(129)];
    for enforce in [true, false] {
        let e = crl_edge(&snap, enforce, CRL_DATA_IP);
        for id in &ids {
            let path = crl_path(id);
            for authority in ["192.0.2.79", "192.0.2.79:80"] {
                for method in ["GET", "HEAD"] {
                    let mut r = get(authority, &path);
                    r.method = method;
                    let p = plan_plain_request(&r, &e, || panic!("no L2 lookup"), || panic!("no static L2 lookup"));
                    assert_eq!((p.decision, p.l1), (Decision::Exception, None), "{method} {authority}{path}");
                    assert!(!p.decision.holds_request());
                }
            }
        }
    }
    // The appeal host moved off the data address (the request then lands in Envoy's `backend` vhost, which
    // carries the same route): the CRL still follows the data address, not the appeal host.
    let moved = EdgePolicy { appeal_bypass_host: "appeal.example.test", ..crl_edge(&snap, true, CRL_DATA_IP) };
    assert_eq!(decide(&get(CRL_DATA_IP, &crl_path(CRL_KEY_ID)), &moved, None, None), Decision::Exception);
}

#[test]
fn the_inspection_crl_exception_is_for_the_exact_literals_envoy_routes_and_nothing_else() {
    let snap = snapshot(&[], &[]);
    let on = crl_edge(&snap, true, CRL_DATA_IP);
    // What the filter did before the exception existed: no CRL address in the config.
    let today = crl_edge(&snap, true, "");
    let path = crl_path(CRL_KEY_ID);
    // Authorities: only `<data ip>` and `<data ip>:80`, compared as strings (Envoy's `^<ip>(:80)?$`).
    for authority in ["192.0.2.79.", "192.0.2.79.:80", "192.0.2.79:080", "192.0.2.79:", "[::ffff:192.0.2.79]",
                      "[::ffff:192.0.2.79]:80", "[192.0.2.79]", "192.0.2.79:8080", "192.0.2.79:443", "192.0.2.79:80:80",
                      "user@192.0.2.79", " 192.0.2.79", "192.0.2.79 ", "192.000.002.079", "192.0.2.7", "192.0.2.790",
                      "192.0.2.78", "198.51.100.79", "crl.example.test", ""] {
        planned_as_today(&get(authority, &path), &on, &today, &format!("authority {authority:?}"));
    }
    // Methods: GET and HEAD only, as Envoy's `:method` match (case-sensitive, RFC 9110).
    for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "get", "Head", " GET"] {
        for authority in ["192.0.2.79", "192.0.2.79:80"] {
            let mut r = get(authority, &path);
            r.method = method;
            planned_as_today(&r, &on, &today, &format!("method {method:?} {authority}"));
        }
    }
    // Paths: the whole `:path` is `/amastan/pki/` + 16 or more lowercase hex + `.crl`.
    let upper = CRL_KEY_ID.to_ascii_uppercase();
    let paths = [
        format!("/amastan/pki/../{CRL_KEY_ID}.crl"),
        format!("/amastan/pki/{CRL_KEY_ID}/../{CRL_KEY_ID}.crl"),
        format!("/amastan/pki/%2e%2e/{CRL_KEY_ID}.crl"),
        format!("/amastan/pki/{CRL_KEY_ID}%2ecrl"),
        format!("/amastan/pki/%30{}.crl", &CRL_KEY_ID[1..]),
        format!("/amastan/pki/{upper}.crl"),
        format!("/amastan/pki/{}.crl", "0".repeat(15)),
        format!("/amastan/pki/{}g.crl", &CRL_KEY_ID[1..]),
        format!("/amastan/pki/{CRL_KEY_ID}.crl/x"),
        format!("/amastan/pki/{CRL_KEY_ID}.crl/"),
        format!("/amastan/pki/{CRL_KEY_ID}"),
        format!("/amastan/pki/{CRL_KEY_ID}.CRL"),
        format!("/amastan/pki/{CRL_KEY_ID}.crl.crl"),
        // A query string is refused: Envoy's route regex sees the path without it, but the bump serves no
        // query and a refused exception only means the request is classified as today.
        format!("/amastan/pki/{CRL_KEY_ID}.crl?x"),
        format!("/amastan/pki/{CRL_KEY_ID}.crl?"),
        format!("/amastan/pki/{CRL_KEY_ID}.crl#x"),
        format!("/amastan/pki/{CRL_KEY_ID}.crl;x"),
        format!("/amastan/pki/sub/{CRL_KEY_ID}.crl"),
        format!("//amastan/pki/{CRL_KEY_ID}.crl"),
        format!("/amastan//pki/{CRL_KEY_ID}.crl"),
        format!("/AMASTAN/pki/{CRL_KEY_ID}.crl"),
        "/amastan/pki/.crl".to_string(),
        "/amastan/pki/".to_string(),
        "/".to_string(),
    ];
    for p in &paths {
        for authority in ["192.0.2.79", "192.0.2.79:80"] {
            planned_as_today(&get(authority, p), &on, &today, &format!("path {p:?} {authority}"));
        }
    }
    // No usable data address in the config: the exception never applies, whatever the authority says.
    for data_ip in ["", "127.0.0.1", "0.0.0.0", "crl.example.test", "192.0.2.79."] {
        let e = crl_edge(&snap, true, data_ip);
        for authority in [data_ip.to_string(), format!("{data_ip}:80"), CRL_DATA_IP.to_string()] {
            planned_as_today(&get(&authority, &path), &e, &today, &format!("config {data_ip:?} authority {authority:?}"));
        }
    }
}

#[test]
fn the_appeal_post_is_unchanged_with_the_inspection_crl_exception_on() {
    let snap = snapshot(&[CRL_DATA_IP], &[]);
    let e = crl_edge(&snap, true, CRL_DATA_IP);
    let path = crl_path(CRL_KEY_ID);
    for authority in ["192.0.2.79", "192.0.2.79:80"] {
        let mut post = get(authority, "/appeal");
        post.method = "POST";
        assert_eq!(decide(&post, &e, None, None), Decision::Exception, "{authority}");
        assert_ne!(decide(&get(authority, "/appeal"), &e, None, None), Decision::Exception, "{authority}");
        // The form's POST to the CRL path is not the appeal and not the CRL GET.
        let mut post_crl = get(authority, &path);
        post_crl.method = "POST";
        assert_ne!(decide(&post_crl, &e, None, None), Decision::Exception, "{authority}");
    }
}

#[test]
fn the_l2_key_carries_the_port_and_static_paths_use_a_separate_method() {
    let k443 = cache_key("example.org", Some(443), "CONNECT", "ja3ja3ja3", 7);
    let k22 = cache_key("example.org", Some(22), "CONNECT", "ja3ja3ja3", 7);
    assert_ne!(k443, k22);
    assert!(k443.contains("example.org:443"), "{k443}");
    assert_eq!(cache_key("Example.ORG.", None, "get", "", 7), cache_key("example.org", None, "GET", "", 7));
    assert_ne!(cache_key("example.org", None, "GET", "", 7), cache_key("example.org", Some(8080), "GET", "", 7));
    assert_ne!(
        cache_key("site.test", None, "GET", "", 9),
        cache_key("site.test", None, &l2_static_method("GET"), "", 9)
    );
    use crate::request_plan::{connect_port, l2_key_port};
    assert_eq!(connect_port("example.org:22"), Some(22));
    assert_eq!(connect_port("example.org"), Some(443));
    assert_eq!(connect_port("example.org:0"), None);
    assert_eq!(l2_key_port("example.org:80", Some("http")), None);
    assert_eq!(l2_key_port("example.org", Some("http")), None);
    assert_eq!(l2_key_port("example.org:443", Some("https")), None);
    assert_eq!(l2_key_port("example.org:8080", Some("http")), Some(8080));
    assert_eq!(l2_key_port("example.org:443", Some("http")), Some(443));
}

#[test]
fn the_bundle_port_list_always_keeps_80_and_443_and_rejects_garbage() {
    assert_eq!(parse_http_ports(&serde_json::json!([8443, 443, 80, 8443])), Some(vec![80, 443, 8443]));
    assert_eq!(parse_http_ports(&serde_json::json!([8443])), Some(vec![80, 443, 8443]));
    assert_eq!(parse_http_ports(&serde_json::json!([])), Some(vec![80, 443]));
    for bad in [serde_json::json!([0]), serde_json::json!([65536]), serde_json::json!(["22"]),
                serde_json::json!([22.5]), serde_json::json!("80"), serde_json::json!(null),
                serde_json::json!({"ports": [1]}), serde_json::json!([true]),
                serde_json::json!((1..=65).collect::<Vec<_>>())] {
        assert_eq!(parse_http_ports(&bad), None, "{bad}");
    }
    assert_eq!(ports_to_shared(&[80, 443, 8443]), "80,443,8443");
    assert_eq!(ports_from_shared("80,443,8443"), Some(vec![80, 443, 8443]));
    assert_eq!(ports_from_shared("8443"), Some(vec![80, 443, 8443]));
    assert_eq!(ports_from_shared("80,x"), None);
    assert_eq!(ports_from_shared(""), None);
}

#[test]
fn l1_lookups_happen_only_after_the_exceptions_and_the_port_rule() {
    let snap = snapshot(&["blocked.test"], &[]);
    let e = edge(&snap, true, &DEFAULT_HTTP_PORTS);
    let p = plan_plain_request(&get("blocked.test:2222", "/"), &e, || panic!("no L2 lookup for a refused port"), || None);
    assert_eq!((p.decision, p.l1), (Decision::RefusePort, None));
    let p = plan_plain_request(&get("blocked.test", "/app.js"), &e, || None, || None);
    assert_eq!(p.l1, Some((LocalVerdict::Block, L1HitKind::BlockExact)));
}