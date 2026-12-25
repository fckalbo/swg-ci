//! W11 round 2 (FINDING W11-EDGE-AUTHORITY-LEAK, CTO ruling W11 HEADS): the Activity edge record of a refused
//! authority the edge cannot parse carries a fixed placeholder host and the parse-error class, never the bytes or
//! any part of them (no unkeyed digest; with the path-hash key, a keyed one). No record and no sidecar body carries
//! a login, encoded or not. The placeholder and the class field are the contract in
//! `tests/contracts/edge_unparseable_authority.json`, which the sidecar's ingest test reads too.
//! Driven through the fake host (`host_fake.rs`).

use crate::bundle_response_tests::bare_root;
use crate::edge_decisions::FLUSH_AFTER_MS;
use crate::host_fake::{self as host, Call, Reply};
use crate::request_plan::AuthorityError;
use crate::Root;
use proxy_wasm::traits::{HttpContext, RootContext};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CONTRACT: &str = include_str!("../../tests/contracts/edge_unparseable_authority.json");
const SVC: &str = "svc-header.svc-claims.svc-signature";
const KEY: &str = "k-w11-path-hash-key";
/// The brief's unparseable authorities (CONNECT adds `:443`) and their class.
const UNPARSEABLE: [(&str, &str); 3] = [
    ("user%3Apass%40host.test", "percent"),
    ("User%3aPass%40Host.Test", "percent"),
    ("@host.test", "empty_userinfo"),
];
/// A literal login: parseable; the record and every body carry the host after the last `@`.
const LITERAL: &str = "user:pass@host.test";
/// Nothing of the login, in any case, encoded or not.
const NEEDLES: [&str; 4] = ["user", "pass", "%3a", "%40"];

fn contract() -> Value {
    serde_json::from_str(CONTRACT).expect("contract fixture")
}

fn placeholder() -> String {
    contract()["placeholder_host"].as_str().expect("placeholder_host").to_string()
}

fn class_flags(class: &str) -> String {
    format!("{}={class}", contract()["class_flag"].as_str().expect("class_flag"))
}

#[derive(Clone, Copy)]
struct Cfg {
    key: Option<&'static str>,
    enforce: bool,
    fail_open: bool,
}

fn config(cfg: Cfg) -> Vec<u8> {
    let mut v = serde_json::json!({
        "policy_dir": "/nonexistent/w11-edge-authority",
        "shadow": false,
        "enforce": cfg.enforce,
        "fail_open": cfg.fail_open,
        "classify_jwt": SVC,
    });
    if let Some(k) = cfg.key {
        v["path_hash_key"] = Value::from(k);
    }
    v.to_string().into_bytes()
}

struct Run {
    calls: Vec<Call>,
    replies: Vec<Reply>,
    /// The records queued at `on_log` (before the batch).
    queued: Vec<Value>,
    /// The records the decision batch carried.
    batch: Vec<Value>,
    logs: Vec<String>,
}

const BLOCK_PAGE: &str = r#"{"block_html":"<!DOCTYPE html><html><body>sidecar page</body></html>"}"#;

fn answer(f: &mut dyn HttpContext) {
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
                "/classify" | "/classify/fast" => r#"{"verdict":"allow","score":0.1}"#,
                "/block-page" => BLOCK_PAGE,
                "/audit/tunnel" => r#"{"ok":true}"#,
                _ => continue,
            };
            host::set_call_response("200", body.as_bytes());
            f.on_http_call_response(c.token, 1, body.len(), 0);
        }
    }
}

/// One request, its answers, `on_log`, then the root's decision batch; `refuse` fails the request's own calls.
fn run(cfg: Cfg, req: &[(&str, &str)], sni: Option<&str>, refuse: bool) -> Run {
    host::reset();
    let bytes = config(cfg);
    host::set_plugin_config(&bytes);
    let mut root: Root = bare_root(None);
    assert!(root.on_configure(bytes.len()));
    host::set_request_headers(req);
    host::set_property(&["source", "address"], b"192.0.2.50:51000");
    if let Some(name) = sni {
        host::set_property(&["connection", "requested_server_name"], name.as_bytes());
    }
    host::refuse_calls(refuse);
    let mut f = root.create_http_context(11).expect("http context");
    f.on_http_request_headers(req.len(), true);
    answer(&mut *f);
    f.on_log();
    let queued = host::queued_items().iter().map(|b| serde_json::from_slice(b).expect("record")).collect();
    host::refuse_calls(false);
    root.drain_edge_queue(1_000);
    root.flush_edge_decisions_if_due(1_000 + FLUSH_AFTER_MS);
    let calls = host::calls();
    let batch = calls
        .iter()
        .filter(|c| c.path() == "/audit/edge-decisions")
        .flat_map(|c| c.json().expect("batch body")["records"].as_array().cloned().unwrap_or_default())
        .collect();
    Run {
        calls,
        replies: host::replies(),
        queued,
        batch,
        logs: host::logs().into_iter().map(|(_, l)| l).collect(),
    }
}

fn plain(authority: &str) -> Vec<(&str, &str)> {
    vec![(":method", "GET"), (":authority", authority), (":path", "/p"), (":scheme", "http")]
}

fn connect(authority: &str) -> Vec<(&str, &str)> {
    vec![(":method", "CONNECT"), (":authority", authority)]
}

fn digest16(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    format!("{:x}", h.finalize())[..16].to_string()
}

/// No call (upstream, any header, the body) and no queued or batched record carries any part of the login, nor
/// the unkeyed digest of the refused authority. The parse-error class is a fixed word, not the client's bytes
/// (`empty_userinfo` has `user` in it): it is taken out before the scan.
fn assert_no_login(r: &Run, authority: &str, what: &str) {
    let unkeyed = digest16(&[authority.as_bytes()]);
    let mut texts: Vec<(String, String)> = Vec::new();
    for c in &r.calls {
        texts.push((format!("{} upstream", c.path()), c.upstream.clone()));
        for (k, v) in &c.headers {
            texts.push((format!("{} header {k}", c.path()), format!("{k}: {v}")));
        }
        texts.push((format!("{} body", c.path()), String::from_utf8_lossy(&c.body).into_owned()));
    }
    for rec in r.queued.iter().chain(&r.batch) {
        texts.push(("record".into(), rec.to_string()));
    }
    let classes: Vec<String> = AuthorityError::ALL.iter().map(|e| class_flags(e.label())).collect();
    for (where_, t) in texts {
        let mut low = t.to_ascii_lowercase();
        for c in &classes {
            low = low.replace(c.as_str(), "");
        }
        for n in NEEDLES {
            assert!(!low.contains(n), "{what}: {where_} carries {n:?}: {t}");
        }
        assert!(!t.contains(&unkeyed), "{what}: {where_} carries the unkeyed digest of the authority: {t}");
    }
}

/// Every queued and batched record is the placeholder with the class, port 0, no truncation flag, and the keyed
/// digest only with the key.
fn assert_placeholder_records(r: &Run, authority: &str, class: &str, key: Option<&str>, what: &str) {
    assert_eq!(r.queued.len(), 1, "{what}: one record queued: {:?}", r.queued);
    assert_eq!(r.batch.len(), 1, "{what}: the batch carries it: {:?}", r.batch);
    for rec in r.queued.iter().chain(&r.batch) {
        assert_eq!(rec["host"], placeholder().as_str(), "{what}: {rec}");
        assert_eq!(rec["response_flags"], class_flags(class).as_str(), "{what}: {rec}");
        assert_eq!(rec["port"], 0, "{what}: no part of the authority, not its port: {rec}");
        assert!(rec.get("host_truncated").is_none(), "{what}: {rec}");
        match key {
            Some(k) => assert_eq!(
                rec["host_digest"],
                digest16(&[k.as_bytes(), authority.as_bytes()]).as_str(),
                "{what}: keyed as path_hash is: {rec}"
            ),
            None => assert!(rec.get("host_digest").is_none(), "{what}: no key, no digest: {rec}"),
        }
    }
}

fn cfgs() -> [Cfg; 4] {
    [
        Cfg { key: None, enforce: false, fail_open: false },
        Cfg { key: Some(KEY), enforce: false, fail_open: false },
        Cfg { key: None, enforce: true, fail_open: true },
        Cfg { key: Some(KEY), enforce: true, fail_open: true },
    ]
}

#[test]
fn a_refused_unparseable_connect_authority_is_recorded_as_the_placeholder_with_its_class() {
    for cfg in cfgs() {
        for (a, class) in UNPARSEABLE {
            let authority = format!("{a}:443");
            let what = format!("CONNECT {authority:?} key={:?} enforce={}", cfg.key.is_some(), cfg.enforce);
            let r = run(cfg, &connect(&authority), None, false);
            assert_eq!(r.replies.iter().map(|x| x.status).collect::<Vec<_>>(), [403], "{what}: refused");
            assert!(r.calls.iter().all(|c| c.path() == "/audit/edge-decisions"), "{what}: only the batch");
            assert_placeholder_records(&r, &authority, class, cfg.key, &what);
            assert_no_login(&r, &authority, &what);
        }
    }
}

#[test]
fn a_refused_unparseable_plain_authority_is_recorded_as_the_placeholder_with_its_class() {
    for cfg in cfgs() {
        for (a, class) in UNPARSEABLE {
            let what = format!("GET {a:?} key={:?} enforce={}", cfg.key.is_some(), cfg.enforce);
            let r = run(cfg, &plain(a), None, false);
            assert_eq!(r.replies.iter().map(|x| x.status).collect::<Vec<_>>(), [403], "{what}: refused");
            assert!(r.calls.iter().all(|c| c.path() == "/audit/edge-decisions"), "{what}: only the batch");
            assert_placeholder_records(&r, a, class, cfg.key, &what);
            assert_eq!(r.queued[0]["method"], "GET", "{what}");
            assert_no_login(&r, a, &what);
        }
    }
}

/// A TLS server name that differs from the authority is checked before the parse gate. With enforce off the edge
/// blocks (the record and the sidecar's block page); with enforce on the plan refuses the authority.
#[test]
fn an_unparseable_authority_on_the_sni_mismatch_path_reaches_no_record_or_body() {
    for cfg in cfgs() {
        for (a, class) in UNPARSEABLE {
            let what = format!("GET {a:?} sni=other.test key={:?} enforce={}", cfg.key.is_some(), cfg.enforce);
            let r = run(cfg, &plain(a), Some("other.test"), false);
            assert_placeholder_records(&r, a, class, cfg.key, &what);
            assert_no_login(&r, a, &what);
            if !cfg.enforce {
                let page = r.calls.iter().find(|c| c.path() == "/block-page").expect("the sidecar's block page");
                let url = page.json().expect("block page body")["url"].as_str().unwrap_or_default().to_string();
                assert_eq!(url, format!("http://{}/p", placeholder()), "{what}");
            }
        }
    }
}

/// A literal login is parseable: the sidecar decides on the host after the last `@`, and any record (a degraded
/// one when the sidecar cannot answer) carries that host only.
#[test]
fn a_literal_login_reaches_no_record_or_body() {
    for cfg in cfgs() {
        for refuse in [false, true] {
            let what = format!("{LITERAL:?} key={:?} enforce={} refused={refuse}", cfg.key.is_some(), cfg.enforce);
            let authority = format!("{LITERAL}:443");
            for (req, sni) in [
                (connect(&authority), None),
                (plain(LITERAL), None),
                (plain(LITERAL), Some("other.test")),
            ] {
                let r = run(cfg, &req, sni, refuse);
                let auth = req[1].1;
                assert_no_login(&r, auth, &format!("{what} {req:?} sni={sni:?}"));
                for rec in r.queued.iter().chain(&r.batch) {
                    assert_eq!(rec["host"], "host.test", "{what}: {rec}");
                    assert!(rec["response_flags"].as_str().is_some_and(|f| !f.contains("unparseable")), "{rec}");
                }
                if refuse && sni.is_none() {
                    assert_eq!(r.queued.len(), 1, "{what} {req:?}: the degraded record: {:?}", r.queued);
                }
                for c in &r.calls {
                    if let Some(url) = c.json().and_then(|v| v["url"].as_str().map(str::to_string)) {
                        assert!(url.starts_with("http://host.test") || url.starts_with("https://host.test"), "{url}");
                    }
                }
            }
        }
    }
}

/// The record the sidecar's ingest test takes (`tests/contracts/edge_unparseable_authority.json`) is the one the
/// filter queues.
#[test]
fn the_queued_record_is_the_contract_record() {
    let want = contract()["connect_record"].clone();
    let r = run(Cfg { key: None, enforce: false, fail_open: false }, &connect("user%3Apass%40host.test:443"), None, false);
    let got = &r.queued[0];
    for (k, v) in want.as_object().expect("connect_record") {
        assert_eq!(&got[k], v, "field {k}: {got}");
    }
    for absent in ["host_digest", "host_truncated", "client_identity", "cached_from"] {
        assert!(got.get(absent).is_none(), "{absent}: {got}");
    }
    let c = contract();
    let classes: Vec<&str> = c["classes"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let labels: Vec<&str> = AuthorityError::ALL.iter().map(|e| e.label()).collect();
    assert_eq!(labels, classes, "the contract lists every parse-error class the record can carry");
}

/// Round 2 item 2: the `sni=` field of the Host/SNI mismatch line prints `log_host` of the server name.
#[test]
fn the_sni_field_prints_the_normalised_host_or_the_length_and_class() {
    for cfg in cfgs() {
        let sni = "user%3Apass%40other.test";
        let r = run(cfg, &plain("unlisted.test"), Some(sni), false);
        let want = format!(
            "Host/SNI mismatch authority=unlisted.test sni=unparseable(len={} class=percent) enforce={}",
            sni.len(),
            cfg.enforce
        );
        assert!(r.logs.iter().any(|l| *l == want), "{want:?} in {:?}", r.logs);
        for l in &r.logs {
            let low = l.to_ascii_lowercase();
            for n in NEEDLES {
                assert!(!low.contains(n), "{n:?} in the log line {l:?}");
            }
        }
        assert_no_login(&r, sni, "sni");
        // A literal login in the server name: the host after the last `@`.
        let r = run(cfg, &plain("unlisted.test"), Some("user:pass@other.test"), false);
        let want = format!("Host/SNI mismatch authority=unlisted.test sni=other.test enforce={}", cfg.enforce);
        assert!(r.logs.iter().any(|l| *l == want), "{want:?} in {:?}", r.logs);
    }
}
