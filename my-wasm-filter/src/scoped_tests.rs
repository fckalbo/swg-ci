//! W11 slice 5 (plan §3.2): the scoped-host set at the edge. T-W-01..06 (§6.1), the fail-closed reading (CTO
//! ruling Q4a), the scoped revision in the L2 key (Q4), "an empty set plans exactly as today" (brief item 9),
//! the contract fixture T-C-01/T-C-02 (§6.3), the decided_by vocabulary T-C-03, and the T-F-01 benchmark (§6.5).
//! Round 2 (W11 lead review, CTO ruling W11 S5): F1 (a scoped L1 block goes to the sidecar, a failure still
//! blocks), F2 (userinfo is never decided at the edge, an unparseable authority is refused) and F3 (no L2 entry
//! crosses unloaded windows).

use crate::edge_decisions::{
    cap_identity_for_budget, decided_by_for, DECIDED_BY_ALLOW_BLOOM, DECIDED_BY_ALLOW_LIST, DECIDED_BY_BLOCK_LIST,
    DECIDED_BY_DEFAULT_ALLOW, DECIDED_BY_DEFAULT_BLOCK, DECIDED_BY_DEGRADED, DECIDED_BY_L2, DECIDED_BY_PORT,
    DECIDED_BY_SIDECAR, DECIDED_BY_SUFFIX_ALLOW,
};
use crate::policy_snapshot::{
    build_classify_url, honour_cached_verdict, host_matches_saas_rbi, inspection_crl_bypass, is_bump_host,
    l2_cache_verdict, l2_cache_verdict_for, normalize_host, appeal_path_bypass, L1HitKind, LocalVerdict,
    PolicySnapshot,
};
use crate::request_plan::{
    authority_port, authority_shape, authority_without_userinfo, connect_l1_block_is_local, connect_l2_port,
    connect_reads_l2, is_large_upload, normalize_static_path, plain_l2_write_key, plan_plain_request,
    plan_sni_mismatch, port_allowed, AuthorityShape, Decision, EdgePolicy, PlainRequest, DEFAULT_HTTP_PORTS,
};
use crate::scoped_hosts::{
    scoped_failure_fallback, sidecar_failure_verdict, valid_scoped_name, FailureVerdict, ScopedFallback,
    ScopedMatch, ScopedUnreadable, MAX_SCOPED_SUFFIXES,
};
use crate::verdict_cache::{cache_key, cache_key_at, cache_key_for, next_unloaded_namespace};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use std::cell::Cell;

// ---------------------------------------------------------------------------------------------------------
// Encoders (the formats the sidecar writes: suffix_compiler.py, scoped_set.py)

fn exact_bin_in_order(hosts: &[String]) -> Vec<u8> {
    let mut payload = Vec::new();
    let mut index = Vec::new();
    for h in hosts {
        index.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        index.push(h.len() as u8);
        index.extend_from_slice(&[0u8; 3]);
        payload.extend_from_slice(h.as_bytes());
    }
    let mut out = b"SWGEXCT1".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(hosts.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 14]);
    out.extend(index);
    out.extend(payload);
    out
}

pub(crate) fn exact_b64(hosts: &[&str]) -> String {
    let mut sorted: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
    sorted.sort();
    sorted.dedup();
    B64.encode(exact_bin_in_order(&sorted))
}

fn suffix_b64(rules: &[(&str, u8, u8)]) -> String {
    let mut sorted = rules.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut payload = Vec::new();
    let mut index = Vec::new();
    for (s, verdict, class) in &sorted {
        index.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        index.extend_from_slice(&[s.len() as u8, *verdict, *class, 0]);
        payload.extend_from_slice(s.as_bytes());
    }
    let mut out = b"SWGSUF1\0".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 14]);
    out.extend(index);
    out.extend(payload);
    B64.encode(out)
}

pub(crate) fn merged(base: &Value, extra: &Value) -> Value {
    let mut out = base.clone();
    for (k, v) in extra.as_object().expect("extra object") {
        out[k] = v.clone();
    }
    out
}

fn snap(bundle: &Value) -> PolicySnapshot {
    PolicySnapshot::try_parse_plugin_policy(bundle.to_string().as_bytes()).expect("bundle parses")
}

/// Lists: `allowed.test` and `allowlisted-scoped.test` on the allow list, `blocked.test` and
/// `blocklisted-scoped.test` on the block list, suffix allow `example.org`, suffix block `example.net`.
fn lists_bundle() -> Value {
    json!({
        "version": 9,
        "suffix_b64": suffix_b64(&[("example.org", 0, 0), ("example.net", 1, 0)]),
        "allow_exact": ["allowed.test", "allowlisted-scoped.test"],
        "block_exact": ["blocked.test", "blocklisted-scoped.test"],
    })
}

/// Exact `scoped.test`, `allowlisted-scoped.test`, `blocklisted-scoped.test`, `xn--bcher-kva.example`,
/// `intranet`; suffix `corp.test` and `example.org`; fallbacks; revision 7.
fn scoped_fields() -> Value {
    json!({
        "scoped_exact_b64": exact_b64(&["scoped.test", "allowlisted-scoped.test", "blocklisted-scoped.test",
                                         "xn--bcher-kva.example", "intranet", "fb-allow.test", "fb-block.test"]),
        "scoped_suffix": ["corp.test", "example.org"],
        "scoped_rev": 7,
        "scoped_fallback": {"fb-allow.test": "allow", "fb-block.test": "block", "scoped.test": "allow"},
    })
}

fn scoped_snap() -> PolicySnapshot {
    snap(&merged(&lists_bundle(), &scoped_fields()))
}

fn get(authority: &str) -> PlainRequest<'_> {
    PlainRequest { method: "GET", path: "/", authority, scheme: Some("http"), upgrade: false,
                   content_length: None, chunked: false }
}

fn edge(snapshot: &PolicySnapshot, enforce: bool) -> EdgePolicy<'_> {
    EdgePolicy {
        snapshot,
        http_ports: &DEFAULT_HTTP_PORTS,
        enforce,
        appeal_bypass_host: "192.0.2.10",
        appeal_tls_connect_ip: "192.0.2.10",
        saas_rbi_hosts: "",
        now_ms: 0,
    }
}

const CLASSIFY: Decision = Decision::Classify { large_upload: false, static_policy: false };

/// (decision, l2 calls, l2-static calls).
fn decide_counting(r: &PlainRequest, e: &EdgePolicy, l2: Option<LocalVerdict>, l2s: Option<LocalVerdict>)
                   -> (Decision, u32, u32) {
    let (a, b) = (Cell::new(0u32), Cell::new(0u32));
    let d = plan_plain_request(r, e, || { a.set(a.get() + 1); l2 }, || { b.set(b.get() + 1); l2s }).decision;
    (d, a.get(), b.get())
}

fn decide(r: &PlainRequest, e: &EdgePolicy, l2: Option<LocalVerdict>, l2s: Option<LocalVerdict>) -> Decision {
    decide_counting(r, e, l2, l2s).0
}

fn scoped_of(s: &PolicySnapshot, authority: &str) -> ScopedMatch {
    s.scoped_match(&normalize_host(authority))
}

// ---------------------------------------------------------------------------------------------------------
// T-W-01: parse, absent, unknown field

#[test]
fn t_w_01_a_bundle_with_scoped_fields_parses() {
    let s = scoped_snap();
    assert!(s.is_loaded());
    assert_eq!(s.scoped_rev(), 7);
    assert_eq!(s.scoped_unreadable(), None);
    assert_eq!(scoped_of(&s, "scoped.test"), ScopedMatch::Scoped);
    assert_eq!(scoped_of(&s, "a.corp.test"), ScopedMatch::Scoped);
    assert_eq!(scoped_of(&s, "unlisted.test"), ScopedMatch::NotScoped);
    // The lists of the same bundle still load (the scoped part is beside them, not instead of them).
    assert_eq!(s.lookup_l1("allowed.test").0, LocalVerdict::Allow);
    assert_eq!(s.lookup_l1("blocked.test").0, LocalVerdict::Block);
}

#[test]
fn t_w_01_a_bundle_without_scoped_fields_is_an_empty_set_not_an_error() {
    for s in [snap(&lists_bundle()), PolicySnapshot::empty()] {
        assert_eq!(s.scoped_rev(), 0);
        assert_eq!(s.scoped_unreadable(), None);
        for host in ["scoped.test", "a.corp.test", "allowed.test", "intranet", ""] {
            assert_eq!(scoped_of(&s, host), ScopedMatch::NotScoped, "{host}");
        }
    }
    // Null is absent; an explicitly empty set with revision 0 is the empty set too.
    let nulls = json!({"scoped_exact_b64": null, "scoped_suffix": null, "scoped_rev": null, "scoped_fallback": null});
    let empty = json!({"scoped_suffix": [], "scoped_rev": 0, "scoped_fallback": {}, "scoped_exact_b64": exact_b64(&[])});
    for extra in [nulls, empty] {
        let s = snap(&merged(&lists_bundle(), &extra));
        assert_eq!(s.scoped_unreadable(), None, "{extra}");
        assert_eq!(scoped_of(&s, "scoped.test"), ScopedMatch::NotScoped, "{extra}");
    }
}

#[test]
fn t_w_01_an_unknown_field_is_ignored() {
    let extra = json!({"scoped_future_v2": {"x": 1}, "identity_rules": [1, 2, 3], "scoped_exact_v2": "zz"});
    let s = snap(&merged(&merged(&lists_bundle(), &scoped_fields()), &extra));
    assert_eq!(s.scoped_unreadable(), None);
    assert_eq!(scoped_of(&s, "scoped.test"), ScopedMatch::Scoped);
    assert_eq!(s.lookup_l1("allowed.test").0, LocalVerdict::Allow);
}

// ---------------------------------------------------------------------------------------------------------
// Matching: exact, suffix on a label boundary, normalisation

#[test]
fn scoped_matching_exact_suffix_label_boundary_and_normalisation() {
    let s = scoped_snap();
    let cases: &[(&str, ScopedMatch)] = &[
        ("scoped.test", ScopedMatch::Scoped),
        ("SCOPED.Test:443", ScopedMatch::Scoped),
        ("scoped.test.", ScopedMatch::Scoped),
        ("scoped.test..:80", ScopedMatch::Scoped),
        ("alice@scoped.test", ScopedMatch::Scoped),
        ("alice:pw@scoped.test:8080", ScopedMatch::Scoped),
        ("sub.scoped.test", ScopedMatch::NotScoped),
        ("evilscoped.test", ScopedMatch::NotScoped),
        ("scoped.test.evil.test", ScopedMatch::NotScoped),
        ("corp.test", ScopedMatch::Scoped),
        ("a.corp.test", ScopedMatch::Scoped),
        ("x.y.z.corp.test", ScopedMatch::Scoped),
        ("evilcorp.test", ScopedMatch::NotScoped),
        ("corp.test.evil.test", ScopedMatch::NotScoped),
        ("example.org", ScopedMatch::Scoped),
        ("www.example.org", ScopedMatch::Scoped),
        ("evilexample.org", ScopedMatch::NotScoped),
        ("b\u{fc}cher.example", ScopedMatch::Scoped),
        ("XN--BCHER-KVA.example", ScopedMatch::Scoped),
        ("intranet", ScopedMatch::Scoped),
        ("intranet:8080", ScopedMatch::Scoped),
        ("198.51.100.7", ScopedMatch::NotScoped),
        ("[2001:db8::1]:443", ScopedMatch::NotScoped),
        ("", ScopedMatch::NotScoped),
    ];
    for (host, want) in cases {
        assert_eq!(scoped_of(&s, host), *want, "{host:?}");
    }
}

#[test]
fn scoped_names_follow_the_one_rule_the_builder_uses() {
    for ok in ["example.com", "a-b.example", "xn--bcher-kva.example", "intranet", "0.example", "a.b.c.d.e"] {
        assert!(valid_scoped_name(ok), "{ok}");
    }
    let long_label = format!("{}.example", "a".repeat(64));
    let long_name = format!("{}.example", ["a"; 125].join("."));
    for bad in ["", "Example.com", ".example.com", "example.com.", "a..b", "*.example.com", "ex ample.com",
                "b\u{fc}cher.example", "under_score.example", long_label.as_str(), long_name.as_str()] {
        assert!(!valid_scoped_name(bad), "{bad:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------
// T-W-02: a scoped host skips the L1 allow, the L2 and the static shortcuts

#[test]
fn t_w_02_scoped_plus_l1_allow_is_classify_not_l1_allow() {
    let s = scoped_snap();
    let e = edge(&s, true);
    let (d, l2_calls, l2s_calls) = decide_counting(&get("allowlisted-scoped.test"), &e, None, None);
    assert_eq!(d, CLASSIFY);
    assert_eq!((l2_calls, l2s_calls), (0, 0), "the L2 cache is not even read");
    // L1 suffix allow + scoped suffix.
    assert_eq!(s.lookup_l1("www.example.org").1, L1HitKind::SuffixAllow);
    assert_eq!(decide(&get("www.example.org"), &e, None, None), CLASSIFY);
    // The unscoped neighbour keeps its L1 allow.
    assert_eq!(decide(&get("allowed.test"), &e, None, None), Decision::L1Allow);
}

#[test]
fn t_w_02_scoped_plus_l2_allow_or_static_cache_is_classify() {
    let s = scoped_snap();
    let e = edge(&s, true);
    for path in ["/", "/app.js", "/logo.png?x=1"] {
        let mut r = get("scoped.test");
        r.path = path;
        for cached in [Some(LocalVerdict::Allow), Some(LocalVerdict::Block)] {
            let (d, l2_calls, l2s_calls) = decide_counting(&r, &e, cached, cached);
            assert_eq!(d, CLASSIFY, "{path} {cached:?}");
            assert_eq!((l2_calls, l2s_calls), (0, 0), "{path}");
        }
    }
    // Upgrades and large uploads keep their sidecar path flags.
    let mut ws = get("a.corp.test");
    ws.upgrade = true;
    assert_eq!(decide(&ws, &e, Some(LocalVerdict::Allow), None), CLASSIFY);
    let upload = PlainRequest { method: "POST", path: "/u", authority: "scoped.test", scheme: Some("http"),
                                upgrade: false, content_length: Some("71680"), chunked: false };
    assert_eq!(decide(&upload, &e, Some(LocalVerdict::Allow), None),
               Decision::Classify { large_upload: true, static_policy: false });
    // Not scoped: the cache still answers, as today.
    assert_eq!(decide(&get("unlisted.test"), &e, Some(LocalVerdict::Allow), None), Decision::L2Allow);
}

#[test]
fn l1_block_on_a_scoped_host_goes_to_the_sidecar() {
    let s = scoped_snap();
    // Round 2 (F1): enforce off, a scoped host's L1 block goes to the sidecar too (round 1 answered it locally);
    // the unscoped neighbour keeps the local block page.
    assert_eq!(decide(&get("blocklisted-scoped.test"), &edge(&s, false), None, None), CLASSIFY);
    assert_eq!(decide(&get("blocked.test"), &edge(&s, false), None, None), Decision::L1Block);
    // Enforce on: the block already goes to the sidecar; scoped, the cached block is not read either.
    let (d, l2_calls, _) = decide_counting(&get("blocklisted-scoped.test"), &edge(&s, true),
                                           Some(LocalVerdict::Block), None);
    assert_eq!((d, l2_calls), (CLASSIFY, 0));
    assert_eq!(decide(&get("blocked.test"), &edge(&s, true), Some(LocalVerdict::Block), None), Decision::L2Block);
}

#[test]
fn exceptions_and_refused_ports_come_before_the_scoped_set() {
    let s = scoped_snap();
    let e = edge(&s, true);
    let r = PlainRequest { method: "GET", path: "/", authority: "scoped.test:8080", scheme: Some("http"),
                           upgrade: false, content_length: None, chunked: false };
    assert_eq!(decide(&r, &e, None, None), Decision::RefusePort);
    let appeal = PlainRequest { method: "POST", path: "/appeal", authority: "192.0.2.10", scheme: Some("http"),
                                upgrade: false, content_length: None, chunked: false };
    assert_eq!(decide(&appeal, &e, None, None), Decision::Exception);
}

// ---------------------------------------------------------------------------------------------------------
// T-W-03: sidecar failure on a scoped host

#[test]
fn t_w_03_sidecar_failure_on_a_scoped_host_applies_scoped_fallback() {
    use ScopedFallback::{Allow, Block};
    use ScopedMatch::{NotScoped, Scoped, Unreadable};
    let table: &[(ScopedMatch, Option<ScopedFallback>, bool, Option<ScopedFallback>)] = &[
        (Scoped, Some(Allow), false, Some(Allow)),
        (Scoped, Some(Block), false, Some(Block)),
        (Scoped, None, false, None),
        // An L1 block keeps today's block path: a fallback never opens it.
        (Scoped, Some(Allow), true, None),
        (Scoped, Some(Block), true, None),
        // An unreadable set has no fallback; a host that is not scoped keeps today's path.
        (Unreadable, Some(Allow), false, None),
        (NotScoped, Some(Allow), false, None),
        (NotScoped, Some(Block), false, None),
    ];
    for (scoped, fallback, l1_block, want) in table {
        assert_eq!(scoped_failure_fallback(*scoped, *fallback, *l1_block), *want,
                   "{scoped:?} {fallback:?} l1_block={l1_block}");
    }
    let s = scoped_snap();
    assert_eq!(s.scoped_fallback("fb-allow.test"), Some(Allow));
    assert_eq!(s.scoped_fallback("FB-Block.test:443"), Some(Block));
    assert_eq!(s.scoped_fallback("alice@scoped.test."), Some(Allow));
    // Exact host only: a subdomain under a scoped suffix has no fallback of its own.
    assert_eq!(s.scoped_fallback("a.corp.test"), None);
    assert_eq!(s.scoped_fallback("unlisted.test"), None);
    let broken = snap(&merged(&merged(&lists_bundle(), &scoped_fields()), &json!({"scoped_suffix": "x"})));
    assert_eq!(broken.scoped_fallback("fb-allow.test"), None);
}

// ---------------------------------------------------------------------------------------------------------
// T-W-04: a scoped answer, or any cacheable:false answer, never enters L2

#[test]
fn t_w_04_scoped_or_non_cacheable_answers_never_enter_l2() {
    for verdict in ["allow", "block", "warn", "rbi", "license_block", "nonsense"] {
        for cacheable in [None, Some(true), Some(false)] {
            for scoped in [ScopedMatch::Scoped, ScopedMatch::Unreadable] {
                assert_eq!(l2_cache_verdict_for(verdict, cacheable, scoped), LocalVerdict::Miss,
                           "{verdict} {cacheable:?} {scoped:?}");
            }
            assert_eq!(l2_cache_verdict_for(verdict, cacheable, ScopedMatch::NotScoped),
                       l2_cache_verdict(verdict, cacheable), "{verdict} {cacheable:?}");
            if cacheable == Some(false) {
                assert_eq!(l2_cache_verdict_for(verdict, cacheable, ScopedMatch::NotScoped), LocalVerdict::Miss);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// T-W-05: identity-looking input never changes the plan

#[test]
fn t_w_05_identity_headers_cannot_reach_the_plan() {
    // The plan's only request input. A new field here (a header value) fails to compile until reviewed:
    // `Proxy-Authorization`, `x-amastan-user-id`, `x-forwarded-user` are not plan inputs.
    let r = get("scoped.test");
    let PlainRequest { method: _, path: _, authority: _, scheme: _, upgrade: _, content_length: _, chunked: _ } = r;
    // F-160: the identity headers do not key anything at the edge either.
    assert_eq!(cap_identity_for_budget(Some("device-1"), Some("alice"), Some("CORP\\alice")), "");
    // Credentials in the authority (the URL form of Proxy-Authorization) change neither the scoped lookup
    // nor the plan: the host is matched after the last `@`.
    let s = scoped_snap();
    let e = edge(&s, true);
    for authority in ["scoped.test", "alice@scoped.test", "alice:secret@scoped.test", "x-amastan-user-id@scoped.test",
                      "allowlisted-scoped.test", "bob:pw@allowlisted-scoped.test"] {
        assert_eq!(scoped_of(&s, authority), ScopedMatch::Scoped, "{authority}");
        assert_eq!(decide(&get(authority), &e, Some(LocalVerdict::Allow), Some(LocalVerdict::Allow)), CLASSIFY,
                   "{authority}");
    }
}

// ---------------------------------------------------------------------------------------------------------
// T-W-06: CONNECT to a scoped host goes to the sidecar

#[test]
fn t_w_06_connect_to_a_scoped_host_never_reads_l2() {
    let s = scoped_snap();
    for host in ["scoped.test:443", "allowlisted-scoped.test:443", "a.corp.test:8443", "SCOPED.test.:443"] {
        let m = scoped_of(&s, host);
        assert_eq!(m, ScopedMatch::Scoped, "{host}");
        assert!(!connect_reads_l2(false, false, m), "{host}");
    }
    assert!(connect_reads_l2(false, false, scoped_of(&s, "unlisted.test:443")));
    assert!(!connect_reads_l2(false, false, ScopedMatch::Unreadable));
    // Unchanged rules: inspection on or no key never read L2.
    assert!(!connect_reads_l2(true, false, ScopedMatch::NotScoped));
    assert!(!connect_reads_l2(false, true, ScopedMatch::NotScoped));
}

// ---------------------------------------------------------------------------------------------------------
// Item 4: a scoped_rev change drops L2 (the key carries it); revision 0 is today's key

#[test]
fn a_scoped_rev_change_moves_every_l2_key() {
    for (host, port, method) in [("example.org", None, "GET"), ("example.org", Some(443), "CONNECT"),
                                 ("site.test", Some(8080), "GET~STATIC")] {
        assert_eq!(cache_key_at(host, port, method, "ja3ja3ja3", 9, 0), cache_key(host, port, method, "ja3ja3ja3", 9));
        let k7 = cache_key_at(host, port, method, "ja3ja3ja3", 9, 7);
        let k8 = cache_key_at(host, port, method, "ja3ja3ja3", 9, 8);
        assert_ne!(k7, k8);
        assert_ne!(k7, cache_key(host, port, method, "ja3ja3ja3", 9));
        assert_ne!(cache_key_at(host, port, method, "", 9, 17), cache_key_at(host, port, method, "", 91, 7));
    }
}

// ---------------------------------------------------------------------------------------------------------
// Item 5: an unreadable scoped part fails closed (never "no scoped hosts")

fn unreadable_variants() -> Vec<(Value, ScopedUnreadable)> {
    let unsorted = B64.encode(exact_bin_in_order(&["zeta.test".to_string(), "alpha.test".to_string()]));
    let dup = B64.encode(exact_bin_in_order(&["alpha.test".to_string(), "alpha.test".to_string()]));
    let too_many: Vec<String> = (0..=MAX_SCOPED_SUFFIXES).map(|i| format!("s{i}.example")).collect();
    vec![
        (json!({"scoped_rev": "7"}), ScopedUnreadable::Rev),
        (json!({"scoped_rev": -1}), ScopedUnreadable::Rev),
        (json!({"scoped_rev": 1.5}), ScopedUnreadable::Rev),
        (json!({"scoped_rev": [7]}), ScopedUnreadable::Rev),
        (json!({"scoped_rev": 0}), ScopedUnreadable::Rev),
        (json!({"scoped_rev": null}), ScopedUnreadable::Rev),
        (json!({"scoped_exact_b64": "%%%not base64%%%"}), ScopedUnreadable::ExactB64),
        (json!({"scoped_exact_b64": "AAAA"}), ScopedUnreadable::ExactB64),
        (json!({"scoped_exact_b64": ""}), ScopedUnreadable::ExactB64),
        (json!({"scoped_exact_b64": 12}), ScopedUnreadable::ExactB64),
        (json!({"scoped_exact_b64": unsorted}), ScopedUnreadable::ExactB64),
        (json!({"scoped_exact_b64": dup}), ScopedUnreadable::ExactB64),
        (json!({"scoped_suffix": "corp.test"}), ScopedUnreadable::Suffix),
        (json!({"scoped_suffix": ["Corp.test"]}), ScopedUnreadable::Suffix),
        (json!({"scoped_suffix": ["*.corp.test"]}), ScopedUnreadable::Suffix),
        (json!({"scoped_suffix": [".corp.test"]}), ScopedUnreadable::Suffix),
        (json!({"scoped_suffix": ["corp.test", 5]}), ScopedUnreadable::Suffix),
        (json!({"scoped_suffix": too_many}), ScopedUnreadable::Suffix),
        (json!({"scoped_fallback": {"fb-allow.test": "maybe"}}), ScopedUnreadable::Fallback),
        (json!({"scoped_fallback": {"fb-allow.test": "ALLOW"}}), ScopedUnreadable::Fallback),
        (json!({"scoped_fallback": {"Bad Host": "allow"}}), ScopedUnreadable::Fallback),
        (json!({"scoped_fallback": ["fb-allow.test"]}), ScopedUnreadable::Fallback),
    ]
}

#[test]
fn an_unreadable_scoped_part_sends_every_shortcut_to_the_sidecar() {
    for (patch, reason) in unreadable_variants() {
        let s = snap(&merged(&merged(&lists_bundle(), &scoped_fields()), &patch));
        let label = patch.to_string();
        let label = &label[..label.len().min(80)];
        assert_eq!(s.scoped_unreadable(), Some(reason), "{label}");
        assert_eq!(s.scoped_rev(), 0, "{label}");
        assert!(s.is_loaded(), "{label}: the lists of the bundle still apply");
        let e = edge(&s, true);
        // Every host, scoped or not: no L1 allow, no cached answer, no static shortcut.
        for (host, path) in [("allowed.test", "/"), ("unlisted.test", "/"), ("unlisted.test", "/app.js"),
                             ("www.example.org", "/"), ("198.51.100.7", "/")] {
            let mut r = get(host);
            r.path = path;
            assert_eq!(scoped_of(&s, host), ScopedMatch::Unreadable, "{label} {host}");
            let (d, l2_calls, l2s_calls) = decide_counting(&r, &e, Some(LocalVerdict::Allow), Some(LocalVerdict::Allow));
            assert_eq!((d, l2_calls, l2s_calls), (CLASSIFY, 0, 0), "{label} {host}{path}");
        }
        // Round 2 (F1): an L1 block with enforce off goes to the sidecar too (round 1: L1Block); a refused port
        // stays refused.
        assert_eq!(decide(&get("blocked.test"), &edge(&s, false), None, None), CLASSIFY, "{label}");
        assert_eq!(decide(&get("blocked.test:8080"), &edge(&s, false), None, None), Decision::RefusePort, "{label}");
        // An unreadable set has no fallback.
        assert_eq!(s.scoped_fallback("fb-allow.test"), None, "{label}");
    }
}

#[test]
fn a_scoped_set_at_the_cap_reads_and_one_more_fails_closed() {
    let at_cap: Vec<String> = (0..MAX_SCOPED_SUFFIXES).map(|i| format!("s{i}.example")).collect();
    let s = snap(&merged(&lists_bundle(), &json!({"scoped_suffix": at_cap, "scoped_rev": 3})));
    assert_eq!(s.scoped_unreadable(), None);
    assert_eq!(scoped_of(&s, "a.s9999.example"), ScopedMatch::Scoped);
}

#[test]
fn a_rejected_bundle_with_a_scoped_set_is_unreadable_and_without_one_is_today() {
    // No suffix_b64: the whole bundle is rejected (today's rule, unchanged).
    let rejected_scoped = json!({"version": 3, "scoped_rev": 4, "scoped_suffix": ["corp.test"]});
    assert!(PolicySnapshot::try_parse_plugin_policy(rejected_scoped.to_string().as_bytes()).is_err());
    let s = PolicySnapshot::load_from_plugin_config(rejected_scoped.to_string().as_bytes());
    assert!(!s.is_loaded());
    assert_eq!(s.scoped_unreadable(), Some(ScopedUnreadable::BundleRejected));
    let (d, l2_calls, _) = decide_counting(&get("unlisted.test"), &edge(&s, true), Some(LocalVerdict::Allow), None);
    assert_eq!((d, l2_calls), (CLASSIFY, 0));
    // A rejected bundle without scoped fields: empty L1, the cache still answers (as today).
    let rejected_plain = json!({"version": 3, "block_exact": ["blocked.test"]});
    let s = PolicySnapshot::load_from_plugin_config(rejected_plain.to_string().as_bytes());
    assert_eq!(s.scoped_unreadable(), None);
    assert_eq!(decide(&get("unlisted.test"), &edge(&s, true), Some(LocalVerdict::Allow), None), Decision::L2Allow);
}

// ---------------------------------------------------------------------------------------------------------
// Item 9: with an empty scoped set, every plan is today's. `today_41dd132f::plan` is a frozen copy of
// `plan_plain_request` (and its private helpers) at 41dd132f; the grid runs the inputs of the existing plan
// tests (bypass_order_tests, w3_w_tests) and more through both.

mod today_41dd132f {
    use super::*;

    /// `policy_snapshot::normalize_host` at 41dd132f: everything before the first `:`, so `alice:pw@host` was
    /// `alice` (the bug F2 removes).
    pub fn normalize_host(authority: &str) -> String {
        let host = authority
            .split(':')
            .next()
            .unwrap_or(authority)
            .trim()
            .to_ascii_lowercase();
        if host.is_empty() {
            return String::new();
        }
        host.split('.')
            .map(crate::policy_snapshot::normalize_label)
            .collect::<Vec<_>>()
            .join(".")
    }

    const STATIC_EXTENSIONS: [&str; 18] = [
        ".css", ".js", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
        ".mp4", ".webm", ".ogg", ".pdf", ".txt", ".map",
    ];

    fn lab_benchmark_exception(req: &PlainRequest) -> bool {
        let path_only = req.path.split('?').next().unwrap_or("");
        path_only.starts_with("/lab/benchmark")
            && matches!(normalize_host(req.authority).as_str(), "sidecar-a" | "sidecar-b" | "sidecar-c" | "sidecar-d")
    }

    fn static_asset(method: &str, path: &str) -> bool {
        let m = method.to_ascii_uppercase();
        if m != "GET" && m != "HEAD" {
            return false;
        }
        let path_only = normalize_static_path(path);
        STATIC_EXTENSIONS.iter().any(|ext| path_only.ends_with(ext))
    }

    fn not_blocked_dns_name(authority: &str, l1: Option<(LocalVerdict, L1HitKind)>) -> bool {
        let Some((_, kind)) = l1 else {
            return false;
        };
        if matches!(kind, L1HitKind::SuffixBlock | L1HitKind::BlockExact | L1HitKind::BlockBloom) {
            return false;
        }
        let host = normalize_host(authority);
        let last_label_is_a_name = host
            .rsplit('.')
            .next()
            .and_then(|label| label.chars().next())
            .is_some_and(|c| c.is_ascii_alphabetic());
        is_bump_host(&host) && last_label_is_a_name
    }

    pub fn plan(
        req: &PlainRequest,
        edge: &EdgePolicy,
        l2: impl FnOnce() -> Option<LocalVerdict>,
        l2_static: impl FnOnce() -> Option<LocalVerdict>,
    ) -> (Decision, Option<(LocalVerdict, L1HitKind)>) {
        let plan = |decision, l1| (decision, l1);
        if appeal_path_bypass(req.method, req.path, req.authority, edge.appeal_bypass_host) {
            return plan(Decision::Exception, None);
        }
        if inspection_crl_bypass(req.method, req.path, req.authority, edge.appeal_tls_connect_ip) {
            return plan(Decision::Exception, None);
        }
        if !port_allowed(authority_port(req.authority, req.scheme), edge.http_ports) {
            return plan(Decision::RefusePort, None);
        }
        if lab_benchmark_exception(req) {
            return plan(Decision::Exception, None);
        }
        let domain = normalize_host(req.authority);
        let saas_rbi = host_matches_saas_rbi(&domain, edge.saas_rbi_hosts);
        let l1 = edge
            .snapshot
            .is_loaded()
            .then(|| edge.snapshot.lookup_l1_at(&domain, edge.now_ms));
        if let Some((verdict, _)) = l1 {
            if verdict == LocalVerdict::Block && !edge.enforce {
                return plan(Decision::L1Block, l1);
            }
            if verdict == LocalVerdict::Allow && edge.enforce && !saas_rbi {
                return plan(Decision::L1Allow, l1);
            }
        }
        match l2().and_then(|v| honour_cached_verdict(v, &domain, &edge.snapshot.allow_expires, edge.now_ms)) {
            Some(LocalVerdict::Block) => return plan(Decision::L2Block, l1),
            Some(LocalVerdict::Allow) if edge.enforce && !saas_rbi => return plan(Decision::L2Allow, l1),
            _ => {}
        }
        if !req.upgrade && static_asset(req.method, req.path) && not_blocked_dns_name(req.authority, l1) {
            match l2_static()
                .and_then(|v| honour_cached_verdict(v, &domain, &edge.snapshot.allow_expires, edge.now_ms))
            {
                Some(LocalVerdict::Block) => return plan(Decision::L2Block, l1),
                Some(LocalVerdict::Allow) if edge.enforce && !saas_rbi => return plan(Decision::L2Allow, l1),
                _ => {}
            }
            return plan(
                Decision::Classify {
                    large_upload: false,
                    static_policy: false,
                },
                l1,
            );
        }
        let large_upload = is_large_upload(req.method, req.content_length, req.chunked);
        plan(
            Decision::Classify {
                large_upload,
                static_policy: false,
            },
            l1,
        )
    }
}

fn equivalence_snapshots() -> Vec<(&'static str, PolicySnapshot)> {
    let lists = lists_bundle();
    let bloom_all = json!({"version": 4, "suffix_b64": suffix_b64(&[]), "bloom_bits": 64, "bloom_hashes": 3,
                           "block_bloom_b64": B64.encode([0xffu8; 8])});
    let timed = merged(&lists, &json!({"allow_expires": {"allowed.test": 5, "allowlisted-scoped.test": 50_000}}));
    let empty_fields = json!({"scoped_suffix": [], "scoped_rev": 0, "scoped_fallback": {}});
    let rev_only = json!({"scoped_rev": 12});
    let unrelated = json!({"scoped_exact_b64": exact_b64(&["unrelated-scoped.test"]),
                           "scoped_suffix": ["unrelated.example"], "scoped_rev": 5,
                           "scoped_fallback": {"unrelated-scoped.test": "block"}});
    let mut out = vec![("unloaded", PolicySnapshot::empty())];
    for (name, base) in [("lists", &lists), ("bloom_all", &bloom_all), ("timed", &timed)] {
        out.push((name, snap(base)));
        out.push((name, snap(&merged(base, &empty_fields))));
        out.push((name, snap(&merged(base, &rev_only))));
        out.push((name, snap(&merged(base, &unrelated))));
    }
    out
}

#[test]
fn an_empty_scoped_set_plans_exactly_as_41dd132f() {
    // Round 2 (CTO ruling W11 S5, F2): the authorities with userinfo and the unparseable ones are the only allowed
    // difference from 41dd132f, and they are named here: userinfo is never decided at the edge (Classify on the
    // true host, no L2 read, unless the port is refused) and an unparseable authority is refused (RefusePort).
    let hosts = ["allowed.test", "allowlisted-scoped.test", "blocked.test", "blocklisted-scoped.test",
                 "scoped.test", "unlisted.test", "cdn.unlisted.test", "www.example.org", "example.org",
                 "a.example.net", "198.51.100.7", "198.51.100.7:80", "127.1", "0x7f.1", "blocked.test.",
                 "intranet", "[2001:db8::1]", "user@blocked.test", "user:pw@allowed.test", "example.com:8080",
                 "192.0.2.10", "192.0.2.10:80", "sidecar-a", "b\u{fc}cher.example", "ALLOWED.TEST:443",
                 // Round 2: userinfo with a port, and unparseable authorities.
                 "x:y@blocked.test:80", "@blocked.test", "x@", "x@[::1", "x@allowed.test:99999", "blo\u{7}cked.test",
                 "[zz]", "x%3Ay%40blocked.test"];
    let differs = |h: &str| authority_shape(h) != AuthorityShape::Plain;
    let named_differences = hosts.iter().filter(|h| differs(h)).count() as u64;
    assert_eq!(named_differences, 10, "2 userinfo hosts of round 1, 1 more, 7 unparseable");
    let mut allowed_differences = 0u64;
    let paths = ["/", "/app.js", "/report.PDF", "/appeal", "/lab/benchmark/x",
                 "/amastan/pki/0123456789abcdef.crl"];
    let bodies: [(&str, Option<&str>, bool); 5] = [("GET", None, false), ("HEAD", None, false),
                                                   ("POST", Some("71680"), false), ("POST", Some("10"), false),
                                                   ("PUT", None, true)];
    let verdicts = [None, Some(LocalVerdict::Allow), Some(LocalVerdict::Block)];
    let mut compared = 0u64;
    for (name, s) in equivalence_snapshots() {
        for saas in ["", "allowed.test,example.org"] {
            for enforce in [true, false] {
                for now_ms in [0u64, 10_000] {
                    let e = EdgePolicy { saas_rbi_hosts: saas, now_ms, ..edge(&s, enforce) };
                    for host in hosts {
                        for path in paths {
                            for (method, cl, chunked) in bodies {
                                for upgrade in [false, true] {
                                    for scheme in [Some("http"), None] {
                                        let r = PlainRequest { method, path, authority: host, scheme, upgrade,
                                                               content_length: cl, chunked };
                                        for l2 in verdicts {
                                            for l2s in verdicts {
                                                let (a1, b1) = (Cell::new(0), Cell::new(0));
                                                let new = plan_plain_request(
                                                    &r, &e, || { a1.set(a1.get() + 1); l2 },
                                                    || { b1.set(b1.get() + 1); l2s });
                                                let (a0, b0) = (Cell::new(0), Cell::new(0));
                                                let old = today_41dd132f::plan(
                                                    &r, &e, || { a0.set(a0.get() + 1); l2 },
                                                    || { b0.set(b0.get() + 1); l2s });
                                                let scoped = s.scoped_match(&normalize_host(host));
                                                if scoped != ScopedMatch::NotScoped {
                                                    continue;
                                                }
                                                if differs(host) {
                                                    let refused = authority_shape(host) == AuthorityShape::Unparseable
                                                        || !port_allowed(authority_port(host, scheme), e.http_ports);
                                                    let want = if refused {
                                                        Decision::RefusePort
                                                    } else {
                                                        Decision::Classify {
                                                            large_upload: is_large_upload(method, cl, chunked),
                                                            static_policy: false,
                                                        }
                                                    };
                                                    assert_eq!((new.decision, a1.get(), b1.get(), new.uncached),
                                                               (want, 0, 0, !refused),
                                                               "{name} enforce={enforce} {method} {host:?}{path}");
                                                    allowed_differences += 1;
                                                    continue;
                                                }
                                                assert_eq!((new.decision, new.l1, a1.get(), b1.get()),
                                                           (old.0, old.1, a0.get(), b0.get()),
                                                           "{name} saas={saas} enforce={enforce} {method} {host}{path} \
                                                            upgrade={upgrade} l2={l2:?} l2s={l2s:?}");
                                                assert_eq!(new.scoped, ScopedMatch::NotScoped);
                                                compared += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // 13 snapshots x 2 x 2 x 2 x hosts x 6 paths x 5 bodies x 2 x 2 schemes x 9; none of these hosts is in the
    // unrelated set, so nothing is skipped. Round 2: 33 hosts; the 23 plain ones compared equal, the 10 named ones
    // (the 2 userinfo hosts round 1 compared equal, and 8 more) checked against the F2 rule instead.
    let per_host = 13 * 2 * 2 * 2 * 6 * 5 * 2 * 2 * 9;
    assert_eq!(hosts.len(), 33);
    assert_eq!(compared, 23 * per_host);
    assert_eq!(allowed_differences, named_differences * per_host);
}

// ---------------------------------------------------------------------------------------------------------
// T-C-01 / T-C-02: the shared contract fixture (built by sidecar/tests/test_w11_s05_scoped_set.py)

const FIXTURE: &str = include_str!("../../tests/contracts/edge_bundle_scoped.json");

fn decision_label(d: Decision) -> &'static str {
    match d {
        Decision::Exception => "exception",
        Decision::RefusePort => "refuse_port",
        Decision::L1Block => "l1_block",
        Decision::L1Allow => "l1_allow",
        Decision::L2Block => "l2_block",
        Decision::L2Allow => "l2_allow",
        Decision::Classify { large_upload: true, .. } => "classify_upload",
        Decision::Classify { .. } => "classify",
    }
}

fn cached(v: &Value) -> Option<LocalVerdict> {
    match v.as_str() {
        Some("allow") => Some(LocalVerdict::Allow),
        Some("block") => Some(LocalVerdict::Block),
        _ => None,
    }
}

/// (plan, scoped, fallback-on-sidecar-failure) for one fixture case.
fn run_case(s: &PolicySnapshot, case: &Value) -> (String, bool, String) {
    let host = case["host"].as_str().expect("host");
    let r = PlainRequest {
        method: case["method"].as_str().unwrap_or("GET"),
        path: case["path"].as_str().unwrap_or("/"),
        authority: host,
        scheme: Some("http"),
        upgrade: false,
        content_length: case["content_length"].as_str(),
        chunked: false,
    };
    let e = edge(s, case["enforce"].as_bool().unwrap_or(true));
    let p = plan_plain_request(&r, &e, || cached(&case["l2"]), || cached(&case["l2_static"]));
    // Membership, not `p.scoped`: a refused port never reaches the scoped lookup.
    let member = scoped_of(s, host);
    let l1_block = s.is_loaded() && s.lookup_l1(&normalize_host(host)).0 == LocalVerdict::Block;
    let fallback = match scoped_failure_fallback(member, s.scoped_fallback(host), l1_block) {
        Some(ScopedFallback::Allow) => "allow",
        Some(ScopedFallback::Block) => "block",
        None => "degraded",
    };
    (decision_label(p.decision).to_string(), member == ScopedMatch::Scoped, fallback.to_string())
}

/// The fixture's malformed entry over the bundle (`suffix_count` n: `s0.example` .. `s{n-1}.example`).
fn malformed_bundle(bundle: &Value, m: &Value) -> Value {
    let mut out = merged(bundle, &m["patch"]);
    if let Some(n) = m["suffix_count"].as_u64() {
        out["scoped_suffix"] = (0..n).map(|i| Value::from(format!("s{i}.example"))).collect();
    }
    out
}

#[test]
fn t_c_01_the_contract_fixture_decides_as_its_table_says() {
    let fx: Value = serde_json::from_str(FIXTURE).expect("fixture json");
    let s = snap(&fx["bundle"]);
    assert_eq!(s.scoped_rev(), fx["provider"]["rev"].as_u64().expect("rev"));
    let cases = fx["cases"].as_array().expect("cases");
    assert!(cases.len() >= 30, "about 30 hosts");
    for case in cases {
        let (plan, scoped, fallback) = run_case(&s, case);
        let why = case["why"].as_str().unwrap_or("");
        assert_eq!(plan, case["plan"].as_str().unwrap(), "{} ({why})", case["host"]);
        assert_eq!(scoped, case["scoped"].as_bool().unwrap(), "{} ({why})", case["host"]);
        assert_eq!(fallback, case["fallback"].as_str().unwrap(), "{} ({why})", case["host"]);
    }
    for m in fx["malformed"].as_array().expect("malformed") {
        let s = snap(&malformed_bundle(&fx["bundle"], m));
        assert_eq!(s.scoped_unreadable().map(ScopedUnreadable::label), m["reason"].as_str(), "{}", m["why"]);
        for case in cases {
            let (plan, _, fallback) = run_case(&s, case);
            let want = match case["unscoped_plan"].as_str().unwrap() {
                // Round 2 (F1): an L1 block goes to the sidecar while the scoped set is unreadable.
                keep @ ("refuse_port" | "exception" | "classify_upload") => keep,
                _ => "classify",
            };
            assert_eq!((plan.as_str(), fallback.as_str()), (want, "degraded"), "{} {}", m["why"], case["host"]);
        }
    }
}

#[test]
fn t_c_02_the_old_fixture_under_the_new_filter_plans_as_unscoped() {
    let fx: Value = serde_json::from_str(FIXTURE).expect("fixture json");
    let old = &fx["old_bundle"];
    for key in ["scoped_exact_b64", "scoped_suffix", "scoped_rev", "scoped_fallback"] {
        assert!(old.get(key).is_none(), "old_bundle carries no {key}");
    }
    let s = snap(old);
    assert_eq!((s.scoped_rev(), s.scoped_unreadable()), (0, None));
    for case in fx["cases"].as_array().expect("cases") {
        let (plan, scoped, fallback) = run_case(&s, case);
        assert_eq!(plan, case["unscoped_plan"].as_str().unwrap(), "{}", case["host"]);
        assert_eq!((scoped, fallback.as_str()), (false, "degraded"), "{}", case["host"]);
    }
}

// ---------------------------------------------------------------------------------------------------------
// T-C-03: the edge decided_by vocabulary is the same set

#[test]
fn t_c_03_the_edge_decided_by_vocabulary_is_unchanged() {
    let mut words = vec![DECIDED_BY_BLOCK_LIST, DECIDED_BY_ALLOW_LIST, DECIDED_BY_ALLOW_BLOOM, DECIDED_BY_SUFFIX_ALLOW,
                         DECIDED_BY_L2, DECIDED_BY_PORT, DECIDED_BY_DEFAULT_ALLOW, DECIDED_BY_DEFAULT_BLOCK,
                         DECIDED_BY_DEGRADED, DECIDED_BY_SIDECAR];
    words.sort_unstable();
    assert_eq!(words, ["allow_bloom", "allow_list", "block_list", "default_allow", "default_block", "degraded",
                       "l2_cache", "port_refused", "sidecar", "suffix_allow"]);
    let declared = include_str!("edge_decisions.rs").matches("pub const DECIDED_BY_").count();
    assert_eq!(declared, words.len(), "a new edge decided_by word needs the Activity reader first");
    // A scoped plan is a sidecar call: the edge stages no row of its own for it.
    assert_eq!(decided_by_for(CLASSIFY, Some(L1HitKind::AllowExact)), None);
}

// ---------------------------------------------------------------------------------------------------------
// T-F-01: extra cost of the scoped lookup with 10 000 exact hosts and 10 000 suffixes (budget 2 µs p99)

#[test]
#[ignore = "T-F-01 benchmark: cargo test --release --offline -j 4 -- --ignored t_f_01 --nocapture"]
fn t_f_01_scoped_lookup_cost_with_10k_exact_and_10k_suffixes() {
    use std::hint::black_box;
    use std::time::Instant;

    let n = 10_000usize;
    let exact: Vec<String> = (0..n).map(|i| format!("h{i:05}.team{}.bench-scoped.example", i % 97)).collect();
    let suffixes: Vec<String> = (0..n).map(|i| format!("s{i:05}.suffix-bench.example")).collect();
    let fallback: serde_json::Map<String, Value> =
        exact.iter().map(|h| (h.clone(), Value::from(if h.len() % 2 == 0 { "allow" } else { "block" }))).collect();
    let mut sorted = exact.clone();
    sorted.sort();
    let fields = json!({"scoped_exact_b64": B64.encode(exact_bin_in_order(&sorted)), "scoped_suffix": suffixes,
                        "scoped_rev": 1, "scoped_fallback": fallback});
    let scoped_json_bytes = fields.to_string().len();
    let s = snap(&merged(&lists_bundle(), &fields));
    assert_eq!(s.scoped_unreadable(), None);
    let empty = snap(&lists_bundle());

    // Workload: exact hits, suffix hits on deep names, misses of 2 to 10 labels, ports, userinfo.
    let mut hosts: Vec<String> = Vec::new();
    for i in 0..2_000usize {
        hosts.push(exact[(i * 7919) % n].clone());
        hosts.push(format!("a.b.c.{}", suffixes[(i * 104_729) % n]));
        hosts.push(format!("www.miss{i}.example.com"));
        hosts.push(format!("p{i}.q.r.s.t.u.v.w.miss.example:443"));
        hosts.push(format!("alice@{}", exact[(i * 31) % n]));
    }
    let domains: Vec<String> = hosts.iter().map(|h| normalize_host(h)).collect();
    let rounds = 40;
    let measure = |snapshot: &PolicySnapshot, with_normalize: bool| -> Vec<u128> {
        let mut out = Vec::with_capacity(hosts.len() * rounds);
        for _ in 0..rounds {
            for (h, d) in hosts.iter().zip(&domains) {
                let t = Instant::now();
                let m = if with_normalize {
                    let d = normalize_host(black_box(h));
                    snapshot.scoped_match(&d)
                } else {
                    snapshot.scoped_match(black_box(d))
                };
                black_box(m);
                out.push(t.elapsed().as_nanos());
            }
        }
        out.sort_unstable();
        out
    };
    let pct = |v: &[u128], p: f64| v[((v.len() as f64 - 1.0) * p) as usize];
    let full = measure(&s, false);
    let base = measure(&empty, false);
    let with_norm = measure(&s, true);
    let hits = hosts.iter().zip(&domains).filter(|(_h, d)| s.scoped_match(d) == ScopedMatch::Scoped).count();
    println!(
        "T-F-01 scoped lookup, {} lookups ({} hosts, {hits} scoped), 10000 exact + 10000 suffixes + 10000 fallbacks: \
         p50={}ns p99={}ns p99.9={}ns max={}ns | empty set p50={}ns p99={}ns | with normalize_host p50={}ns p99={}ns \
         | scoped bundle fields {} bytes JSON | debug_assertions={}",
        full.len(), hosts.len(), pct(&full, 0.50), pct(&full, 0.99), pct(&full, 0.999), full[full.len() - 1],
        pct(&base, 0.50), pct(&base, 0.99), pct(&with_norm, 0.50), pct(&with_norm, 0.99), scoped_json_bytes,
        cfg!(debug_assertions)
    );
    if !cfg!(debug_assertions) {
        assert!(pct(&full, 0.99) <= 2_000, "T-F-01 budget: p99 {}ns > 2000ns", pct(&full, 0.99));
    }
}

// ---------------------------------------------------------------------------------------------------------
// Round 2, F1 (CTO ruling W11 S5): a scoped host on the L1 block list goes to the sidecar on CONNECT and on plain
// HTTP, whatever `enforce` is (a group allow may lift an everyone block; the sidecar checks the floor first). If
// the sidecar fails, the L1 block wins over `fail_open` and over a `scoped_fallback` of allow.

fn plan_of(s: &PolicySnapshot, authority: &str, enforce: bool) -> crate::request_plan::Plan {
    plan_plain_request(&get(authority), &edge(s, enforce), || None, || None)
}

fn l1_block_of(p: &crate::request_plan::Plan) -> bool {
    p.l1.is_some_and(|(v, _)| v == LocalVerdict::Block)
}

/// The CONNECT facts handle_connect gathers: (answered locally?, scoped, L1 block, fallback).
fn connect_facts(s: &PolicySnapshot, authority: &str) -> (bool, ScopedMatch, bool, Option<ScopedFallback>) {
    let scoped = scoped_of(s, authority);
    let l1_block = s.is_loaded() && s.lookup_l1(&normalize_host(authority)).0 == LocalVerdict::Block;
    let local = l1_block && connect_l1_block_is_local(authority_shape(authority), scoped);
    (local, scoped, l1_block, s.scoped_fallback(authority))
}

/// Lists and scoped set of `scoped_snap`, plus `blocklisted-scoped.test` with a fallback of allow (inconsistent
/// with its L1 block: the block wins).
fn blocked_with_fallback_allow() -> PolicySnapshot {
    let fallback = json!({"scoped_fallback": {"blocklisted-scoped.test": "allow", "fb-allow.test": "allow",
                                              "fb-block.test": "block"}});
    snap(&merged(&merged(&lists_bundle(), &scoped_fields()), &fallback))
}

#[test]
fn f1_a_scoped_l1_block_goes_to_the_sidecar_on_plain_http_whatever_enforce() {
    for s in [scoped_snap(), blocked_with_fallback_allow()] {
        for enforce in [true, false] {
            for cached in [None, Some(LocalVerdict::Allow), Some(LocalVerdict::Block)] {
                for path in ["/", "/app.js"] {
                    let mut r = get("blocklisted-scoped.test");
                    r.path = path;
                    let (d, l2_calls, l2s_calls) = decide_counting(&r, &edge(&s, enforce), cached, cached);
                    assert_eq!((d, l2_calls, l2s_calls), (CLASSIFY, 0, 0), "enforce={enforce} {path} {cached:?}");
                }
            }
            let p = plan_of(&s, "blocklisted-scoped.test", enforce);
            assert!(l1_block_of(&p), "the L1 block stays on the plan for the failure path");
            assert_eq!(p.scoped, ScopedMatch::Scoped);
        }
        // Not scoped: unchanged (enforce off: the local block page; on: the sidecar's page).
        assert_eq!(decide(&get("blocked.test"), &edge(&s, false), None, None), Decision::L1Block);
        assert_eq!(decide(&get("blocked.test"), &edge(&s, true), None, None), CLASSIFY);
    }
}

#[test]
fn f1_a_scoped_l1_block_goes_to_the_sidecar_on_connect_and_an_unscoped_one_is_unchanged() {
    for s in [scoped_snap(), blocked_with_fallback_allow()] {
        for host in ["blocklisted-scoped.test:443", "BlockListed-Scoped.test:8443"] {
            let (local, scoped, l1_block, _) = connect_facts(&s, host);
            assert_eq!((local, scoped, l1_block), (false, ScopedMatch::Scoped, true), "{host}");
            assert!(!connect_reads_l2(false, false, scoped), "{host}");
        }
        // An unscoped L1 block on CONNECT is answered at the edge, as before.
        let (local, scoped, l1_block, _) = connect_facts(&s, "blocked.test:443");
        assert_eq!((local, scoped, l1_block), (true, ScopedMatch::NotScoped, true));
    }
    assert!(connect_l1_block_is_local(AuthorityShape::Plain, ScopedMatch::NotScoped));
    assert!(!connect_l1_block_is_local(AuthorityShape::Plain, ScopedMatch::Scoped));
    assert!(!connect_l1_block_is_local(AuthorityShape::Plain, ScopedMatch::Unreadable));
}

#[test]
fn f1_a_sidecar_failure_on_an_l1_blocked_scoped_host_blocks() {
    use FailureVerdict::*;
    use ScopedFallback::{Allow, Block};
    // The rule: an L1 block wins over every fail mode and every fallback (allow is inconsistent: block).
    for scoped in [ScopedMatch::Scoped, ScopedMatch::Unreadable, ScopedMatch::NotScoped] {
        for fallback in [None, Some(Allow), Some(Block)] {
            for fail_open in [true, false] {
                assert_eq!(sidecar_failure_verdict(scoped, fallback, true, fail_open), L1Block,
                           "{scoped:?} {fallback:?} fail_open={fail_open}");
            }
        }
    }
    // Without an L1 block: the fallback of a readable scoped host, then the fail mode (round 1, unchanged).
    let table: &[(ScopedMatch, Option<ScopedFallback>, bool, FailureVerdict)] = &[
        (ScopedMatch::Scoped, Some(Allow), false, FallbackAllow),
        (ScopedMatch::Scoped, Some(Allow), true, FallbackAllow),
        (ScopedMatch::Scoped, Some(Block), true, FallbackBlock),
        (ScopedMatch::Scoped, Some(Block), false, FallbackBlock),
        (ScopedMatch::Scoped, None, true, FailOpen),
        (ScopedMatch::Scoped, None, false, FailClosed),
        (ScopedMatch::Unreadable, Some(Allow), true, FailOpen),
        (ScopedMatch::Unreadable, Some(Allow), false, FailClosed),
        (ScopedMatch::NotScoped, Some(Block), true, FailOpen),
        (ScopedMatch::NotScoped, None, false, FailClosed),
    ];
    for (scoped, fallback, fail_open, want) in table {
        assert_eq!(sidecar_failure_verdict(*scoped, *fallback, false, *fail_open), *want,
                   "{scoped:?} {fallback:?} fail_open={fail_open}");
        // The same pair the round-1 helper gives, so the plain and CONNECT paths agree with it.
        let round1 = scoped_failure_fallback(*scoped, *fallback, false);
        assert_eq!(matches!(want, FallbackAllow | FallbackBlock), round1.is_some());
    }
    // From a request: plain (enforce on and off) and CONNECT, fallback absent / allow / block, fail_open both.
    for s in [scoped_snap(), blocked_with_fallback_allow()] {
        let fallback = s.scoped_fallback("blocklisted-scoped.test");
        for enforce in [true, false] {
            let p = plan_of(&s, "blocklisted-scoped.test", enforce);
            for fail_open in [true, false] {
                assert_eq!(sidecar_failure_verdict(p.scoped, fallback, l1_block_of(&p), fail_open), L1Block,
                           "plain enforce={enforce} fail_open={fail_open} fallback={fallback:?}");
            }
        }
        let (local, scoped, l1_block, fallback) = connect_facts(&s, "blocklisted-scoped.test:443");
        assert!(!local);
        for fail_open in [true, false] {
            assert_eq!(sidecar_failure_verdict(scoped, fallback, l1_block, fail_open), L1Block, "CONNECT");
        }
    }
    assert_eq!(blocked_with_fallback_allow().scoped_fallback("blocklisted-scoped.test"), Some(Allow));
}

#[test]
fn f1_an_unreadable_scoped_part_with_an_l1_block_goes_to_the_sidecar_and_a_failure_blocks() {
    for (patch, reason) in unreadable_variants() {
        let s = snap(&merged(&merged(&lists_bundle(), &scoped_fields()), &patch));
        assert_eq!(s.scoped_unreadable(), Some(reason));
        let label = patch.to_string();
        let label = &label[..label.len().min(80)];
        for enforce in [true, false] {
            let (d, l2_calls, l2s_calls) =
                decide_counting(&get("blocked.test"), &edge(&s, enforce), Some(LocalVerdict::Block), None);
            assert_eq!((d, l2_calls, l2s_calls), (CLASSIFY, 0, 0), "{label} enforce={enforce}");
            let p = plan_of(&s, "blocked.test", enforce);
            for fail_open in [true, false] {
                assert_eq!(sidecar_failure_verdict(p.scoped, s.scoped_fallback("blocked.test"), l1_block_of(&p),
                                                   fail_open),
                           FailureVerdict::L1Block, "{label}");
            }
        }
        let (local, scoped, l1_block, fallback) = connect_facts(&s, "blocked.test:443");
        assert_eq!((local, scoped, l1_block), (false, ScopedMatch::Unreadable, true), "{label}");
        assert_eq!(sidecar_failure_verdict(scoped, fallback, l1_block, true), FailureVerdict::L1Block, "{label}");
    }
}

// ---------------------------------------------------------------------------------------------------------
// Round 2, F2 (CTO ruling W11 S5, P1): the true host is what follows the last `@`. An authority with userinfo is
// never decided at the edge (no L1 allow, no L1 local block, no L2 read or write): Classify, on the true host. An
// unparseable authority is refused at the edge (the port-refusal path) and reaches no sidecar, cache or upstream.

/// `x` on the allow list, `evil.example` on the block list.
fn userinfo_snap(scoped: bool) -> PolicySnapshot {
    let lists = merged(&lists_bundle(), &json!({
        "allow_exact": ["allowed.test", "allowlisted-scoped.test", "x"],
        "block_exact": ["blocked.test", "blocklisted-scoped.test", "evil.example"],
    }));
    if scoped {
        snap(&merged(&lists, &scoped_fields()))
    } else {
        snap(&lists)
    }
}

#[test]
fn f2_normalize_host_takes_the_host_after_the_last_at() {
    let cases = [("x:y@evil.example", "evil.example"), ("x@evil.example:8080", "evil.example"),
                 ("a@b@Evil.Example", "evil.example"), ("alice:p%40ss@b\u{fc}cher.example", "xn--bcher-kva.example")];
    for (authority, want) in cases {
        assert_eq!(normalize_host(authority), want, "{authority}");
    }
    // The 41dd132f reading took everything before the first `:` (the bug: `x:y@evil.example` was `x`).
    assert_eq!(today_41dd132f::normalize_host("x:y@evil.example"), "x");
    // Without userinfo, unchanged.
    for authority in ["evil.example", "Evil.Example:443", "[::1]:8080", "[2001:db8::1]", "b\u{fc}cher.example",
                      "198.51.100.7:80", "intranet", "blocked.test.", ""] {
        assert_eq!(normalize_host(authority), today_41dd132f::normalize_host(authority), "{authority}");
    }
}

#[test]
fn f2_userinfo_over_an_l1_blocked_host_is_classify_on_the_true_host_never_l1_allow() {
    for s in [userinfo_snap(false), userinfo_snap(true)] {
        assert_eq!(s.lookup_l1("x").0, LocalVerdict::Allow);
        assert_eq!(s.lookup_l1("evil.example").0, LocalVerdict::Block);
        for enforce in [true, false] {
            for authority in ["x:y@evil.example", "x@evil.example", "x:y@evil.example:80", "a@x@evil.example",
                              "X:Y@EVIL.Example"] {
                for cached in [None, Some(LocalVerdict::Allow), Some(LocalVerdict::Block)] {
                    for path in ["/", "/app.js", "/appeal"] {
                        let mut r = get(authority);
                        r.path = path;
                        let (a, b) = (Cell::new(0u32), Cell::new(0u32));
                        let p = plan_plain_request(&r, &edge(&s, enforce), || { a.set(a.get() + 1); cached },
                                                   || { b.set(b.get() + 1); cached });
                        let why = format!("enforce={enforce} {authority}{path} {cached:?}");
                        assert_eq!(p.decision, CLASSIFY, "{why}");
                        assert!(p.uncached, "{why}");
                        assert_eq!((a.get(), b.get()), (0, 0), "no L2 read: {why}");
                        assert_eq!(p.l1.map(|(v, _)| v), Some(LocalVerdict::Block), "L1 on the true host: {why}");
                        // A sidecar failure on it blocks, whatever the fail mode or a fallback.
                        for fail_open in [true, false] {
                            for fallback in [None, Some(ScopedFallback::Allow)] {
                                assert_eq!(sidecar_failure_verdict(p.scoped, fallback, l1_block_of(&p), fail_open),
                                           FailureVerdict::L1Block, "{why}");
                            }
                        }
                        // No L2 write either.
                        assert_eq!(plain_l2_write_key(&p, "k".into(), "ks".into()), "", "{why}");
                    }
                }
            }
            // The allow-listed name in the userinfo position is not the host, and an allow-listed true host is
            // not L1-allowed either: the sidecar decides.
            let p = plan_of(&s, "evil.example:pw@x", enforce);
            assert_eq!((p.decision, p.uncached, p.l1.map(|(v, _)| v)), (CLASSIFY, true, Some(LocalVerdict::Allow)));
            // A userinfo authority on a refused port is still refused.
            assert_eq!(plan_of(&s, "x@evil.example:8080", enforce).decision, Decision::RefusePort);
        }
        // Without userinfo, the same host is answered at the edge as before.
        assert_eq!(decide(&get("evil.example"), &edge(&s, false), None, None), Decision::L1Block);
        assert_eq!(decide(&get("x"), &edge(&s, true), None, None), Decision::L1Allow);
        // The exceptions are not taken for a userinfo authority (the appeal vhost here).
        let appeal = PlainRequest { method: "POST", path: "/appeal", authority: "u@192.0.2.10", scheme: Some("http"),
                                    upgrade: false, content_length: None, chunked: false };
        assert_eq!(decide(&appeal, &edge(&s, true), None, None), CLASSIFY);
    }
    // The sidecar is asked about the true host; the credentials never go into the URL.
    assert_eq!(authority_without_userinfo("x:y@evil.example"), "evil.example");
    assert_eq!(build_classify_url(Some("http"), "GET", authority_without_userinfo("x:y@evil.example"), "/a"),
               "http://evil.example/a");
    assert_eq!(build_classify_url(None, "CONNECT", authority_without_userinfo("x:y@evil.example:443"), ""),
               "https://evil.example:443");
}

#[test]
fn f2_a_userinfo_connect_is_never_decided_at_the_edge_and_has_no_l2_key() {
    for s in [userinfo_snap(false), userinfo_snap(true)] {
        for authority in ["x:y@evil.example:443", "x@evil.example", "a@b@evil.example:8443"] {
            assert_eq!(authority_shape(authority), AuthorityShape::Userinfo, "{authority}");
            let (local, _, l1_block, fallback) = connect_facts(&s, authority);
            assert_eq!((local, l1_block), (false, true), "{authority}: the L1 block is the sidecar's to apply");
            assert_eq!(connect_l2_port(authority), None, "{authority}: no L2 read or write");
            for fail_open in [true, false] {
                assert_eq!(sidecar_failure_verdict(scoped_of(&s, authority), fallback, l1_block, fail_open),
                           FailureVerdict::L1Block, "{authority}");
            }
        }
        // Without userinfo: the local block and the port-bound key, as before.
        assert!(connect_facts(&s, "evil.example:443").0);
        assert_eq!(connect_l2_port("evil.example:443"), Some(443));
    }
}

#[test]
fn f2_an_unparseable_authority_is_refused_at_the_edge() {
    let unparseable = ["@evil.example", "@", "x@", "x:y@", "x@[::1", "x@[::1]x", "x@[not-v6]:443", "x@host:99999",
                       "x@host:", "x@host:0", "x@host:8a", "x@:443", "[::1", "[zz]", "[::1]:", "host\u{0}",
                       "ho\tst", "x@ho\u{7f}st", "evil.example\r\n", "x\n@evil.example", "evil\u{85}.example"];
    for s in [userinfo_snap(false), userinfo_snap(true), PolicySnapshot::empty()] {
        for authority in unparseable {
            assert_eq!(authority_shape(authority), AuthorityShape::Unparseable, "{authority:?}");
            for enforce in [true, false] {
                let (a, b) = (Cell::new(0u32), Cell::new(0u32));
                let p = plan_plain_request(&get(authority), &edge(&s, enforce),
                                           || { a.set(a.get() + 1); Some(LocalVerdict::Allow) },
                                           || { b.set(b.get() + 1); Some(LocalVerdict::Allow) });
                assert_eq!((p.decision, p.l1, p.scoped, p.uncached, a.get(), b.get()),
                           (Decision::RefusePort, None, ScopedMatch::NotScoped, false, 0, 0), "{authority:?}");
            }
            assert_eq!(connect_l2_port(authority), None, "{authority:?}");
        }
    }
}

#[test]
fn f2_authorities_without_userinfo_keep_their_shape_and_plan() {
    let s = userinfo_snap(true);
    for authority in ["evil.example", "evil.example:80", "allowed.test:443", "[::1]:8080", "[::1]",
                      "[2001:db8::1]:443", "198.51.100.7:80", "intranet", "x", "scoped.test", ""] {
        assert_eq!(authority_shape(authority), AuthorityShape::Plain, "{authority}");
        for enforce in [true, false] {
            for cached in [None, Some(LocalVerdict::Allow)] {
                let e = edge(&s, enforce);
                let new = plan_plain_request(&get(authority), &e, || cached, || cached);
                assert!(!new.uncached);
                if new.scoped != ScopedMatch::NotScoped {
                    continue;
                }
                let old = today_41dd132f::plan(&get(authority), &e, || cached, || cached);
                assert_eq!((new.decision, new.l1), old, "{authority} enforce={enforce} {cached:?}");
            }
        }
    }
    assert_eq!(connect_l2_port("[::1]:8080"), Some(8080));
    assert_eq!(connect_l2_port("host"), Some(443));
}

// ---------------------------------------------------------------------------------------------------------
// Round 2, F3: no L2 entry crosses unloaded windows. While no bundle is loaded (version 0: before the first
// bundle, after an LDS reload), the L2 namespace is the one `Root::on_configure` drew, never the shared `v0`.

#[test]
fn f3_an_entry_from_one_unloaded_window_is_not_read_after_a_reconfigure() {
    // Two configures in the same nanosecond still differ (the counter).
    let w1 = next_unloaded_namespace(1_700_000_000_000_000_000);
    let w2 = next_unloaded_namespace(1_700_000_000_000_000_000);
    assert_ne!(w1, w2);
    for w in [&w1, &w2] {
        assert!(w.starts_with('u') && !w.starts_with('v'), "{w}");
    }
    for (host, port, method) in [("example.org", None, "GET"), ("example.org", Some(443), "CONNECT"),
                                 ("site.test", Some(8080), "GET~STATIC")] {
        let written = cache_key_for(host, port, method, "ja3ja3ja3", 0, &w1, 0);
        // The same window reads what it wrote...
        assert_eq!(cache_key_for(host, port, method, "ja3ja3ja3", 0, &w1, 0), written);
        // ...the next window does not, and neither ever reads or writes the shared v0 key.
        assert_ne!(cache_key_for(host, port, method, "ja3ja3ja3", 0, &w2, 0), written);
        assert_ne!(written, cache_key(host, port, method, "ja3ja3ja3", 0));
        assert!(!written.ends_with(":v0"), "{written}");
        // A loaded version's key is exactly today's (round 1) key, whatever the window.
        for w in [&w1, &w2] {
            assert_eq!(cache_key_for(host, port, method, "ja3ja3ja3", 9, w, 0), cache_key(host, port, method, "ja3ja3ja3", 9));
            assert_eq!(cache_key_for(host, port, method, "ja3ja3ja3", 9, w, 7),
                       cache_key_at(host, port, method, "ja3ja3ja3", 9, 7));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Round 2, CTO addition to F2 (now P3: no released Envoy passes userinfo to the filter, but the rule stands). Each
// case is decided on the true host or refused, and never cached at L1 or L2.

fn uncached_classify_on(s: &PolicySnapshot, r: &PlainRequest, enforce: bool, true_host_l1: LocalVerdict, why: &str) {
    let (a, b) = (Cell::new(0u32), Cell::new(0u32));
    let p = plan_plain_request(r, &edge(s, enforce), || { a.set(a.get() + 1); Some(LocalVerdict::Allow) },
                               || { b.set(b.get() + 1); Some(LocalVerdict::Allow) });
    let want = Decision::Classify { large_upload: is_large_upload(r.method, r.content_length, r.chunked),
                                    static_policy: false };
    assert_eq!((p.decision, p.uncached, a.get(), b.get()), (want, true, 0, 0), "{why}");
    assert_eq!(p.l1.map(|(v, _)| v), Some(true_host_l1), "L1 looked up on the true host: {why}");
    assert_eq!(plain_l2_write_key(&p, "k".into(), "ks".into()), "", "no L2 write: {why}");
}

#[test]
fn cto_add_1_percent_encoded_userinfo_is_never_decoded_and_a_percent_in_the_host_is_refused() {
    for s in [userinfo_snap(false), userinfo_snap(true)] {
        // `%` in the host: unparseable, refused on plain HTTP and CONNECT (no L1, no L2, no sidecar).
        for authority in ["x%3Ay%40evil.example", "x%3Ay%40evil.example:80", "X%3aY%40Evil.Example", "%40evil.example",
                          "evil%2Eexample", "x@evil%2Eexample", "x:y@evil.example%00", "[::1%25eth0]:80"] {
            assert_eq!(authority_shape(authority), AuthorityShape::Unparseable, "{authority}");
            for enforce in [true, false] {
                let (a, b) = (Cell::new(0u32), Cell::new(0u32));
                let p = plan_plain_request(&get(authority), &edge(&s, enforce),
                                           || { a.set(a.get() + 1); Some(LocalVerdict::Allow) },
                                           || { b.set(b.get() + 1); Some(LocalVerdict::Allow) });
                assert_eq!((p.decision, p.l1, a.get(), b.get()), (Decision::RefusePort, None, 0, 0), "{authority}");
            }
            assert_eq!(connect_l2_port(authority), None, "{authority}");
        }
        // `%` in the userinfo only: the true host (after the last `@`) is evil.example, decided by the sidecar.
        for authority in ["x%3Ay@evil.example", "x%3Ay@evil.example:80", "%40@evil.example", "x%3Ay%40a@evil.example"] {
            assert_eq!(authority_shape(authority), AuthorityShape::Userinfo, "{authority}");
            assert_eq!(normalize_host(authority), "evil.example", "{authority}");
            for enforce in [true, false] {
                uncached_classify_on(&s, &get(authority), enforce, LocalVerdict::Block, authority);
            }
            let (local, _, l1_block, fallback) = connect_facts(&s, authority);
            assert_eq!((local, l1_block, connect_l2_port(authority)), (false, true, None), "{authority}");
            assert_eq!(sidecar_failure_verdict(scoped_of(&s, authority), fallback, l1_block, true),
                       FailureVerdict::L1Block, "{authority}");
        }
    }
    // An authority is never percent-decoded anywhere on the edge path.
    assert_eq!(normalize_host("x%3Ay%40evil.example"), "x%3ay%40evil.example");
    assert_eq!(authority_without_userinfo("x%3Ay%40evil.example"), "x%3Ay%40evil.example");
}

#[test]
fn cto_add_2_an_http10_host_with_userinfo_is_decided_on_the_true_host_by_the_sidecar() {
    // Envoy hands an HTTP/1.x `Host` header to the filter as `:authority`, the only host the filter reads on the
    // plain path (lib.rs `on_http_request_headers`). An HTTP/1.0 request with a plain path and
    // `Host: x:y@evil.example` is this request.
    for s in [userinfo_snap(false), userinfo_snap(true)] {
        for enforce in [true, false] {
            for (method, path, cl) in [("GET", "/", None), ("GET", "/index.html", None), ("HEAD", "/logo.png", None),
                                       ("POST", "/form", Some("10")), ("POST", "/upload", Some("71680"))] {
                for scheme in [Some("http"), None] {
                    let r = PlainRequest { method, path, authority: "x:y@evil.example", scheme, upgrade: false,
                                           content_length: cl, chunked: false };
                    uncached_classify_on(&s, &r, enforce, LocalVerdict::Block, &format!("{method} {path}"));
                    assert_eq!(build_classify_url(scheme, method, authority_without_userinfo(r.authority), path),
                               format!("{}://evil.example{path}", scheme.unwrap_or("https")));
                }
            }
            // The allow-listed name in the userinfo position opens nothing.
            uncached_classify_on(&s, &get("x:y@x"), enforce, LocalVerdict::Allow, "x:y@x");
        }
    }
}

/// `a.example` and `b.example` on the allow list, `blocked.test` on the block list.
fn sni_snap() -> PolicySnapshot {
    snap(&merged(&merged(&lists_bundle(), &scoped_fields()), &json!({
        "allow_exact": ["allowed.test", "allowlisted-scoped.test", "a.example", "b.example"],
    })))
}

#[test]
fn cto_add_3_an_sni_mismatch_is_decided_on_the_authority_never_l1_allowed_never_cached() {
    // The upstream uses the authority (forward-proxy cluster with auto_sni/auto_san_validation from the request's
    // host); `plan_sni_mismatch` runs with enforce on (enforce off, lib.rs blocks every mismatch, unchanged).
    let s = sni_snap();
    let e = edge(&s, true);
    // Unmismatched, b.example would be an L1 allow: the mismatch must never become that.
    assert_eq!(decide(&get("b.example"), &e, None, None), Decision::L1Allow);
    let classify_cases: &[(&str, &str, Option<LocalVerdict>, ScopedMatch)] = &[
        ("a.example", "b.example", Some(LocalVerdict::Allow), ScopedMatch::NotScoped),
        ("a.example", "b.example:443", Some(LocalVerdict::Allow), ScopedMatch::NotScoped),
        ("a.example", "unlisted.test", Some(LocalVerdict::Miss), ScopedMatch::NotScoped),
        ("unlisted.test", "a.example", Some(LocalVerdict::Allow), ScopedMatch::NotScoped),
        ("a.example", "scoped.test", Some(LocalVerdict::Miss), ScopedMatch::Scoped),
        ("a.example", "x:y@b.example", Some(LocalVerdict::Allow), ScopedMatch::NotScoped),
    ];
    for (sni, authority, l1, scoped) in classify_cases {
        let p = plan_sni_mismatch(&get(authority), &e, sni);
        assert_eq!((p.decision, p.uncached, p.scoped), (CLASSIFY, true, *scoped), "sni={sni} authority={authority}");
        assert_eq!(p.l1.map(|(v, _)| v), *l1, "decided on the authority: sni={sni} authority={authority}");
        assert_eq!(plain_l2_write_key(&p, "k".into(), "ks".into()), "", "never cached: {authority}");
        // A sidecar failure falls to the fail mode (neither name is blocked).
        assert_eq!(sidecar_failure_verdict(p.scoped, None, l1_block_of(&p), false), FailureVerdict::FailClosed);
    }
    // Either name on the block list: blocked at the edge.
    for (sni, authority) in [("blocked.test", "b.example"), ("a.example", "blocked.test"), ("blocked.test", "b.example:80"),
                             ("www.example.net", "a.example"), ("blocked.test", "x:y@b.example")] {
        let p = plan_sni_mismatch(&get(authority), &e, sni);
        assert_eq!((p.decision, p.uncached), (Decision::L1Block, true), "sni={sni} authority={authority}");
        assert_eq!(p.l1.map(|(v, _)| v), Some(LocalVerdict::Block), "sni={sni} authority={authority}");
    }
    // Refusals keep their order.
    for authority in ["b.example:8080", "x%3Ay%40b.example", "@b.example"] {
        assert_eq!(plan_sni_mismatch(&get(authority), &e, "a.example").decision, Decision::RefusePort, "{authority}");
    }
    // Unloaded snapshot: nothing is on a list, the sidecar decides.
    let empty = PolicySnapshot::empty();
    let p = plan_sni_mismatch(&get("b.example"), &edge(&empty, true), "a.example");
    assert_eq!((p.decision, p.uncached, p.l1), (CLASSIFY, true, None));
}

// ---------------------------------------------------------------------------------------------------------
// W11 s05b round 3 (revocation, CTO ruling W11 S05B round 2): a host the bundle trim left out is on no list, so the
// sidecar decides it and the filter caches the sidecar's Allow in L2 under the loaded bundle's version. Removing that
// allow publishes a new version (the builder's content hash is taken from the full lists, before the trim), and once
// the root applies it, the cached Allow is never read again: the host goes back to the sidecar.

/// The Root of lib.rs `bundle_response_tests::bare_root` (private to that module): no host behind it, and
/// `apply_fetched_bundle` makes no host call.
fn root_without_a_host() -> crate::Root {
    use crate::block_page::BlockTexts;
    use crate::edge_decisions::{DecisionBatch, RecordIdGen, BUNDLE_FETCH_INITIAL_MS};
    use crate::request_plan::DEFAULT_CONNECT_PORTS;
    use crate::{BundleLimitGauge, Root, ScopedGauges, WasmMetrics};
    use std::cell::RefCell;
    use std::rc::Rc;

    Root {
        policy_dir: String::new(),
        shadow: true,
        enforce: false,
        fail_open: false,
        appeal_bypass_host: String::new(),
        appeal_tls_connect_ip: String::new(),
        appeal_base_url: String::new(),
        path_hash_key: String::new(),
        classify_jwt: String::new(),
        upload_body_tap: true,
        upload_verify_kill: true,
        upload_tap_one_in_n: 1,
        dlp_tap_redis_stream: false,
        verdict_cache_ttl_ms: 600_000,
        saas_rbi_hosts: String::new(),
        tls_inspect: false,
        ai_apps: Rc::new(Vec::new()),
        drill_key: None,
        block_texts: Rc::new(BlockTexts::builtin()),
        snapshot: Rc::new(PolicySnapshot::empty()),
        l2_unloaded_ns: Rc::from("u0.0"),
        http_ports: Rc::new(DEFAULT_HTTP_PORTS.to_vec()),
        connect_ports: Rc::new(DEFAULT_CONNECT_PORTS.to_vec()),
        metrics: Rc::new(WasmMetrics {
            l1_suffix: 0,
            l1_exact: 0,
            l1_bloom: 0,
            l1_miss: 0,
            l2_shared_hit: 0,
            upload_fast_path: 0,
            upload_body_tap: 0,
            dlp_tap_block_kill: 0,
            fail_open: 0,
            ai_ws_unchecked: 0,
            bundle_version_regressed: 0,
            edge_drop_total: 0,
            edge_drop_buffer_full: 0,
            edge_drop_send_failed: 0,
            edge_drop_queue_error: 0,
            edge_drop_no_token: 0,
            edge_drop_per_client_cap: 0,
            policy_applied_version: 0,
            policy_applied_shadow: Cell::new(0),
            scoped: ScopedGauges::default(),
            bundle_over_limit: BundleLimitGauge::default(),
        }),
        bundle_fetch_token: None,
        bundle_version: 0,
        bundle_fetch_inflight: false,
        bundle_fetch_period_ms: BUNDLE_FETCH_INITIAL_MS,
        last_bundle_fetch_attempt_ms: 0,
        edge_queue: 0,
        edge_batch: DecisionBatch::default(),
        edge_flush_token: None,
        edge_drop_warn_ms: None,
        record_ids: Rc::new(RefCell::new(RecordIdGen::with_prefix(RecordIdGen::seed_prefix(b"s05b-revocation")))),
    }
}

/// A bundle answer at `version`: one kept allow and one block; `left-out.test` is on no list (the trim left it out).
fn s05b_fetched(version: u64) -> String {
    json!({
        "version": version,
        "bundle": {"version": version, "suffix_b64": suffix_b64(&[]), "allow_exact": ["kept.test"],
                   "block_exact": ["blocked.test"]},
    })
    .to_string()
}

/// The L2 key of a plain GET as the request path computes it (lib.rs `on_http_request_headers`: `cache_key_for`
/// with the snapshot's version and scoped revision, and the unloaded-window namespace).
fn s05b_l2_key(root: &crate::Root, host: &str, port: Option<u16>, method: &str) -> String {
    cache_key_for(host, port, method, "", root.snapshot.version(), &root.l2_unloaded_ns, root.snapshot.scoped_rev())
}

#[test]
fn s05b_a_sidecar_allow_cached_under_one_bundle_is_a_miss_once_the_root_applies_the_next() {
    use std::collections::HashMap;

    let host = "left-out.test";
    let mut root = root_without_a_host();
    // Envoy SharedData as a map: the L2 entries the filter wrote.
    let mut l2: HashMap<String, LocalVerdict> = HashMap::new();

    assert!(root.apply_fetched_bundle(s05b_fetched(41).as_bytes()));
    assert_eq!((root.bundle_version, root.snapshot.version()), (41, 41));
    assert_eq!(root.snapshot.lookup_l1(host).0, LocalVerdict::Miss, "on no list: the sidecar decides it");
    let snapshot = root.snapshot.clone();
    let key41 = s05b_l2_key(&root, host, None, "GET");
    let plan = plan_plain_request(&get(host), &edge(&snapshot, true), || l2.get(&key41).copied(), || None);
    assert_eq!(plan.decision, CLASSIFY);
    // The sidecar allows it (cacheable, not scoped): the filter writes it under the v41 key.
    let write_key = plain_l2_write_key(&plan, key41.clone(), String::from("static"));
    assert_eq!(write_key, key41);
    let stored = l2_cache_verdict_for("allow", None, ScopedMatch::NotScoped);
    assert_eq!(stored, LocalVerdict::Allow);
    l2.insert(write_key, stored);
    let plan = plan_plain_request(&get(host), &edge(&snapshot, true), || l2.get(&key41).copied(), || None);
    assert_eq!(plan.decision, Decision::L2Allow, "under v41 the next request is answered from L2");

    // The allow is removed: the builder publishes v42 (the kept lists are the same) and the root applies it.
    assert!(root.apply_fetched_bundle(s05b_fetched(42).as_bytes()));
    assert_eq!((root.bundle_version, root.snapshot.version()), (42, 42));
    let snapshot = root.snapshot.clone();
    let key42 = s05b_l2_key(&root, host, None, "GET");
    assert_ne!(key42, key41);
    assert_eq!(l2.get(&key42), None, "the v41 Allow is not under the v42 key");
    let plan = plan_plain_request(&get(host), &edge(&snapshot, true), || l2.get(&key42).copied(), || None);
    assert_eq!(plan.decision, CLASSIFY, "the request goes to the sidecar again");
    // Every key the filter keeps for the host moves with the version (CONNECT, static assets).
    let v41 = { let mut r = root_without_a_host(); r.apply_fetched_bundle(s05b_fetched(41).as_bytes()); r };
    for (port, method) in [(None, "GET"), (Some(443), "CONNECT"), (Some(8080), "GET~STATIC")] {
        assert_ne!(s05b_l2_key(&v41, host, port, method), s05b_l2_key(&root, host, port, method), "{method}");
    }
    // The same version again keeps the key: the cache still works within one bundle.
    assert!(root.apply_fetched_bundle(s05b_fetched(42).as_bytes()));
    assert_eq!(s05b_l2_key(&root, host, None, "GET"), key42);
}

// W11 s07a: the suffix end-time tests, in their own file under this test module (W11-WASM-CFGTEST-BYTES: no
// `mod` line in `lib.rs` and no edit to a file the release build compiles, so the release bytes do not move).
#[path = "suffix_expiry_tests.rs"]
mod suffix_expiry_tests;
