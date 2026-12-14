//! W2-PF8: the filter's half of R28 (finding 15) and D4 (finding 18).
//!
//! R28: an unblock reached users only at the filter's next bundle refresh, every 60 s per worker, after
//! the sidecar's rebuild: 60-64 s on the proof box, 77 s under load. The filter now refreshes every 5 s
//! and tells the sidecar which version it has, so an unchanged answer carries no snapshot body.
//! D4: an edge-decision row read `https://host:80` for a plain-HTTP request: the record carries no scheme.

use crate::edge_decisions::{
    have_version_header, record_scheme, EdgeDecisionRecord, BUNDLE_FETCH_INITIAL_MS, BUNDLE_FETCH_STEADY_MS,
    HAVE_VERSION_HEADER,
};

#[test]
fn the_bundle_refresh_is_short_enough_for_an_unblock_to_show_within_seconds() {
    assert!(BUNDLE_FETCH_STEADY_MS <= 5_000, "{BUNDLE_FETCH_STEADY_MS}");
    assert!(BUNDLE_FETCH_STEADY_MS >= BUNDLE_FETCH_INITIAL_MS);
}

#[test]
fn the_refresh_says_which_version_the_filter_has() {
    assert_eq!(HAVE_VERSION_HEADER, "x-amastan-have-version");
    assert_eq!(have_version_header(0), None, "nothing loaded yet: ask for the whole snapshot");
    assert_eq!(have_version_header(41).as_deref(), Some("41"));
    assert_eq!(have_version_header(u64::MAX).as_deref(), Some("18446744073709551615"));
}

#[test]
fn the_record_scheme_is_the_requests() {
    assert_eq!(record_scheme(Some("http"), "GET"), "http");
    assert_eq!(record_scheme(Some("HTTPS"), "POST"), "https");
    assert_eq!(record_scheme(None, "CONNECT"), "https");
    assert_eq!(record_scheme(Some("http"), "CONNECT"), "https", "a tunnel is TLS to the site");
    assert_eq!(record_scheme(None, "GET"), "", "unknown: the sidecar falls back to the port");
    assert_eq!(record_scheme(Some("gopher"), "GET"), "");
}

fn record(scheme: &str) -> EdgeDecisionRecord {
    EdgeDecisionRecord {
        ts_ms: 1,
        client_ip: "10.213.87.101".into(),
        client_identity: String::new(),
        method: "GET".into(),
        host: "plain.example".into(),
        port: 80,
        scheme: scheme.into(),
        path_hash: "ab".repeat(32),
        path_hash_keyed: false,
        verdict: "allow".into(),
        decided_by: "l2_cache".into(),
        cached_from: None,
        status: 200,
        response_flags: String::new(),
        bytes_out: 0,
        request_id: String::new(),
        record_id: "0".repeat(32),
        host_truncated: false,
        host_digest: None,
    }
}

#[test]
fn the_record_carries_the_scheme_and_still_no_clear_path() {
    let v = serde_json::to_value(record("http")).unwrap();
    assert_eq!(v["scheme"], "http");
    assert!(v.get("path").is_none());
    let v = serde_json::to_value(record("")).unwrap();
    assert!(v.get("scheme").is_none(), "an unknown scheme is left out, as before");
}
