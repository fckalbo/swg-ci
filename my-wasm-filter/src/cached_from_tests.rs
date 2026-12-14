//! W2-PF10 (persona Samira, finding 21): a row the filter answers from its verdict cache says why that verdict
//! was cached. The cache kept the sidecar's reason with a block since W2-PF4; it now keeps it with an allow too,
//! and the edge-decision record carries it as `cached_from` (the row keeps `decided_by=l2_cache` for how).

use crate::edge_decisions::EdgeDecisionRecord;
use crate::policy_snapshot::LocalVerdict;
use crate::verdict_cache::reason_to_keep;

fn record(cached_from: Option<&str>) -> EdgeDecisionRecord {
    EdgeDecisionRecord {
        ts_ms: 1,
        client_ip: "10.0.3.2".into(),
        client_identity: String::new(),
        method: "GET".into(),
        host: "tiktok.com".into(),
        port: 443,
        scheme: "https".into(),
        path_hash: "ab".repeat(32),
        path_hash_keyed: false,
        verdict: "block".into(),
        decided_by: "l2_cache".into(),
        cached_from: cached_from.map(str::to_string),
        status: 403,
        response_flags: String::new(),
        bytes_out: 0,
        request_id: String::new(),
        record_id: "0".repeat(32),
        host_truncated: false,
        host_digest: None,
    }
}

#[test]
fn a_cached_record_carries_why_the_verdict_was_cached() {
    let v = serde_json::to_value(record(Some("block_list"))).unwrap();
    assert_eq!(v["decided_by"], "l2_cache");
    assert_eq!(v["cached_from"], "block_list");
    let v = serde_json::to_value(record(None)).unwrap();
    assert!(v.get("cached_from").is_none(), "absent when the cache had no reason (as before)");
}

#[test]
fn the_cache_keeps_the_reason_of_an_allow_as_well_as_a_block() {
    assert_eq!(reason_to_keep(LocalVerdict::Block, Some("block_list")).as_deref(), Some("block_list"));
    assert_eq!(reason_to_keep(LocalVerdict::Allow, Some("allow_list")).as_deref(), Some("allow_list"));
    assert_eq!(reason_to_keep(LocalVerdict::Allow, Some(" Default_Allow ")).as_deref(), Some("default_allow"));
    assert_eq!(reason_to_keep(LocalVerdict::Miss, Some("allow_list")), None);
    assert_eq!(reason_to_keep(LocalVerdict::Allow, None), None);
    assert_eq!(reason_to_keep(LocalVerdict::Allow, Some("a|b")), None, "never breaks the cache entry format");
}
