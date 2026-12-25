//! W11 s07a (FINDING W11-SUFFIX-EXPIRY-EDGE, RULING W11 M5/M6 D2 (a)): a time-limited wildcard allow ends at the
//! edge at its end time, even while no new bundle arrives.
//!
//! A tenant wildcard base is a `CDN_CLASS_TENANT` allow in the suffix table. Before, a suffix hit was timed only by
//! `allow_expires`, which is keyed by exact host (and its `www.` sibling): `x.example.com` under a timed
//! `*.example.com` had no entry and counted as permanent until the builder rebuilt the bundle. The bundle now
//! carries `suffix_allow_expires` (base -> unix ms) and `lookup_l1_at` checks the entry of the base that matched.
//!
//! Declared from the end of `scoped_tests.rs`, a test module (W11-WASM-CFGTEST-BYTES: no `mod` line in `lib.rs`,
//! no edit to a file the release build compiles). The shared contract fixture is built by
//! `sidecar/tests/test_w11_s07a_suffix_expiry.py`.

use super::root_without_a_host;
use crate::policy_snapshot::{
    l2_cache_verdict_for, L1HitKind, LocalVerdict, PolicySnapshot, CDN_CLASS_DEDICATED, CDN_CLASS_SHARED,
    CDN_CLASS_TENANT, VERDICT_ALLOW, VERDICT_BLOCK,
};
use crate::request_plan::{plan_plain_request, Decision, EdgePolicy, PlainRequest, DEFAULT_HTTP_PORTS};
use crate::scoped_hosts::ScopedMatch;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde_json::{json, Value};

/// An end time.
const END: u64 = 1_790_000_000_000;
const ALLOW: (LocalVerdict, L1HitKind) = (LocalVerdict::Allow, L1HitKind::SuffixAllow);
const MISS: (LocalVerdict, L1HitKind) = (LocalVerdict::Miss, L1HitKind::Miss);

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
    // swg-suffix-v1: magic, format 1, count, reserved, padding (policy_snapshot.rs `SuffixTable::from_bytes`).
    let mut out = b"SWGSUF1\0".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 14]);
    out.extend(index);
    out.extend(payload);
    BASE64_STANDARD.encode(out)
}

/// A plugin bundle with this suffix table and, when given, this `suffix_allow_expires` value.
fn bundle(rules: &[(&str, u8, u8)], suffix_allow_expires: Option<Value>) -> Value {
    let mut b = json!({"version": 7, "suffix_b64": suffix_b64(rules)});
    if let Some(v) = suffix_allow_expires {
        b["suffix_allow_expires"] = v;
    }
    b
}

fn parse(b: &Value) -> Result<PolicySnapshot, String> {
    PolicySnapshot::try_parse_plugin_policy(b.to_string().as_bytes())
}

fn snap(b: &Value) -> PolicySnapshot {
    parse(b).expect("bundle loads")
}

fn tenant(base: &str) -> (&str, u8, u8) {
    (base, VERDICT_ALLOW, CDN_CLASS_TENANT)
}

#[test]
fn a_timed_tenant_base_allows_until_its_end_and_not_from_it_on() {
    let s = snap(&bundle(&[tenant("example.com")], Some(json!({"example.com": END}))));
    for host in ["x.example.com", "a.b.example.com", "X.Example.COM:443"] {
        for now in [END - 3_600_000, END - 1] {
            assert_eq!(s.lookup_l1_at(host, now), ALLOW, "{host} at {now}");
        }
        for now in [END, END + 1, END + 86_400_000] {
            assert_eq!(s.lookup_l1_at(host, now), MISS, "{host} at {now}: the base has ended");
        }
    }
}

#[test]
fn the_apex_is_not_under_its_wildcard_with_or_without_an_end_time() {
    // `*.example.com` covers the subdomains only: the suffix walk skips the host itself (`dot_boundary_suffixes`),
    // as the sidecar's wildcard check does (`wildcard_parent_domains`). So the apex was never a SuffixAllow.
    for field in [None, Some(json!({"example.com": END}))] {
        let s = snap(&bundle(&[tenant("example.com")], field));
        for now in [END - 1, END + 1] {
            assert_eq!(s.lookup_l1_at("example.com", now), MISS, "apex at {now}");
        }
    }
}

#[test]
fn a_malformed_end_time_is_an_ended_base() {
    let malformed = [json!("soon"), Value::Null, json!(-1), json!({}), json!([]), json!(true), json!(""), json!(" "),
                     json!("-5"), json!("1e12")];
    for value in malformed {
        let s = snap(&bundle(&[tenant("example.com")], Some(json!({"example.com": value.clone()}))));
        assert_eq!(s.lookup_l1_at("x.example.com", END - 3_600_000), MISS, "{value}");
    }
    // A number, a float or a numeric string is read as unix ms.
    for value in [json!(END), json!(END as f64), json!(END.to_string()), json!(format!(" {END} "))] {
        let s = snap(&bundle(&[tenant("example.com")], Some(json!({"example.com": value.clone()}))));
        assert_eq!(s.lookup_l1_at("x.example.com", END - 1), ALLOW, "{value}");
        assert_eq!(s.lookup_l1_at("x.example.com", END), MISS, "{value}");
    }
}

#[test]
fn the_longest_match_uses_its_own_end_time() {
    let rules = [tenant("a.example.com"), tenant("example.com")];
    // The longer base has ended; the shorter, untimed one never stands in for it.
    let s = snap(&bundle(&rules, Some(json!({"a.example.com": END}))));
    assert_eq!(s.lookup_l1_at("x.a.example.com", END - 1), ALLOW);
    assert_eq!(s.lookup_l1_at("x.a.example.com", END), MISS);
    assert_eq!(s.lookup_l1_at("x.example.com", END), ALLOW);
    // The shorter base has ended; the longer one is untimed and keeps its subdomains.
    let s = snap(&bundle(&rules, Some(json!({"example.com": END}))));
    assert_eq!(s.lookup_l1_at("x.a.example.com", END), ALLOW);
    assert_eq!(s.lookup_l1_at("x.example.com", END), MISS);
    assert_eq!(s.lookup_l1_at("a.example.com", END), MISS, "a.example.com itself matches example.com");
    // Both timed: each by its own end.
    let s = snap(&bundle(&rules, Some(json!({"a.example.com": END + 10, "example.com": END}))));
    assert_eq!(s.lookup_l1_at("x.a.example.com", END + 5), ALLOW);
    assert_eq!(s.lookup_l1_at("x.example.com", END + 5), MISS);
    assert_eq!(s.lookup_l1_at("x.a.example.com", END + 10), MISS);
}

#[test]
fn case_and_a_trailing_dot_in_the_key_and_the_host() {
    for key in ["Example.COM.", " EXAMPLE.com ", "example.com.."] {
        let mut field = serde_json::Map::new();
        field.insert(key.to_string(), json!(END));
        let s = snap(&bundle(&[tenant("example.com")], Some(Value::Object(field))));
        for host in ["x.example.com", "X.EXAMPLE.com", "x.Example.Com:8080"] {
            assert_eq!(s.lookup_l1_at(host, END - 1), ALLOW, "{key:?} {host}");
            assert_eq!(s.lookup_l1_at(host, END), MISS, "{key:?} {host}");
        }
        // A host with a trailing dot matches no suffix today (`normalize_host` keeps the dot, BE-W07): it goes to the
        // sidecar before and after the end, so it never outlives the base.
        assert_eq!(s.lookup_l1_at("x.example.com.", END - 1), MISS, "{key:?}");
        assert_eq!(s.lookup_l1_at("x.example.com.", END), MISS, "{key:?}");
    }
    // Two keys that read the same: the earlier end, a malformed one first, whatever their order.
    let s = snap(&bundle(&[tenant("example.com")], Some(json!({"example.com": END, "EXAMPLE.COM": END - 10}))));
    assert_eq!(s.lookup_l1_at("x.example.com", END - 10), MISS);
    let s = snap(&bundle(&[tenant("example.com")], Some(json!({"example.com": END, "Example.com.": "soon"}))));
    assert_eq!(s.lookup_l1_at("x.example.com", END - 3_600_000), MISS);
}

/// Hosts and times over a table with every class, a block and an override (the existing suffix cases).
fn every_class_table() -> Vec<(&'static str, u8, u8)> {
    vec![
        ("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED),
        ("cloudfront.net", VERDICT_ALLOW, CDN_CLASS_SHARED),
        ("example.com", VERDICT_ALLOW, CDN_CLASS_TENANT),
        ("a.example.com", VERDICT_ALLOW, CDN_CLASS_TENANT),
        ("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
        ("blocked.example", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
    ]
}

const EVERY_HOST: [&str; 12] = [
    "rr6---sn-test.googlevideo.com", "evilgooglevideo.com", "d111.cloudfront.net", "x.example.com", "x.a.example.com",
    "example.com", "cdn.evil.com", "WWW.BLOCKED.Example:443", "notblocked.example", "fonts.gstatic.com",
    "x.example.com.", "unlisted.test",
];

#[test]
fn no_field_or_an_empty_object_changes_nothing() {
    let rules = every_class_table();
    let plain = snap(&bundle(&rules, None));
    // A map that names no base of the table, or only one under a dedicated suffix, is as empty.
    for field in [json!({}), json!({"other.org": 0}), json!({"com": 0, "x.googlevideo.com": 0})] {
        let s = snap(&bundle(&rules, Some(field.clone())));
        for host in EVERY_HOST {
            for now in [0, END, u64::MAX] {
                assert_eq!(s.lookup_l1_at(host, now), plain.lookup_l1_at(host, now), "{field} {host} {now}");
            }
        }
    }
    assert_eq!(plain.lookup_l1_at("rr6---sn-test.googlevideo.com", END), ALLOW);
    assert_eq!(plain.lookup_l1_at("x.a.example.com", u64::MAX), ALLOW);
    assert_eq!(plain.lookup_l1_at("d111.cloudfront.net", END), MISS, "shared CDN: never an L1 allow");
    assert_eq!(plain.lookup_l1_at("cdn.evil.com", END), (LocalVerdict::Block, L1HitKind::SuffixBlock));
}

#[test]
fn a_dedicated_suffix_never_reads_the_map() {
    // The builder never writes an entry for a dedicated suffix; one that is there by mistake changes nothing.
    let rules = [("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED), tenant("example.com")];
    let s = snap(&bundle(&rules, Some(json!({"googlevideo.com": 0, "x.googlevideo.com": "soon", "com": 0}))));
    for now in [0, END, u64::MAX] {
        assert_eq!(s.lookup_l1_at("rr1---sn-x.googlevideo.com", now), ALLOW, "{now}");
    }
    assert_eq!(s.lookup_l1_at("x.example.com", u64::MAX), ALLOW, "the tenant base has no entry: permanent");
}

#[test]
fn a_field_that_is_not_an_object_refuses_the_bundle_as_a_malformed_allow_expires_does() {
    let rules = [tenant("example.com")];
    for value in [json!("x"), json!([]), json!(5), json!(true), Value::Null, json!([{"example.com": END}])] {
        let err = parse(&bundle(&rules, Some(value.clone()))).err();
        assert!(err.is_some(), "suffix_allow_expires {value} must refuse the bundle");
    }
    // The same refusal as a malformed allow_expires (null aside: an absent allow_expires).
    for value in [json!("x"), json!([]), json!(5), json!(true)] {
        let mut b = bundle(&rules, None);
        b["allow_expires"] = value.clone();
        assert!(parse(&b).is_err(), "allow_expires {value}");
    }
    assert!(parse(&bundle(&rules, Some(json!({})))).is_ok());
    assert!(parse(&bundle(&rules, None)).is_ok());
}

/// A bundle answer of `/edge-policy/bundle` at `version` carrying `inner` fields over a tenant base table.
fn fetched(version: u64, extra: Value) -> String {
    let mut inner = bundle(&[tenant("example.com")], None);
    inner["version"] = json!(version);
    for (k, v) in extra.as_object().expect("object") {
        inner[k.as_str()] = v.clone();
    }
    json!({"version": version, "bundle": inner}).to_string()
}

#[test]
fn a_refused_bundle_leaves_the_last_good_snapshot_live() {
    let mut root = root_without_a_host();
    assert!(root.apply_fetched_bundle(fetched(1, json!({"suffix_allow_expires": {"example.com": END}})).as_bytes()));
    assert_eq!((root.bundle_version, root.snapshot.version()), (1, 1));
    assert_eq!(root.snapshot.lookup_l1_at("x.example.com", END), MISS);
    // Not an object: refused; the fetch counts, the v1 snapshot (and its end time) stays live.
    for bad in [json!({"suffix_allow_expires": "x"}), json!({"suffix_allow_expires": null}),
                json!({"allow_expires": "x"})] {
        assert!(root.apply_fetched_bundle(fetched(2, bad.clone()).as_bytes()), "{bad}");
        assert_eq!((root.bundle_version, root.snapshot.version()), (1, 1), "{bad}");
        assert_eq!(root.snapshot.lookup_l1_at("x.example.com", END - 1), ALLOW, "{bad}");
        assert_eq!(root.snapshot.lookup_l1_at("x.example.com", END), MISS, "{bad}");
    }
    // A readable bundle applies again.
    assert!(root.apply_fetched_bundle(fetched(3, json!({})).as_bytes()));
    assert_eq!((root.bundle_version, root.snapshot.version()), (3, 3));
    assert_eq!(root.snapshot.lookup_l1_at("x.example.com", END), ALLOW, "v3 carries no end time");
}

#[test]
fn a_per_host_allow_expires_still_applies_on_top() {
    let rules = [tenant("example.com")];
    // A permanent base with an ended host entry: that host is a miss, its siblings are not.
    let mut b = bundle(&rules, None);
    b["allow_expires"] = json!({"x.example.com": END});
    let s = snap(&b);
    assert_eq!(s.lookup_l1_at("x.example.com", END), MISS);
    assert_eq!(s.lookup_l1_at("y.example.com", END), ALLOW);
    // A timed base that ends later: the host entry still ends first.
    b["suffix_allow_expires"] = json!({"example.com": END + 60_000});
    let s = snap(&b);
    assert_eq!(s.lookup_l1_at("x.example.com", END), MISS);
    assert_eq!(s.lookup_l1_at("y.example.com", END), ALLOW);
    assert_eq!(s.lookup_l1_at("y.example.com", END + 60_000), MISS);
}

fn get(authority: &str) -> PlainRequest<'_> {
    PlainRequest { method: "GET", path: "/", authority, scheme: Some("http"), upgrade: false, content_length: None,
                   chunked: false }
}

fn edge(snapshot: &PolicySnapshot, now_ms: u64) -> EdgePolicy<'_> {
    EdgePolicy {
        snapshot,
        http_ports: &DEFAULT_HTTP_PORTS,
        enforce: true,
        appeal_bypass_host: "",
        appeal_tls_connect_ip: "",
        saas_rbi_hosts: "",
        now_ms,
    }
}

#[test]
fn after_the_end_a_plain_request_goes_to_the_sidecar_and_its_answer_is_not_cached() {
    let s = snap(&bundle(&[tenant("example.com")], Some(json!({"example.com": END}))));
    let plan = plan_plain_request(&get("x.example.com"), &edge(&s, END - 1), || None, || None);
    assert_eq!(plan.decision, Decision::L1Allow);
    let plan = plan_plain_request(&get("x.example.com"), &edge(&s, END), || None, || None);
    assert_eq!(plan.decision, Decision::Classify { large_upload: false, static_policy: false });
    assert_eq!(plan.l1, Some(MISS));
    // The sidecar answers an allow that rests on a timed wildcard with `cacheable: false` (s05b round 2): the
    // filter keeps no L2 entry for it, so the next request is asked about again.
    assert_eq!(l2_cache_verdict_for("allow", Some(false), ScopedMatch::NotScoped), LocalVerdict::Miss);
}

/// The disk snapshot (non-Wasm hosts): `suffix_allow_expires` in the exact file, as `allow_expires`.
fn disk_snapshot(name: &str, exact_extra: Value) -> Result<PolicySnapshot, String> {
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("swg-s07a-{name}-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let suffix = BASE64_STANDARD.decode(suffix_b64(&[tenant("example.com")])).unwrap();
    std::fs::write(dir.join("v1.suffix.bin"), suffix).unwrap();
    let mut exact = json!({"allow": [], "block": []});
    for (k, v) in exact_extra.as_object().expect("object") {
        exact[k.as_str()] = v.clone();
    }
    std::fs::write(dir.join("v1.exact.json"), exact.to_string()).unwrap();
    let manifest = json!({"version": 1, "files": {"exact": "v1.exact.json", "suffix": "v1.suffix.bin"}});
    std::fs::write(dir.join("current.json"), manifest.to_string()).unwrap();
    let out = PolicySnapshot::try_load_from_dir(dir.to_str().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn the_disk_snapshot_reads_the_end_times_from_the_exact_file() {
    let s = disk_snapshot("timed", json!({"suffix_allow_expires": {"example.com": END}})).expect("loads");
    assert_eq!(s.lookup_l1_at("x.example.com", END - 1), ALLOW);
    assert_eq!(s.lookup_l1_at("x.example.com", END), MISS);
    let s = disk_snapshot("absent", json!({})).expect("loads");
    assert_eq!(s.lookup_l1_at("x.example.com", u64::MAX), ALLOW);
    assert!(disk_snapshot("bad", json!({"suffix_allow_expires": "x"})).is_err());
}

// ---------------------------------------------------------------------------------------------------------
// The shared contract fixture (built by sidecar/tests/test_w11_s07a_suffix_expiry.py from the real builder)

const FIXTURE: &str = include_str!("../../tests/contracts/edge_bundle_suffix_expiry.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("fixture json")
}

fn fixture_bundle(fx: &Value, case: &Value) -> Value {
    let name = case["bundle"].as_str().expect("bundle name");
    let mut b = fx["bundles"][name].clone();
    assert!(b.is_object(), "no bundle {name}");
    if let Some(patch) = case.get("patch").and_then(Value::as_object) {
        for (k, v) in patch {
            b[k.as_str()] = v.clone();
        }
    }
    b
}

#[test]
fn the_contract_fixture_cases_hold() {
    let fx = fixture();
    let cases = fx["cases"].as_array().expect("cases");
    assert!(cases.len() >= 30, "{}", cases.len());
    for case in cases {
        let s = parse(&fixture_bundle(&fx, case)).unwrap_or_else(|e| panic!("{e}: {case}"));
        let host = case["host"].as_str().expect("host");
        let now = case["now_ms"].as_u64().expect("now_ms");
        let (verdict, kind) = s.lookup_l1_at(host, now);
        let got = (format!("{verdict:?}"), format!("{kind:?}"));
        let want = (case["l1"][0].as_str().expect("verdict").to_string(), case["l1"][1].as_str().expect("kind").to_string());
        assert_eq!(got, want, "{case}");
    }
}

#[test]
fn the_contract_fixture_refusals_hold() {
    let fx = fixture();
    let refused = fx["refused"].as_array().expect("refused");
    assert!(refused.len() >= 5);
    for case in refused {
        assert!(parse(&fixture_bundle(&fx, case)).is_err(), "{case}");
        let mut unpatched = case.clone();
        unpatched["patch"] = Value::Null;
        assert!(parse(&fixture_bundle(&fx, &unpatched)).is_ok(), "{case}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// W11 s07a round 3 (FINDING W11-EXPIRY-UNPARSEABLE-PERMANENT): an end time the edge cannot read stops the allow.
// A pin: the fault was on the appliance (rule_expiry, the builder); the filter already reads a malformed entry as
// ended, for every kind of allow and on the L2 path. These hold on f04bc8242 too.

#[test]
fn a_malformed_allow_expires_entry_ends_every_kind_of_allow_at_the_edge() {
    use crate::policy_snapshot::{honour_cached_verdict, timed_allow_expires_ms};
    use crate::verdict_cache::{allow_entry_still_valid, effective_cache_expires_ms};

    let now = END - 1;
    let malformed = [json!("garbage"), json!("2026-13-45T99:00:00Z"), json!(-1), json!(true), Value::Null, json!({}),
                     json!([]), json!(""), json!(" ")];
    for value in malformed {
        // An exact allow, the www sibling of one, a dedicated and a tenant suffix allow; a bloom that holds every host.
        let b = json!({
            "version": 7,
            "suffix_b64": suffix_b64(&[("dedicatedcdn.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED), tenant("example.com")]),
            "allow_exact": ["exact.test", "sib.test"],
            "bloom_bits": 64, "bloom_hashes": 3, "allow_bloom_b64": BASE64_STANDARD.encode([0xffu8; 8]),
            "allow_expires": {"exact.test": value, "www.sib.test": value, "bloomed.test": value,
                              "x.dedicatedcdn.com": value, "x.example.com": value},
        });
        let s = snap(&b);
        for host in ["exact.test", "sib.test", "bloomed.test", "x.dedicatedcdn.com", "x.example.com"] {
            assert_eq!(s.lookup_l1_at(host, now), MISS, "{host} with {value}");
            // L2: a cached Allow for the host is a miss, and none is written (the cap is "already ended").
            assert_eq!(honour_cached_verdict(LocalVerdict::Allow, host, &s.allow_expires, now), None, "{host}");
            let end = timed_allow_expires_ms(host, &s.allow_expires);
            assert_eq!(end, Some(0), "{host}");
            assert_eq!(effective_cache_expires_ms(now, 60_000, end), None, "{host}");
            assert!(!allow_entry_still_valid(end, now), "{host}");
        }
        // A host with no entry is as before: the bloom allows it, the suffix tables allow theirs.
        assert_eq!(s.lookup_l1_at("free.test", now), (LocalVerdict::Allow, L1HitKind::AllowBloom));
        assert_eq!(s.lookup_l1_at("y.example.com", now), ALLOW);
        assert_eq!(s.lookup_l1_at("y.dedicatedcdn.com", now), ALLOW);
    }
}

#[test]
fn a_malformed_end_time_in_a_cached_verdict_is_a_miss() {
    use crate::verdict_cache::{format_entry, parse_entry};

    // `verdict|expires_ms|reason|allow_expires_ms`: a fourth part that is not a number does not read, so the entry
    // is a miss (`get_entry`), never an allow without an end. The writer only writes numbers there.
    for text in ["allow|99999999999999|whitelist|garbage", "allow|99999999999999||-1", "allow|99999999999999|r| 5"] {
        assert_eq!(parse_entry(text), None, "{text}");
    }
    assert_eq!(parse_entry("allow|99999999999999|whitelist|5"), Some(("allow", 99_999_999_999_999, Some("whitelist"), Some(5))));
    assert_eq!(format_entry(LocalVerdict::Allow, 9, None, Some(5)).as_deref(), Some("allow|9||5"));
}

#[test]
fn an_allow_expires_field_that_is_not_an_object_refuses_the_bundle() {
    // The field level: the bundle does not load, so the last good snapshot (with its end times) stays (round 1).
    for field in [json!("garbage"), json!(5), json!(["exact.test"])] {
        let b = json!({"version": 7, "suffix_b64": suffix_b64(&[]), "allow_exact": ["exact.test"], "allow_expires": field});
        assert!(parse(&b).is_err(), "{b}");
    }
}
