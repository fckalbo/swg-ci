//! W3-W (batch 2): F-119, F-159, F-160, F-166, F-122 CSP, F-327 bloom label, F-342/F-343 residuals.
//! These tests fail until the product change lands (reproduce-first).

use crate::block_page::{local_page, local_response, BlockTexts, LocalPage};
use crate::edge_decisions::{
    cap_identity_for_budget, path_hash, path_hash_keyed, DecisionBatch, EdgeDecisionRecord,
    PushOutcome, DECIDED_BY_ALLOW_LIST, DECIDED_BY_ALLOW_BLOOM, DECIDED_BY_BLOCK_LIST,
    MAX_BLOCKS_PER_CLIENT,
};
use crate::policy_snapshot::{L1HitKind, LocalVerdict, PolicySnapshot};
use crate::request_plan::{
    plan_plain_request, Decision, EdgePolicy, PlainRequest, DEFAULT_HTTP_PORTS,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};

fn empty_suffix_b64() -> String {
    let mut out = b"SWGSUF1\0".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(std::iter::repeat_n(0u8, 14));
    B64.encode(out)
}

fn snapshot(block: &[&str], allow: &[&str]) -> PolicySnapshot {
    let json = serde_json::json!({
        "version": 3,
        "suffix_b64": empty_suffix_b64(),
        "block_exact": block,
        "allow_exact": allow
    });
    PolicySnapshot::try_parse_plugin_policy(json.to_string().as_bytes()).expect("snapshot")
}

fn get<'a>(authority: &'a str, path: &'a str) -> PlainRequest<'a> {
    PlainRequest {
        method: "GET",
        path,
        authority,
        scheme: Some("http"),
        upgrade: false,
        content_length: None,
        chunked: false,
    }
}

fn edge<'a>(snap: &'a PolicySnapshot) -> EdgePolicy<'a> {
    EdgePolicy {
        snapshot: snap,
        http_ports: &DEFAULT_HTTP_PORTS,
        enforce: true,
        appeal_bypass_host: "192.0.2.10",
        saas_rbi_hosts: "",
    }
}

fn decide(
    req: &PlainRequest,
    e: &EdgePolicy,
    l2: Option<LocalVerdict>,
    l2s: Option<LocalVerdict>,
) -> Decision {
    plan_plain_request(req, e, || l2, || l2s).decision
}

fn classify_full() -> Decision {
    Decision::Classify {
        large_upload: false,
        static_policy: false,
    }
}

/// F-119: path tricks must not look like static assets; an unknown host is classified (AI), not bypassed.
#[test]
fn f119_path_tricks_are_not_static_and_unknown_host_is_classified() {
    let snap = snapshot(&["blocked.test"], &[]);
    let e = edge(&snap);
    for path in ["/x;.js", "/x%2Ejs", "/x#.js", "/index.html;.css", "/a%2Ejs?x=1"] {
        let d = decide(&get("unknown-site.test", path), &e, None, None);
        assert_eq!(
            d,
            classify_full(),
            "{path}: evasion must not take the static/policy-only bypass"
        );
        assert!(d.holds_request(), "{path}");
    }
    // Honest static path on an unknown host: still one full (host-level) classify, never static_policy.
    assert_eq!(
        decide(&get("unknown-site.test", "/app.js"), &e, None, None),
        classify_full()
    );
    // Repeat visit: a cached host allow still wins (speed win kept).
    assert_eq!(
        decide(
            &get("unknown-site.test", "/app.js"),
            &e,
            Some(LocalVerdict::Allow),
            None
        ),
        Decision::L2Allow
    );
}

/// F-159: path hashes must differ across appliance keys; missing key marks the record unkeyed.
#[test]
fn f159_keyed_path_hash_differs_across_keys() {
    let path = "/secret/path?q=1";
    let (a, a_keyed) = path_hash_keyed(path, Some("key-a"));
    let (b, b_keyed) = path_hash_keyed(path, Some("key-b"));
    let (empty, empty_keyed) = path_hash_keyed(path, None);
    assert!(a_keyed && b_keyed, "non-empty keys must mark keyed=true");
    assert!(!empty_keyed);
    assert_eq!(a.len(), 64);
    assert_ne!(a, b, "different keys must not collide");
    assert_ne!(a, empty);
    assert_eq!(empty, path_hash(path), "empty key keeps the legacy digest for rolling upgrades");
    let mut hasher = Sha256::new();
    hasher.update(b"key-a");
    hasher.update(path.as_bytes());
    assert_eq!(a, format!("{:x}", hasher.finalize()));
}

#[test]
fn f159_edge_record_flags_when_hash_is_unkeyed() {
    let keyed = sample_block("10.213.84.1", "", 1);
    let mut keyed = keyed;
    keyed.path_hash_keyed = true;
    let body = DecisionBatch::serialize_body("jwt", &[keyed]).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["records"][0]["path_hash_keyed"], true);

    let mut unkeyed = sample_block("10.213.84.1", "", 2);
    unkeyed.path_hash_keyed = false;
    let body2 = DecisionBatch::serialize_body("jwt", &[unkeyed]).unwrap();
    let v2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(v2["records"][0]["path_hash_keyed"], false);
}

/// F-160 / review P2: client-supplied device/user headers must not key the cap.
#[test]
fn f160_cap_identity_ignores_client_spoofable_headers() {
    assert_eq!(
        cap_identity_for_budget(Some("spoofed-device"), Some("spoofed-user"), Some("xf-user")),
        "",
        "pre-strip client headers must not mint a fresh per-client block budget"
    );
    assert_eq!(cap_identity_for_budget(None, None, None), "");
}

/// F-160: two identities behind one address each keep their own 200-block budget.
#[test]
fn f160_per_identity_cap_behind_one_address() {
    let mut b = DecisionBatch::default();
    let victim = sample_block("10.0.0.1", "device-victim", 1);
    b.push(victim, 1);
    for i in 0..MAX_BLOCKS_PER_CLIENT {
        let o = b.push(sample_block("10.0.0.1", "device-attacker", i as u64 + 10), 2);
        assert!(
            matches!(
                o,
                PushOutcome::Accepted
                    | PushOutcome::Flush(_)
                    | PushOutcome::Dropped {
                        reason: crate::edge_decisions::DropReason::PerClientCap,
                        ..
                    }
            ),
            "unexpected {o:?} at i={i}"
        );
    }
    assert_eq!(
        b.push(sample_block("10.0.0.1", "device-attacker", 9_999), 3),
        PushOutcome::Dropped {
            reason: crate::edge_decisions::DropReason::PerClientCap,
            kept_block: true
        }
    );
    assert!(
        b.records_snapshot()
            .iter()
            .any(|r| r.client_identity == "device-victim"),
        "victim identity must survive the attacker's flood on the same address"
    );
    let attacker = b
        .records_snapshot()
        .iter()
        .filter(|r| r.client_identity == "device-attacker" && r.verdict == "block")
        .count();
    assert_eq!(attacker, MAX_BLOCKS_PER_CLIENT);
}

fn sample_block(ip: &str, identity: &str, n: u64) -> EdgeDecisionRecord {
    EdgeDecisionRecord {
        ts_ms: n,
        client_ip: ip.into(),
        client_identity: identity.into(),
        method: "GET".into(),
        host: "blocked.test".into(),
        port: 80,
        scheme: "http".into(),
        path_hash: path_hash("/x"),
        path_hash_keyed: false,
        verdict: "block".into(),
        decided_by: DECIDED_BY_BLOCK_LIST.into(),
        cached_from: None,
        status: 403,
        response_flags: String::new(),
        bytes_out: 0,
        request_id: format!("{identity}-{n}"),
        record_id: format!("{:032x}", n + 1),
        host_truncated: false,
        host_digest: None,
    }
}

/// F-166 + F-122: local replies link to the configured appeal base and carry the full CSP header.
#[test]
fn f166_f122_local_page_links_to_appeal_base_and_carries_csp() {
    let texts = BlockTexts::builtin();
    let base = "https://192.0.2.79:8443";
    for kind in [LocalPage::Blocked, LocalPage::Unavailable] {
        let page = local_page(texts.pick("en"), kind, Some(base));
        assert!(
            page.contains(&format!("href=\"{base}/appeal\"")),
            "{kind:?}: missing absolute appeal link: {page}"
        );
        assert!(
            !page.contains("href=\"/appeal\""),
            "{kind:?}: must never link relative /appeal on the blocked origin"
        );
        let (status, headers) = local_response(kind, Some(base));
        assert!(status == 403 || status == 503, "{status}");
        let csp = headers
            .iter()
            .find(|(k, _)| k == "content-security-policy")
            .map(|(_, v)| v.as_str())
            .expect("CSP header required");
        assert!(
            csp.contains("default-src 'none'"),
            "CSP must match the W2-P policy shape: {csp}"
        );
        assert!(
            csp.contains("frame-ancestors 'none'"),
            "CSP must keep frame-ancestors: {csp}"
        );
        assert!(
            csp.contains("sandbox allow-forms"),
            "CSP must add sandbox allow-forms: {csp}"
        );
        assert!(
            csp.contains(base) || csp.contains("form-action"),
            "CSP form-action must name the appeal base when configured: {csp}"
        );
    }
}

/// F-327: an allow-bloom hit is labelled allow_bloom, not allow_list.
#[test]
fn f327_allow_bloom_hit_is_labelled_honestly() {
    use crate::edge_decisions::decided_by_for;
    assert_eq!(
        decided_by_for(Decision::L1Allow, Some(L1HitKind::AllowExact)),
        Some(DECIDED_BY_ALLOW_LIST)
    );
    assert_eq!(
        decided_by_for(Decision::L1Allow, Some(L1HitKind::AllowBloom)),
        Some(DECIDED_BY_ALLOW_BLOOM),
        "bloom false-positive must not pretend to be the exact allow list"
    );
}

/// F-343: CONNECT RBI fallback copy must not say Goblin RBI or Amastan AI-SWG.
#[test]
fn f343_connect_rbi_fallback_has_no_goblin_or_ai_swg_branding() {
    let html = crate::block_page::connect_rbi_fallback_html("#");
    let lower = html.to_lowercase();
    assert!(!lower.contains("goblin"), "{html}");
    assert!(!lower.contains("ai-swg"), "{html}");
    assert!(lower.contains("amastan") || lower.contains("isolated"), "{html}");
}

/// F-342: prefer preparing HTML local reply over a Location that carries poll_token.
#[test]
fn f342_rbi_prefers_local_preparing_html_over_token_redirect() {
    assert!(
        crate::block_page::rbi_response_prefers_local_html(
            Some("<html>Preparing</html>"),
            Some("http://192.0.2.79/appeal/rbi/launch/abc?poll_token=secret")
        ),
        "when preparing HTML is present the filter must not 302 with the poll token in the URL"
    );
    assert!(
        !crate::block_page::rbi_response_prefers_local_html(
            None,
            Some("http://192.0.2.79/appeal/rbi/launch/abc?poll_token=secret")
        ),
        "legacy sidecar without HTML still falls back to redirect"
    );
}
