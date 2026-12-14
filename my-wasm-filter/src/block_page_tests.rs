//! W2-PF4 (F-015 on a real box): what the filter itself puts in front of a blocked browser.
//!
//! The Wave 2 proof showed that only the first view of a blocked site got the sidecar's page; every
//! cached or edge-blocked view got a 163-byte English fragment with a link to `GET /appeal` (403).
//! Host-side: `block_page` is pure. The wiring (which decision asks the sidecar, what Envoy relays)
//! is proven through a real Envoy in `tests/scripts/test_block_page_live.py`.

use crate::block_page::{
    clean_accept_language, clean_decided_by, local_page, local_response, page_from_response,
    relayed_headers, wants_full_page, BlockPageRequest, BlockTexts, LocalPage, BLOCK_PAGE_PATH,
};
use crate::policy_snapshot::{parse_plugin_config, LocalVerdict};
use crate::verdict_cache::{format_entry, parse_entry};
use crate::ClassifyRequest;

/// `block_page_i18n.edge_block_texts()` as the sidecar writes it into the plugin config (pinned on
/// the sidecar side by `test_block_page_real_box.py`).
const TEXTS: &str = include_str!("../../sidecar/tests/fixtures/edge_block_texts.json");
/// Accept-Language values and the locale both sides must choose.
const VECTORS: &str = include_str!("../../sidecar/tests/fixtures/accept_language_vectors.json");

fn shipped() -> BlockTexts {
    let v: serde_json::Value = serde_json::from_str(TEXTS).expect("texts fixture");
    BlockTexts::from_config(Some(&v))
}

fn fixture_text(locale: &str, key: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(TEXTS).expect("texts fixture");
    v.as_array()
        .unwrap()
        .iter()
        .find(|e| e["locale"] == locale)
        .unwrap_or_else(|| panic!("no {locale} in the fixture"))[key]
        .as_str()
        .unwrap()
        .to_string()
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[test]
fn the_local_page_is_a_small_valid_html_page_in_the_browsers_language() {
    let texts = shipped();
    for (header, locale, lang, dir) in [
        ("fr-FR,fr;q=0.9,en;q=0.8", "fr-FR", "fr", "ltr"),
        ("ar", "ar-SA", "ar", "rtl"),
        ("en-GB,en;q=0.9", "en-US", "en", "ltr"),
        ("de", "de-DE", "de", "ltr"),
        ("es-MX", "es-ES", "es", "ltr"),
        ("pt-PT", "pt-BR", "pt-BR", "ltr"),
        ("ja", "ja-JP", "ja", "ltr"),
        ("zh-CN", "zh-Hans", "zh-Hans", "ltr"),
    ] {
        let page = local_page(texts.pick(header), LocalPage::Blocked, None);
        let open = format!("<!DOCTYPE html><html lang=\"{lang}\" dir=\"{dir}\">");
        assert!(page.starts_with(&open), "{header}: {page}");
        assert!(page.contains("<meta charset=\"utf-8\"/>"), "{header}");
        assert!(page.ends_with("</body></html>"), "{header}");
        let title = escaped(&fixture_text(locale, "title"));
        assert!(page.contains(&format!("<title>{title}</title>")), "{header}: {page}");
        assert!(page.contains(&format!("<h1>{title}</h1>")), "{header}");
        assert!(page.contains(&escaped(&fixture_text(locale, "blocked"))), "{header}");
        assert!(page.contains(&escaped(&fixture_text(locale, "contact"))), "{header}");
        if locale != "en-US" {
            assert!(!page.contains("Access blocked"), "{header}: English first, then the translation");
        }
        assert!(page.len() < 1_500, "{header}: {} bytes", page.len());
    }
}

#[test]
fn the_unavailable_page_is_in_the_browsers_language_too() {
    let texts = shipped();
    let page = local_page(texts.pick("ar,en;q=0.5"), LocalPage::Unavailable, None);
    assert!(page.starts_with("<!DOCTYPE html><html lang=\"ar\" dir=\"rtl\">"), "{page}");
    assert!(page.contains(&escaped(&fixture_text("ar-SA", "unavailable_title"))));
    assert!(page.contains(&escaped(&fixture_text("ar-SA", "unavailable"))));
    assert!(!page.contains(&escaped(&fixture_text("ar-SA", "blocked"))), "not a policy block");
}

/// The form is the sidecar's; a page the filter builds alone has none, so it must not say or link
/// one (`GET /appeal` through the proxy answers 403 by design: only the form's POST is passed).
#[test]
fn without_appeal_base_local_page_has_no_appeal_link() {
    let texts = shipped();
    for header in ["en", "fr", "ar", "de", "es", "pt", "ja", "zh", ""] {
        for kind in [LocalPage::Blocked, LocalPage::Unavailable] {
            let page = local_page(texts.pick(header), kind, None);
            let lower = page.to_lowercase();
            for bad in ["/appeal", "<a ", "href", "<form", "<script"] {
                assert!(!lower.contains(bad), "{header} {kind:?}: {bad} in {page}");
            }
        }
    }
}

#[test]
fn with_appeal_base_local_page_links_only_to_that_base() {
    let texts = shipped();
    let base = "https://192.0.2.79:8443";
    for kind in [LocalPage::Blocked, LocalPage::Unavailable] {
        let page = local_page(texts.pick("en"), kind, Some(base));
        assert!(page.contains(&format!("href=\"{base}/appeal\"")), "{page}");
        assert!(!page.contains("href=\"/appeal\""), "{page}");
        assert!(!page.contains("<form"), "{page}");
        assert!(!page.contains("<script"), "{page}");
    }
}

#[test]
fn the_filter_and_the_sidecar_choose_the_same_language() {
    let texts = shipped();
    let cases: Vec<serde_json::Value> = serde_json::from_str(VECTORS).expect("vectors fixture");
    assert!(cases.len() >= 20);
    for case in cases {
        let header = case["header"].as_str().unwrap();
        let want = case["locale"].as_str().unwrap();
        assert_eq!(texts.pick(header).locale, want, "Accept-Language: {header:?}");
    }
}

#[test]
fn without_texts_in_the_config_the_page_is_english_and_still_a_page() {
    for texts in [
        BlockTexts::from_config(None),
        BlockTexts::from_config(Some(&serde_json::json!("oops"))),
        BlockTexts::from_config(Some(&serde_json::json!([{"locale": "fr-FR", "lang": "fr"}, 7, null]))),
    ] {
        let page = local_page(texts.pick("fr,ar;q=0.9"), LocalPage::Blocked, None);
        assert!(page.starts_with("<!DOCTYPE html><html lang=\"en\" dir=\"ltr\">"), "{page}");
        assert!(page.contains("<title>Access blocked</title>"), "{page}");
    }
}

#[test]
fn texts_from_the_config_are_escaped_and_bounded() {
    let hostile = serde_json::json!([{
        "locale": "fr-FR", "lang": "fr\"><script>", "dir": "sideways",
        "title": "<script>alert(1)</script>", "blocked": "a & b \"c\" 'd'", "contact": "<b>x</b>",
        "unavailable_title": "t", "unavailable": "u"
    }]);
    let texts = BlockTexts::from_config(Some(&hostile));
    assert_eq!(texts.pick("fr").locale, "en-US", "an entry with a bad lang or dir is not used");

    let odd = serde_json::json!([{
        "locale": "fr-FR", "lang": "fr", "dir": "ltr",
        "title": "<script>alert(1)</script>", "blocked": "a & b \"c\" 'd'", "contact": "<b>x</b>",
        "unavailable_title": "t", "unavailable": "u"
    }]);
    let page = local_page(BlockTexts::from_config(Some(&odd)).pick("fr"), LocalPage::Blocked, None);
    assert!(!page.contains("<script>") && !page.contains("<b>"), "{page}");
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "{page}");
    assert!(page.contains("a &amp; b &quot;c&quot; &#x27;d&#x27;"), "{page}");

    let long = serde_json::json!([{
        "locale": "fr-FR", "lang": "fr", "dir": "ltr", "title": "x".repeat(5_000), "blocked": "b",
        "contact": "c", "unavailable_title": "t", "unavailable": "u"
    }]);
    assert_eq!(BlockTexts::from_config(Some(&long)).pick("fr").locale, "en-US", "an oversized text is not used");
}

/// A bad `block_texts` costs the translations, never the filter's mode (`parse_plugin_config` falls
/// back to shadow on, enforce off when the whole config does not parse).
#[test]
fn a_bad_block_texts_value_never_changes_the_filter_mode() {
    for texts in ["\"oops\"", "7", "{\"fr\":1}", "[[]]", "null"] {
        let raw = format!("{{\"enforce\":true,\"shadow\":false,\"tls_inspect\":true,\"block_texts\":{texts}}}");
        let c = parse_plugin_config(raw.as_bytes());
        assert!(c.enforce && !c.shadow && c.tls_inspect, "block_texts={texts}");
    }
}

#[test]
fn the_page_request_carries_the_requesters_language_address_reason_and_reference() {
    assert_eq!(BLOCK_PAGE_PATH, "/block-page");
    let body = serde_json::to_vec(&BlockPageRequest {
        url: "http://blocked.test/a?b=1",
        method: "GET",
        jwt_token: "svc.token.x",
        client_ip: "10.213.86.101",
        accept_language: "ar,en;q=0.5",
        decided_by: "block_list",
        record_id: "0123456789abcdef0123456789abcdef",
    })
    .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["url"], "http://blocked.test/a?b=1");
    assert_eq!(v["method"], "GET");
    assert_eq!(v["jwt_token"], "svc.token.x");
    assert_eq!(v["client_ip"], "10.213.86.101");
    assert_eq!(v["accept_language"], "ar,en;q=0.5");
    assert_eq!(v["decided_by"], "block_list");
    assert_eq!(v["record_id"], "0123456789abcdef0123456789abcdef");
}

#[test]
fn the_classify_request_carries_the_browsers_language() {
    let with = serde_json::to_value(ClassifyRequest {
        url: "http://x.test/",
        ja3_hash: "",
        method: "GET",
        jwt_token: "t",
        client_ip: "10.0.0.1",
        accept_language: "fr-FR,fr;q=0.9",
    })
    .unwrap();
    assert_eq!(with["accept_language"], "fr-FR,fr;q=0.9");
    let without = serde_json::to_value(ClassifyRequest {
        url: "http://x.test/",
        ja3_hash: "",
        method: "GET",
        jwt_token: "t",
        client_ip: "",
        accept_language: "",
    })
    .unwrap();
    assert!(without.get("accept_language").is_none(), "absent, as before, when the browser sent none");
}

#[test]
fn only_a_200_with_a_page_is_relayed() {
    let page = br#"{"block_html":"  <!DOCTYPE html><html lang=\"fr\"></html>\n","decided_by":"block_list"}"#;
    assert_eq!(
        page_from_response("200", page).as_deref(),
        Some("<!DOCTYPE html><html lang=\"fr\"></html>")
    );
    for (status, body) in [
        ("503", &page[..]),
        ("401", br#"{"detail":"Invalid jwt_token"}"#),
        ("200", br#"{"ok":true}"#),
        ("200", br#"{"block_html":"   "}"#),
        ("200", br#"{"block_html":null}"#),
        ("200", b"upstream request timeout"),
        ("200", b""),
        ("", &page[..]),
    ] {
        assert_eq!(page_from_response(status, body), None, "{status} {:?}", String::from_utf8_lossy(body));
    }
}

/// The cached verdict keeps why the sidecar blocked, so the second view gives the same reason as the first.
#[test]
fn a_cached_block_keeps_why_it_was_blocked() {
    assert_eq!(format_entry(LocalVerdict::Block, 1_234, Some("block_list")).as_deref(), Some("block|1234|block_list"));
    assert_eq!(parse_entry("block|1234|block_list"), Some(("block", 1_234, Some("block_list"))));
    assert_eq!(format_entry(LocalVerdict::Allow, 9, None).as_deref(), Some("allow|9"));
    assert_eq!(format_entry(LocalVerdict::Miss, 9, None), None);
    // An entry written by the filter before this change is still read (a reloaded plugin shares the data).
    assert_eq!(parse_entry("block|1234"), Some(("block", 1_234, None)));
    assert_eq!(parse_entry("allow|77"), Some(("allow", 77, None)));
    assert_eq!(parse_entry("block|soon|block_list"), None);
    for (raw, want) in [
        ("block_list", Some("block_list")),
        (" Override ", Some("override")),
        ("", None),
        ("a|b", None),
        ("<script>", None),
        ("x".repeat(65).as_str(), None),
    ] {
        assert_eq!(clean_decided_by(raw).as_deref(), want, "{raw:?}");
    }
    assert_eq!(format_entry(LocalVerdict::Block, 5, clean_decided_by("a|b").as_deref()).as_deref(), Some("block|5"));
}

#[test]
fn the_language_sent_to_the_sidecar_is_bounded_and_printable() {
    assert_eq!(clean_accept_language(" fr-FR,fr;q=0.9 "), "fr-FR,fr;q=0.9");
    assert_eq!(clean_accept_language("fr\r\nx-evil: 1"), "frx-evil: 1");
    assert_eq!(clean_accept_language("ar\u{0}\u{7f}é"), "ar");
    assert_eq!(clean_accept_language(&"a".repeat(1_000)).len(), 256);
}

/// Round 2 (review P2): only a navigation asks the sidecar for a full page. The images, scripts and ads of a
/// page on a cached-blocked host never show their answer, so they get the local page without a sidecar call
/// (and never use up the per-address budget of the person's own reloads). No `Sec-Fetch-Mode` (curl, scripts,
/// an old browser): the full page, as before.
#[test]
fn only_a_navigation_asks_for_the_full_page() {
    assert!(wants_full_page(None));
    assert!(wants_full_page(Some("navigate")));
    assert!(wants_full_page(Some(" Navigate ")));
    for mode in ["no-cors", "cors", "same-origin", "websocket", "nested-navigate", ""] {
        assert!(!wants_full_page(Some(mode)), "{mode:?}");
    }
}

/// Round 2 (review P3) + F-122: local replies carry the full CSP (incl. frame-ancestors) and no-store.
#[test]
fn both_answers_carry_frame_ancestors_and_no_store() {
    let relayed = relayed_headers();
    assert!(
        relayed.contains(&("content-security-policy", "frame-ancestors 'none'"))
            && relayed.contains(&("cache-control", "no-store")),
        "{relayed:?}"
    );
    let (status, blocked) = local_response(LocalPage::Blocked, None);
    assert_eq!(status, 403);
    let blocked_csp = blocked
        .iter()
        .find(|(k, _)| k == "content-security-policy")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(blocked_csp.contains("frame-ancestors 'none'"), "{blocked_csp}");
    assert!(blocked_csp.contains("default-src 'none'"), "{blocked_csp}");
    assert!(blocked_csp.contains("sandbox allow-forms"), "{blocked_csp}");
    assert!(
        blocked.iter().any(|(k, v)| k == "cache-control" && v == "no-store"),
        "{blocked:?}"
    );
    let (status, unavailable) = local_response(LocalPage::Unavailable, None);
    assert_eq!(status, 503);
    let unavailable_csp = unavailable
        .iter()
        .find(|(k, _)| k == "content-security-policy")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(
        unavailable_csp.contains("frame-ancestors 'none'"),
        "{unavailable_csp}"
    );
    assert!(
        unavailable
            .iter()
            .any(|(k, v)| k == "cache-control" && v == "no-store"),
        "{unavailable:?}"
    );
    assert!(
        unavailable
            .iter()
            .any(|(k, v)| k == "retry-after" && v == "5")
            && unavailable
                .iter()
                .any(|(k, v)| k == "x-swg-degraded" && v == "1"),
        "{unavailable:?}"
    );
    assert!(relayed.contains(&("content-type", "text/html; charset=utf-8")));
    for headers in [&blocked, &unavailable] {
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "content-type" && v == "text/html; charset=utf-8"),
            "{headers:?}"
        );
    }
}
