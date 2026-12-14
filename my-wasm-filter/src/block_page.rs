//! W2-PF4 (F-015 on a real box): the page a blocked browser gets when this filter decides the block
//! itself (its block list with enforce off, a cached sidecar block, a host/SNI mismatch).
//!
//! The filter holds the request and asks the sidecar for this request's page (`POST /block-page`):
//! the browser's language, the reason, the filter's record id as the reference, and an appeal form
//! with a token minted for this view. The verdict may be cached; the page never is (F-010).
//!
//! When the sidecar cannot give one (down, slow, an error), or for a CONNECT a browser never shows,
//! the filter answers with a small HTML page in the browser's language from the texts the sidecar
//! wrote into the plugin config (`block_texts`). That page has no form, so it never mentions an appeal.
//!
//! The language choice is the sidecar's (`sidecar/app/block_page_i18n/accept_language.py`); both are
//! pinned by `sidecar/tests/fixtures/accept_language_vectors.json`.

use serde::{Deserialize, Serialize};

/// The sidecar route that builds the page for a request this filter blocked itself.
pub const BLOCK_PAGE_PATH: &str = "/block-page";
/// The page call is short: past it, the local page (the request is blocked either way).
pub const BLOCK_PAGE_TIMEOUT_MS: u64 = 2_000;
/// Reasons the filter sends with a block it decided (`sidecar/app/block_page_i18n/decided_by.py`).
pub const PAGE_REASON_BLOCK_LIST: &str = "block_list";
pub const PAGE_REASON_CACHED: &str = "l2_cache";
pub const PAGE_REASON_DEFAULT: &str = "default_block";

pub const MAX_ACCEPT_LANGUAGE: usize = 256;
const MAX_TEXT_CHARS: usize = 400;
const MAX_REASON: usize = 64;
const MAX_CONFIG_ENTRIES: usize = 16;

/// Primary subtag -> console locale (the eight of `LOCALE_CODES`), English first.
const LOCALES: [(&str, &str); 8] = [
    ("en", "en-US"),
    ("ar", "ar-SA"),
    ("fr", "fr-FR"),
    ("de", "de-DE"),
    ("es", "es-ES"),
    ("pt", "pt-BR"),
    ("ja", "ja-JP"),
    ("zh", "zh-Hans"),
];

#[derive(Serialize)]
pub struct BlockPageRequest<'a> {
    pub url: &'a str,
    pub method: &'a str,
    pub jwt_token: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub client_ip: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub accept_language: &'a str,
    pub decided_by: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub record_id: &'a str,
}

#[derive(Deserialize)]
struct BlockPageResponse {
    #[serde(default)]
    block_html: Option<String>,
}

/// Only a navigation gets the full page from the sidecar (review P2). Images, scripts and ads of a page on a
/// cached-blocked host never show their answer: they get the local page, no sidecar call, no token, and do not
/// use up the per-address budget of `/block-page`. No `Sec-Fetch-Mode` (curl, a script, an old browser): the
/// full page, as before.
pub fn wants_full_page(sec_fetch_mode: Option<&str>) -> bool {
    match sec_fetch_mode {
        None => true,
        Some(mode) => mode.trim().eq_ignore_ascii_case("navigate"),
    }
}

/// Headers of a page relayed from the sidecar: never cached; `frame-ancestors` as a header (browsers ignore it
/// in the page's `<meta>` CSP).
pub fn relayed_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("content-type", "text/html; charset=utf-8"),
        ("cache-control", "no-store"),
        ("content-security-policy", "frame-ancestors 'none'"),
    ]
}

/// F-122: CSP for filter-made HTML (same shape as the W2-P meta tag, plus `sandbox allow-forms`).
pub fn local_html_csp(appeal_base: Option<&str>) -> String {
    let form_action = match appeal_base.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => {
            let action = format!("{}/appeal", base.trim_end_matches('/'));
            format!("'self' {action}")
        }
        None => "'none'".to_string(),
    };
    format!(
        "default-src 'none'; style-src 'none'; script-src 'none'; form-action {form_action}; \
base-uri 'none'; frame-ancestors 'none'; sandbox allow-forms"
    )
}

/// Status and headers of the filter's own page: 403 for a block, 503 (retry in 5 s) when the check could not
/// run. Owned strings so the CSP can name the appeal base (F-122).
pub fn local_response(
    kind: LocalPage,
    appeal_base: Option<&str>,
) -> (u32, Vec<(String, String)>) {
    let mut headers = vec![
        ("content-type".into(), "text/html; charset=utf-8".into()),
        ("cache-control".into(), "no-store".into()),
        ("content-security-policy".into(), local_html_csp(appeal_base)),
    ];
    match kind {
        LocalPage::Blocked => (403, headers),
        LocalPage::Unavailable => {
            headers.push(("retry-after".into(), "5".into()));
            headers.push(("x-swg-degraded".into(), "1".into()));
            (503, headers)
        }
    }
}

/// The sidecar's page, when it answered 200 with one.
pub fn page_from_response(status: &str, body: &[u8]) -> Option<String> {
    if status != "200" {
        return None;
    }
    let resp: BlockPageResponse = serde_json::from_slice(body).ok()?;
    let page = resp.block_html?;
    let page = page.trim();
    (!page.is_empty()).then(|| page.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalPage {
    /// A policy block (403).
    Blocked,
    /// The check could not run, fail closed (503).
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct Text {
    pub locale: String,
    pub lang: String,
    pub dir: String,
    pub title: String,
    pub blocked: String,
    pub contact: String,
    pub unavailable_title: String,
    pub unavailable: String,
}

impl Text {
    fn english() -> Self {
        Self {
            locale: "en-US".into(),
            lang: "en".into(),
            dir: "ltr".into(),
            title: "Access blocked".into(),
            blocked: "This site is blocked by your organisation's security policy.".into(),
            contact: "Questions? Contact your IT team.".into(),
            unavailable_title: "Security check unavailable".into(),
            unavailable: "This site could not be checked, so access is blocked for now. Try again in a moment."
                .into(),
        }
    }

    fn from_value(v: &serde_json::Value) -> Option<Self> {
        let field = |k: &str| -> Option<String> {
            let s = v.get(k)?.as_str()?.trim();
            (!s.is_empty() && s.chars().count() <= MAX_TEXT_CHARS).then(|| s.to_string())
        };
        let locale = field("locale")?;
        if !LOCALES.iter().any(|(_, code)| *code == locale) {
            return None;
        }
        let lang = field("lang")?;
        let dir = field("dir")?;
        if !valid_lang_tag(&lang) || (dir != "ltr" && dir != "rtl") {
            return None;
        }
        Some(Self {
            locale,
            lang,
            dir,
            title: field("title")?,
            blocked: field("blocked")?,
            contact: field("contact")?,
            unavailable_title: field("unavailable_title")?,
            unavailable: field("unavailable")?,
        })
    }
}

/// `ab`, `abc`, then `-` and 2 to 8 letters or digits per subtag.
fn valid_lang_tag(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let first = parts.next().unwrap_or("");
    (2..=3).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_alphabetic())
        && parts.all(|p| (2..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The texts for the filter's own page: English always, the others from the plugin config.
#[derive(Debug, Clone)]
pub struct BlockTexts {
    entries: Vec<Text>,
}

impl BlockTexts {
    pub fn builtin() -> Self {
        Self {
            entries: vec![Text::english()],
        }
    }

    /// `block_texts` from the plugin config; an entry that does not validate is left out (English stays).
    pub fn from_config(v: Option<&serde_json::Value>) -> Self {
        let mut out = Self::builtin();
        let Some(list) = v.and_then(|v| v.as_array()) else {
            return out;
        };
        for item in list.iter().take(MAX_CONFIG_ENTRIES) {
            if let Some(t) = Text::from_value(item) {
                match out.entries.iter_mut().find(|e| e.locale == t.locale) {
                    Some(slot) => *slot = t,
                    None => out.entries.push(t),
                }
            }
        }
        out
    }

    /// The texts for this `Accept-Language` (English when that locale has none).
    pub fn pick(&self, accept_language: &str) -> &Text {
        let code = pick_locale(accept_language);
        self.entries
            .iter()
            .find(|t| t.locale == code)
            .unwrap_or(&self.entries[0])
    }
}

/// Printable ASCII only, trimmed, at most 256 characters (what is sent to the sidecar and parsed here).
pub fn clean_accept_language(raw: &str) -> String {
    let kept: String = raw.chars().filter(|c| (' '..='~').contains(c)).collect();
    kept.trim().chars().take(MAX_ACCEPT_LANGUAGE).collect()
}

/// Thousandths for a well-formed `q` (RFC 9110: `0`-`1`, three decimals at most).
fn parse_q(value: &str) -> Option<u16> {
    let (whole, frac) = value.split_once('.').unwrap_or((value, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits = frac.to_string();
    while digits.len() < 3 {
        digits.push('0');
    }
    let thousandths: u16 = digits.parse().ok()?;
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

fn locale_for_tag(tag: &str) -> Option<&'static str> {
    let t = tag.to_ascii_lowercase();
    if let Some((_, code)) = LOCALES.iter().find(|(_, code)| t == code.to_ascii_lowercase()) {
        return Some(code);
    }
    let primary = t.split('-').next().unwrap_or("");
    LOCALES.iter().find(|(p, _)| *p == primary).map(|(_, code)| *code)
}

/// The console locale for an `Accept-Language` value: highest `q` first, ties in header order;
/// malformed `q`, `q=0` and `*` skipped; `en-US` when nothing matches.
pub fn pick_locale(accept_language: &str) -> &'static str {
    let clean = clean_accept_language(accept_language);
    let mut items: Vec<(u16, usize, &str)> = Vec::new();
    for (index, item) in clean.split(',').enumerate() {
        let mut parts = item.split(';');
        let tag = parts.next().unwrap_or("").trim();
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let mut q = Some(1000u16);
        for param in parts {
            let p = param.trim();
            if p.len() >= 2 && p[..2].eq_ignore_ascii_case("q=") {
                q = parse_q(p[2..].trim());
            }
        }
        match q {
            Some(q) if q > 0 => items.push((q, index, tag)),
            _ => {}
        }
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    items
        .iter()
        .find_map(|(_, _, tag)| locale_for_tag(tag))
        .unwrap_or("en-US")
}

/// A reason worth keeping with a cached block: `[a-z0-9_]`, at most 64 characters.
pub fn clean_decided_by(raw: &str) -> Option<String> {
    let r = raw.trim().to_ascii_lowercase();
    let ok = !r.is_empty()
        && r.len() <= MAX_REASON
        && r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    ok.then_some(r)
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// The filter's own page: valid HTML, one language, no form, no script.
/// F-166: when `appeal_base` is set, link to `{base}/appeal` (absolute), never relative `/appeal`.
pub fn local_page(t: &Text, kind: LocalPage, appeal_base: Option<&str>) -> String {
    let (title, message) = match kind {
        LocalPage::Blocked => (&t.title, &t.blocked),
        LocalPage::Unavailable => (&t.unavailable_title, &t.unavailable),
    };
    let title = escape(title);
    let appeal = match appeal_base.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => {
            let href = escape(&format!("{}/appeal", base.trim_end_matches('/')));
            format!("<p><a href=\"{href}\">Request access</a></p>")
        }
        None => String::new(),
    };
    format!(
        "<!DOCTYPE html><html lang=\"{lang}\" dir=\"{dir}\"><head><meta charset=\"utf-8\"/>\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/><title>{title}</title></head>\
<body><h1>{title}</h1><p>{message}</p><p>{contact}</p>{appeal}</body></html>",
        lang = escape(&t.lang),
        dir = escape(&t.dir),
        message = escape(message),
        contact = escape(&t.contact),
    )
}

/// F-343: CONNECT RBI fail-closed page (Amastan branding only; no Goblin / AI-SWG).
pub fn connect_rbi_fallback_html(launch: &str) -> String {
    let launch = escape(launch);
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"/><title>Isolated session required</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem\">\
<h1>Isolated secure session required</h1>\
<p>This application requires an isolated browser session. Direct CONNECT tunnels are not opened for unmanaged or policy-flagged destinations.</p>\
<p><a href=\"{launch}\">Open isolated session</a></p>\
<p style=\"color:#666;font-size:0.9rem\">Amastan</p>\
</body></html>"
    )
}

/// F-342: when preparing HTML is present, prefer a local reply over a token-bearing redirect.
pub fn rbi_response_prefers_local_html(html: Option<&str>, _redirect: Option<&str>) -> bool {
    html.map(str::trim).is_some_and(|h| !h.is_empty())
}
