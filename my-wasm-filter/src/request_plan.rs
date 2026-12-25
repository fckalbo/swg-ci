//! The order of checks on a plain (non-CONNECT) request, before any sidecar call (F-005, F-009,
//! W2-A review P3-4). Pure, so host-side tests run it; the HTTP context gathers the facts and carries
//! the decision out.
//!
//! 0. W11-S05 round 2 (CTO ruling W11 S5, F2): an authority the edge cannot parse (control character, empty
//!    userinfo or host around `@`, bad port, bad bracketed IPv6) is refused (the port-refusal path). An
//!    authority with userinfo is never decided here: no exception, no L1 allow or local block, no L2, no
//!    static shortcut; it is held for the sidecar, which decides on the host after the last `@`.
//! 1. The appeal POST on the appeal vhost and the lab benchmark hosts: passed, as before. The bump's CRL
//!    GET/HEAD on the data address (W5F-REV): passed, Envoy routes it to the bump's fixed cluster.
//! 2. A port outside the bundle's list (80, 443 and the admin's ports): 403 `port_not_allowed`, for
//!    plain HTTP (Envoy's forward proxy connects to the `:authority` port whether the request came in
//!    absolute form or with a `Host` header) and for every upgrade. Inside an inspected tunnel the
//!    CONNECT rule already decided the port.
//! 3. The L1 lists: a blocked host is blocked whatever its path or `Upgrade` header.
//!    W11-S05: a scoped host (a person or group rule, `scoped_hosts.rs`), or any host while the scoped set is
//!    unreadable, stops here: no L1 allow, no L1 local block (round 2, F1: a group allow may lift an
//!    everyone block), no L2, no static shortcut; it is held for the sidecar (step 6).
//! 4. The L2 verdict cache.
//! 5. A GET/HEAD static asset on a DNS name no list blocks or might block: policy-only classify, held.
//! 6. Everything else, WebSocket upgrades and uploads of any size included: the request is held on
//!    its headers until the sidecar answers (a bypass is not a verdict).

use crate::policy_snapshot::{
    appeal_path_bypass, honour_cached_verdict, host_matches_saas_rbi, inspection_crl_bypass, is_bump_host,
    normalize_host, L1HitKind, LocalVerdict, PolicySnapshot,
};
use crate::scoped_hosts::ScopedMatch;
use proxy_wasm::types::Action;

/// Ports every plain request may use until (and whatever) the bundle says: the scheme defaults.
pub const DEFAULT_HTTP_PORTS: [u16; 2] = [80, 443];
/// The refusal reason for a port outside the list (response header `x-swg-refused`).
pub const PORT_NOT_ALLOWED: &str = "port_not_allowed";
/// The same page as F-084's CONNECT refusal (`connect_policy.refusal_html("port not allowed")`).
pub const PORT_REFUSED_HTML: &[u8] = b"<h1>Blocked by Amastan</h1><p>The proxy refused this connection: port not \
allowed.</p><p>Contact your administrator if you need it.</p>";
/// POST/PUT/PATCH bodies from this size take the metadata-only classify path (`/classify/fast`).
pub const UPLOAD_THRESHOLD: u64 = 65_536;

const STATIC_EXTENSIONS: [&str; 18] = [
    ".css", ".js", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".webm", ".ogg", ".pdf", ".txt", ".map",
];

/// What the filter does with a plain request (B2 maps these to the Activity log's `decided_by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Appeal POST on the appeal vhost, lab benchmark, the bump's CRL GET on the data address: not inspected.
    Exception,
    /// The authority's port is not in the list: refused before classification.
    RefusePort,
    /// L1 block with enforce off: the local block page.
    L1Block,
    /// L1 allow with enforce on (not a SaaS RBI host): passed, the DLP stream tap armed.
    L1Allow,
    /// A cached sidecar block.
    L2Block,
    /// A cached sidecar allow (enforce on, not a SaaS RBI host).
    L2Allow,
    /// Ask the sidecar and hold the request until it answers. `large_upload`: metadata-only path;
    /// `static_policy`: `/classify/fast` without the ML (review P2-2).
    Classify { large_upload: bool, static_policy: bool },
}

#[cfg(test)]
impl Decision {
    /// True when the request waits on its headers for the sidecar's verdict (lib.rs: `classify_and_hold`).
    pub fn holds_request(self) -> bool {
        matches!(self, Decision::Classify { .. })
    }
}

pub struct PlainRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub authority: &'a str,
    pub scheme: Option<&'a str>,
    /// Any `Upgrade` header (a WebSocket handshake or another protocol).
    pub upgrade: bool,
    pub content_length: Option<&'a str>,
    pub chunked: bool,
}

pub struct EdgePolicy<'a> {
    pub snapshot: &'a PolicySnapshot,
    pub http_ports: &'a [u16],
    pub enforce: bool,
    pub appeal_bypass_host: &'a str,
    /// The appliance data IPv4 (`SWG_DATA_IP`, plugin config): the inspection CRL GET (W5F-REV). Empty: none.
    pub appeal_tls_connect_ip: &'a str,
    pub saas_rbi_hosts: &'a str,
    /// Proxy-Wasm host clock (unix ms) for timed ``allow_expires`` (W4-H).
    pub now_ms: u64,
}

pub struct Plan {
    pub decision: Decision,
    /// The L1 lookup, when one ran (metrics, shadow compare, logs).
    pub l1: Option<(LocalVerdict, L1HitKind)>,
    /// W11-S05: the scoped lookup (`NotScoped` for exceptions and refused ports, which never reach the
    /// sidecar or the cache). Carried out so the answer stays out of L2 and the failure path can fall back.
    pub scoped: ScopedMatch,
    /// W11-S05 round 2: never decided at the edge and never cached: the request reads and writes no L2 key (an
    /// authority with userinfo, F2; a TLS server name that differs from the authority, `plan_sni_mismatch`).
    pub uncached: bool,
}

/// W11-S05 round 2 (CTO ruling W11 S5, F2): what the edge may do with a request's authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityShape {
    /// `host`, `host:port`, `[v6]`, `[v6]:port`: planned as before.
    Plain,
    /// `userinfo@host[:port]`: never decided at the edge; the sidecar decides on the host after the last `@`.
    Userinfo,
    /// Refused at the edge with the port-refusal path; never reaches the sidecar, a cache or an upstream.
    Unparseable,
}

/// The authority after the last `@` (the true host and port). Userinfo never reaches a URL, a key or a log.
pub fn authority_without_userinfo(authority: &str) -> &str {
    authority.rsplit_once('@').map_or(authority, |(_, host)| host)
}

/// W11 (grok P3 on W11-S05): why the edge cannot parse an authority. A closed set: the log line for an unparseable
/// authority says its byte length and one of these, never its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityError {
    /// A control character anywhere (CR, LF, NUL, ...).
    ControlChar,
    /// `@host`: an `@` with nothing before it.
    EmptyUserinfo,
    /// `user@` or `user@:port`: nothing after the last `@`, or no host before the port.
    EmptyHost,
    /// A `%` in the host (an authority is never percent-decoded).
    Percent,
    /// A bracketed host that is not an IPv6 address, an unclosed `[`, or anything but `:port` after `]`.
    BadIpv6,
    /// A port that is not 1..=65535 digits.
    BadPort,
    /// A byte that is not UTF-8 (W11 round 2: the filter reads the header as bytes; such a byte reaches the gate
    /// as U+FFFD, which no host name contains).
    BadUtf8,
}

impl AuthorityError {
    #[cfg(test)]
    pub const ALL: [AuthorityError; 7] = [
        AuthorityError::ControlChar,
        AuthorityError::EmptyUserinfo,
        AuthorityError::EmptyHost,
        AuthorityError::Percent,
        AuthorityError::BadIpv6,
        AuthorityError::BadPort,
        AuthorityError::BadUtf8,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AuthorityError::ControlChar => "control_char",
            AuthorityError::EmptyUserinfo => "empty_userinfo",
            AuthorityError::EmptyHost => "empty_host",
            AuthorityError::Percent => "percent",
            AuthorityError::BadIpv6 => "bad_ipv6",
            AuthorityError::BadPort => "bad_port",
            AuthorityError::BadUtf8 => "bad_utf8",
        }
    }
}

/// The shape of an authority: a control character, a byte that is not UTF-8 (U+FFFD), an empty userinfo or host
/// around the last `@`, a `%` in the host (an authority is never percent-decoded), a port that is not 1..=65535
/// digits, or a bracketed host that is not an IPv6 address is `Unparseable`. Surrounding
/// whitespace is trimmed first, as `authority_port` and `normalize_host` do.
pub fn authority_shape(authority: &str) -> AuthorityShape {
    authority_check(authority).unwrap_or(AuthorityShape::Unparseable)
}

/// `authority_shape` with the reason an authority is unparseable (`Ok` is never `Unparseable`).
pub fn authority_check(authority: &str) -> Result<AuthorityShape, AuthorityError> {
    if authority.chars().any(char::is_control) {
        return Err(AuthorityError::ControlChar);
    }
    if authority.contains(char::REPLACEMENT_CHARACTER) {
        return Err(AuthorityError::BadUtf8);
    }
    let authority = authority.trim();
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    if userinfo.is_some_and(|u| u.is_empty()) {
        return Err(AuthorityError::EmptyUserinfo);
    }
    if userinfo.is_some() && hostport.is_empty() {
        return Err(AuthorityError::EmptyHost);
    }
    // Never percent-decoded: a `%` in the host (`x%3Ay%40evil.example`) is not a name the edge can decide on.
    if hostport.contains('%') {
        return Err(AuthorityError::Percent);
    }
    let port = if let Some(rest) = hostport.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(AuthorityError::BadIpv6);
        };
        if inside.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(AuthorityError::BadIpv6);
        }
        match after {
            "" => None,
            _ => match after.strip_prefix(':') {
                Some(p) => Some(p),
                None => return Err(AuthorityError::BadIpv6),
            },
        }
    } else {
        match hostport.split_once(':') {
            None => None,
            Some((host, p)) => {
                if host.is_empty() && userinfo.is_some() {
                    return Err(AuthorityError::EmptyHost);
                }
                Some(p)
            }
        }
    };
    if let Some(p) = port {
        let valid = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0);
        if !valid {
            return Err(AuthorityError::BadPort);
        }
    }
    if userinfo.is_some() {
        Ok(AuthorityShape::Userinfo)
    } else {
        Ok(AuthorityShape::Plain)
    }
}

/// W11 round 2 (FINDING W11-EDGE-AUTHORITY-LEAK, CTO ruling W11 HEADS): the host an edge record or a sidecar body
/// carries for an authority the edge cannot parse, never any part of its bytes. A reserved name (RFC 6761
/// `.invalid`) the `/audit/edge-decisions` ingest takes. Contract: `tests/contracts/edge_unparseable_authority.json`.
pub const UNPARSEABLE_AUTHORITY_HOST: &str = "unparseable-authority.invalid";
/// The record's `response_flags` key for the parse-error class: `unparseable_authority=percent`.
pub const UNPARSEABLE_AUTHORITY_FLAG: &str = "unparseable_authority";

/// W11 round 2: the authority a sidecar body's URL carries: without its userinfo, or the placeholder when the edge
/// cannot parse it.
pub fn body_authority(authority: &str) -> &str {
    match authority_check(authority) {
        Ok(_) => authority_without_userinfo(authority),
        Err(_) => UNPARSEABLE_AUTHORITY_HOST,
    }
}

/// W11 (grok P3): the log text for an authority the edge cannot parse: its byte length and the parse-error class.
pub fn unparseable_authority_text(authority: &str, err: AuthorityError) -> String {
    format!("len={} class={}", authority.len(), err.label())
}

/// W11: what a log line prints for an authority: the normalised host (after the last `@`), or, when the edge
/// cannot parse it, `unparseable(len=N class=C)`. Never the raw value.
pub fn log_host(authority: &str) -> String {
    match authority_check(authority) {
        Ok(_) => normalize_host(authority),
        Err(e) => format!("unparseable({})", unparseable_authority_text(authority, e)),
    }
}

/// W11: what a log line prints for a URL: `log_host` of its authority (no scheme, path, query or fragment).
pub fn log_url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    log_host(&rest[..end])
}

/// The decision for a plain request; `l2` reads the verdict cache and runs only when L1 did not decide.
pub fn plan_plain_request(
    req: &PlainRequest,
    edge: &EdgePolicy,
    l2: impl FnOnce() -> Option<LocalVerdict>,
    l2_static: impl FnOnce() -> Option<LocalVerdict>,
) -> Plan {
    let plan = |decision, l1| Plan {
        decision,
        l1,
        scoped: ScopedMatch::NotScoped,
        uncached: false,
    };
    let shape = authority_shape(req.authority);
    if shape == AuthorityShape::Unparseable {
        return plan(Decision::RefusePort, None);
    }
    let userinfo = shape == AuthorityShape::Userinfo;
    if !userinfo && appeal_path_bypass(req.method, req.path, req.authority, edge.appeal_bypass_host) {
        return plan(Decision::Exception, None);
    }
    if !userinfo && inspection_crl_bypass(req.method, req.path, req.authority, edge.appeal_tls_connect_ip) {
        return plan(Decision::Exception, None);
    }
    if !port_allowed(authority_port(req.authority, req.scheme), edge.http_ports) {
        return plan(Decision::RefusePort, None);
    }
    if !userinfo && lab_benchmark_exception(req) {
        return plan(Decision::Exception, None);
    }
    let domain = normalize_host(req.authority);
    let saas_rbi = host_matches_saas_rbi(&domain, edge.saas_rbi_hosts);
    let l1 = edge
        .snapshot
        .is_loaded()
        .then(|| edge.snapshot.lookup_l1_at(&domain, edge.now_ms));
    let scoped = edge.snapshot.scoped_match(&domain);
    let large_upload = is_large_upload(req.method, req.content_length, req.chunked);
    // Round 2 (F2): userinfo is never decided here. The L1 lookup above (on the true host) stays on the plan so a
    // sidecar failure on an L1-blocked host still blocks.
    if userinfo {
        return Plan {
            decision: Decision::Classify {
                large_upload,
                static_policy: false,
            },
            l1,
            scoped,
            uncached: true,
        };
    }
    if let Some((verdict, _)) = l1 {
        // Enforce on, a block goes to the sidecar for its block page with the appeal (FA-063). Round 2 (F1): a
        // scoped host's block goes to the sidecar whatever `enforce` is (a group allow may lift it).
        if verdict == LocalVerdict::Block && !edge.enforce && !scoped.asks_sidecar() {
            return plan(Decision::L1Block, l1);
        }
        if verdict == LocalVerdict::Allow && edge.enforce && !saas_rbi && !scoped.asks_sidecar() {
            return plan(Decision::L1Allow, l1);
        }
    }
    // W11-S05: the sidecar knows the person; the edge never answers a scoped host from L2 or a static shortcut.
    if scoped.asks_sidecar() {
        return Plan {
            decision: Decision::Classify {
                large_upload,
                static_policy: false,
            },
            l1,
            scoped,
            uncached: false,
        };
    }
    // W4-H: an L2 Allow produced under a timed allow must not outlive allow_expires (re-evaluate).
    match l2().and_then(|v| honour_cached_verdict(v, &domain, &edge.snapshot.allow_expires, edge.now_ms)) {
        Some(LocalVerdict::Block) => return plan(Decision::L2Block, l1),
        Some(LocalVerdict::Allow) if edge.enforce && !saas_rbi => return plan(Decision::L2Allow, l1),
        _ => {}
    }
    // F-119: static-looking paths never skip the AI on an unknown host. A cached host allow
    // (L2 above) keeps the repeat-visit speed win; a prior static-policy cache hit still applies.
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
    plan(
        Decision::Classify {
            large_upload,
            static_policy: false,
        },
        l1,
    )
}

/// W11-S05 round 2 (CTO addition 3): a request whose TLS server name (SNI, `connection.requested_server_name`)
/// differs from its authority, enforce on. The upstream connection uses the authority: the forward-proxy
/// clusters resolve the request's host and `dynamic_forward_proxy_https_cluster` sets `auto_sni` and
/// `auto_san_validation` from it (config/envoy-standard.yaml.tmpl). So the decision is the sidecar's on the
/// authority, never an L1 allow and never cached; if either name is on the L1 block list, it is blocked here.
/// Unparseable authorities and refused ports keep their refusal.
pub fn plan_sni_mismatch(req: &PlainRequest, edge: &EdgePolicy, sni: &str) -> Plan {
    let plan = |decision, l1, scoped, uncached| Plan {
        decision,
        l1,
        scoped,
        uncached,
    };
    if authority_shape(req.authority) == AuthorityShape::Unparseable
        || !port_allowed(authority_port(req.authority, req.scheme), edge.http_ports)
    {
        return plan(Decision::RefusePort, None, ScopedMatch::NotScoped, false);
    }
    let domain = normalize_host(req.authority);
    let lookup = |host: &str| {
        (edge.snapshot.is_loaded() && !host.is_empty()).then(|| edge.snapshot.lookup_l1_at(host, edge.now_ms))
    };
    let l1 = lookup(&domain);
    let sni_l1 = lookup(&normalize_host(sni));
    let scoped = edge.snapshot.scoped_match(&domain);
    for hit in [l1, sni_l1] {
        if hit.is_some_and(|(v, _)| v == LocalVerdict::Block) {
            return plan(Decision::L1Block, hit, scoped, true);
        }
    }
    plan(
        Decision::Classify {
            large_upload: is_large_upload(req.method, req.content_length, req.chunked),
            static_policy: false,
        },
        l1,
        scoped,
        true,
    )
}

/// `/lab/benchmark` on `sidecar-a..d` after the port rule (review P4-3).
fn lab_benchmark_exception(req: &PlainRequest) -> bool {
    let path_only = req.path.split('?').next().unwrap_or("");
    path_only.starts_with("/lab/benchmark")
        && matches!(normalize_host(req.authority).as_str(), "sidecar-a" | "sidecar-b" | "sidecar-c" | "sidecar-d")
}

/// Cut at `;`, `?` and `#`, percent-decode once, lowercase (F-119).
pub fn normalize_static_path(path: &str) -> String {
    let cut = path.split(['?', '#', ';']).next().unwrap_or("");
    percent_decode_once(cut).to_ascii_lowercase()
}

fn percent_decode_once(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn static_asset(method: &str, path: &str) -> bool {
    let m = method.to_ascii_uppercase();
    if m != "GET" && m != "HEAD" {
        return false;
    }
    let path_only = normalize_static_path(path);
    STATIC_EXTENSIONS.iter().any(|ext| path_only.ends_with(ext))
}

/// The static bypass needs a loaded snapshot that does not block (or might block, bloom) this host, and
/// a plain DNS name: IP literals and numeric forms go to the sidecar (connect_policy's IP rule); a
/// trailing dot misses the L1 lists today, so it is classified too.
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

/// W11-S05 (T-W-06): may a CONNECT read its L2 entry? Not with inspection on (the sidecar decides per
/// tunnel), not without a key (unparseable port), never for a scoped host or with the scoped set unreadable.
pub fn connect_reads_l2(tls_inspect: bool, l2_key_empty: bool, scoped: ScopedMatch) -> bool {
    !tls_inspect && !l2_key_empty && !scoped.asks_sidecar()
}

/// W11-S05 round 2 (F1, F2): a CONNECT to a host on the L1 block list is answered at the edge only when its
/// authority is plain and the host is not scoped (nor the scoped set unreadable); otherwise the sidecar decides
/// (a group allow may lift an everyone block) and a sidecar failure still blocks (`FailureVerdict::L1Block`).
pub fn connect_l1_block_is_local(shape: AuthorityShape, scoped: ScopedMatch) -> bool {
    shape == AuthorityShape::Plain && !scoped.asks_sidecar()
}

/// The port of a CONNECT's L2 key. None: no L2 read or write (a userinfo or unparseable authority, F2; an
/// unparseable port).
pub fn connect_l2_port(authority: &str) -> Option<u16> {
    match authority_shape(authority) {
        AuthorityShape::Plain => connect_port(authority),
        AuthorityShape::Userinfo | AuthorityShape::Unparseable => None,
    }
}

/// The L2 key a plain request's sidecar answer is written under (empty: none). An uncached plan (userinfo, F2;
/// an SNI mismatch) writes nothing; a static-policy classify writes the static key.
pub fn plain_l2_write_key(plan: &Plan, l2_key: String, l2_static_key: String) -> String {
    if plan.uncached {
        return String::new();
    }
    match plan.decision {
        Decision::Classify {
            static_policy: true,
            ..
        } => l2_static_key,
        _ => l2_key,
    }
}

/// POST/PUT/PATCH with a chunked or large body.
pub fn is_large_upload(method: &str, content_length: Option<&str>, chunked: bool) -> bool {
    let m = method.to_ascii_uppercase();
    if m != "POST" && m != "PUT" && m != "PATCH" {
        return false;
    }
    if chunked {
        return true;
    }
    content_length
        .and_then(|cl| cl.trim().parse::<u64>().ok())
        .is_some_and(|n| n >= UPLOAD_THRESHOLD)
}

/// Defensive only while a header pause is in flight (Envoy 1.30 stops the body with the headers); a body
/// callback `Continue` would buffer the body on a host that did not hold headers.
pub fn body_action(verdict_pending: bool) -> Action {
    if verdict_pending {
        Action::Pause
    } else {
        Action::Continue
    }
}

/// At most this many integers per ``http_ports`` / ``connect_ports`` array in a bundle answer (Wasm-side bound).
pub const MAX_BUNDLE_PORT_LIST_ENTRIES: usize = 64;

/// CONNECT bundle ports (443 plus admin extras, no implicit 80).
pub fn parse_connect_ports(v: &serde_json::Value) -> Option<Vec<u16>> {
    let list = v.as_array()?;
    if list.len() > MAX_BUNDLE_PORT_LIST_ENTRIES {
        return None;
    }
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let n = item.as_u64().filter(|n| (1..=65_535).contains(n))?;
        out.push(n as u16);
    }
    if out.is_empty() {
        return None;
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

pub const DEFAULT_CONNECT_PORTS: [u16; 1] = [443];

/// L2 cache method suffix for a static policy-only classify (never shared with full `/classify` allows).
pub fn l2_static_method(method: &str) -> String {
    format!("{}~STATIC", method.trim().to_ascii_uppercase())
}

fn default_port(scheme: Option<&str>) -> u16 {
    if scheme.is_some_and(|s| s.eq_ignore_ascii_case("https")) {
        443
    } else {
        80
    }
}

/// The authority's port, or the scheme default. None: unparseable or zero (refused).
pub fn authority_port(authority: &str, scheme: Option<&str>) -> Option<u16> {
    let a = authority.trim();
    // Userinfo is not part of the host (`user@host:port`); the port follows the last `@`.
    let a = a.rsplit_once('@').map_or(a, |(_, host)| host);
    let port = if let Some(rest) = a.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        if after.is_empty() {
            return Some(default_port(scheme));
        }
        after.strip_prefix(':')?
    } else {
        match a.split_once(':') {
            None => return Some(default_port(scheme)),
            Some((_, p)) => p,
        }
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok().filter(|p| *p != 0)
}

/// The port of a CONNECT authority (443 when absent, as the sidecar reads it). None: unparseable.
pub fn connect_port(authority: &str) -> Option<u16> {
    authority_port(authority, Some("https"))
}

/// The port that goes into a plain request's L2 key: none for the scheme default.
pub fn l2_key_port(authority: &str, scheme: Option<&str>) -> Option<u16> {
    authority_port(authority, scheme).filter(|p| *p != default_port(scheme))
}

pub fn port_allowed(port: Option<u16>, list: &[u16]) -> bool {
    port.is_some_and(|p| list.contains(&p))
}

fn with_defaults(mut ports: Vec<u16>) -> Vec<u16> {
    ports.extend(DEFAULT_HTTP_PORTS);
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// The bundle's `http_ports`: integers 1-65535. Anything else is ignored whole (the filter keeps its
/// list). 80 and 443 are always in the result.
pub fn parse_http_ports(v: &serde_json::Value) -> Option<Vec<u16>> {
    let list = v.as_array()?;
    if list.len() > MAX_BUNDLE_PORT_LIST_ENTRIES {
        return None;
    }
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let n = item.as_u64().filter(|n| (1..=65_535).contains(n))?;
        out.push(n as u16);
    }
    Some(with_defaults(out))
}

/// The list as kept in Envoy shared data, so a new root context (a reconfigured plugin) starts with it.
pub fn ports_to_shared(ports: &[u16]) -> String {
    ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
}

pub fn ports_from_shared(text: &str) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        out.push(part.trim().parse::<u16>().ok().filter(|p| *p != 0)?);
    }
    Some(with_defaults(out))
}

/// Parsed CONNECT port list in shared data (no implicit 80/443, review P4-1).
pub fn connect_ports_from_shared(text: &str) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        out.push(part.trim().parse::<u16>().ok().filter(|p| *p != 0)?);
    }
    if out.is_empty() {
        return None;
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}
