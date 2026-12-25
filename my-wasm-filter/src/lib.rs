// FA-065: use random sampling for DLP tap
//! Envoy Proxy-Wasm HTTP filter for AI-driven URL classification.
//!
//! Intercepts downstream HTTP requests: the port list, the local policy snapshot (L1) and the
//! verdict cache (L2) first, then (holding the request) a POST to the sidecar `/classify` cluster.
//! The order of checks on a plain request is in `request_plan.rs`; CONNECT is in `handle_connect`.

mod ai_drill;
mod ai_tag;
mod block_page;
#[cfg(test)]
mod block_page_tests;
#[cfg(test)]
mod bypass_order_tests;
#[cfg(test)]
mod cached_from_tests;
#[cfg(test)]
mod edge_authority_tests;
#[cfg(test)]
mod host_fake;
#[cfg(test)]
mod log_host_tests;
#[cfg(test)]
mod no_client_auth_tests;
#[cfg(test)]
mod nonutf8_tests;
#[cfg(test)]
mod refresh_record_tests;
#[cfg(test)]
mod scoped_tests;
#[cfg(test)]
mod w3_w_tests;
mod edge_decisions;
mod policy_snapshot;
mod request_plan;
mod scoped_hosts;
mod tap_content;
mod verdict_cache;

use ai_drill::{
    drill_decision, parse_drill_key, untagged_drill_decision, DrillDecision, DRILL_MARKER_HEADER,
    DRILL_OK_HEADER, DRILL_REFUSED_BODY, DRILL_REFUSED_VALUE,
};
use ai_tag::{
    ai_app_for_host, bundle_ai_apps, is_amastan_header, parse_ai_apps, upgrade_check, AiApp,
    UpgradeCheck, AI_APP_HEADER, AI_FAIL_HEADER, CLIENT_IP_HEADER, INVALID_UPGRADE_BODY,
};
use block_page::{
    clean_accept_language, connect_rbi_fallback_html, local_page, local_response, page_from_response,
    relayed_headers, rbi_response_prefers_local_html, wants_full_page, BlockPageRequest, BlockTexts,
    LocalPage, BLOCK_PAGE_PATH, BLOCK_PAGE_TIMEOUT_MS, PAGE_REASON_BLOCK_LIST, PAGE_REASON_CACHED,
    PAGE_REASON_DEFAULT,
};
use edge_decisions::{
    decided_by_for, drop_reason_label, drop_reason_metric, have_version_header,
    mint_stream_record_id, path_hash_keyed, record_scheme, HAVE_VERSION_HEADER,
    sanitize_record_fields, should_warn_drop, surviving_connect_record, verdict_for, HOST_DIGEST_HEX_LEN,
    ConnectLocalPath, DecisionBatch, DropReason, EdgeDecisionRecord, PushOutcome, RecordIdGen,
    SurvivingChannel, TransportOutcome, TunnelAuditOutcome, BUNDLE_FETCH_INITIAL_MS,
    BUNDLE_FETCH_STEADY_MS, DECIDED_BY_BLOCK_LIST, DECIDED_BY_DEFAULT_BLOCK, DECIDED_BY_DEGRADED,
    DECIDED_BY_L2, DECIDED_BY_PORT, DECIDED_BY_SIDECAR, DROP_TOTAL_METRIC, EDGE_DECISIONS_PATH,
    EDGE_DECISIONS_QUEUE,
};

#[cfg(target_arch = "wasm32")]
use edge_decisions::BATCH_TICK_MS;
use log::{debug, info, warn};
use policy_snapshot::{
    appeal_tls_connect_bypass, build_classify_url, bundle_body_over_limit, clamp_bundle_fetch_body_size,
    clamp_classify_body_size, classify_verdict_action, classify_verdict_to_local,
    honour_cached_verdict, host_matches_saas_rbi, is_bump_host, is_subdomain_connect_noise,
    l1_hit_kind_metric_label, l2_cache_verdict_for, local_verdict_header, normalize_host,
    parse_license_fault_html, parse_plugin_config, timed_allow_expires_ms, ClassifyVerdictAction,
    L1HitKind, LocalVerdict, PolicySnapshot,
};
use proxy_wasm::hostcalls;
use proxy_wasm::traits::*;
use proxy_wasm::types::MetricType;
use proxy_wasm::types::*;
use request_plan::{
    authority_check, authority_port, body_action, body_authority, connect_port,
    connect_l1_block_is_local, connect_l2_port, connect_ports_from_shared, connect_reads_l2, is_large_upload,
    l2_key_port, l2_static_method, parse_connect_ports, parse_http_ports, plan_plain_request,
    plain_l2_write_key, plan_sni_mismatch, port_allowed, ports_from_shared, ports_to_shared, Decision,
    EdgePolicy, PlainRequest, log_host, log_url_host, unparseable_authority_text, UNPARSEABLE_AUTHORITY_FLAG,
    UNPARSEABLE_AUTHORITY_HOST,
    AuthorityShape, DEFAULT_CONNECT_PORTS, DEFAULT_HTTP_PORTS, MAX_BUNDLE_PORT_LIST_ENTRIES, PORT_NOT_ALLOWED,
    PORT_REFUSED_HTML,
};
use scoped_hosts::{
    bundle_carries_scoped_fields, sidecar_failure_verdict, FailureVerdict, ScopedMatch, ScopedUnreadable,
};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tap_content::{is_high_risk_tap_content_type, streamed_body_without_length};

/// Request header that selects the TLS bump CONNECT route (envoy-standard.yaml.tmpl).
const BUMP_HEADER: &str = "x-amastan-bump";

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;

struct WasmMetrics {
    l1_suffix: u32,
    l1_exact: u32,
    l1_bloom: u32,
    l1_miss: u32,
    l2_shared_hit: u32,
    upload_fast_path: u32,
    upload_body_tap: u32,
    dlp_tap_block_kill: u32,
    fail_open: u32,
    ai_ws_unchecked: u32,
    bundle_version_regressed: u32,
    /// Total + one fixed-name counter per reason (Proxy-Wasm has no label API).
    edge_drop_total: u32,
    edge_drop_buffer_full: u32,
    edge_drop_send_failed: u32,
    edge_drop_queue_error: u32,
    edge_drop_no_token: u32,
    edge_drop_per_client_cap: u32,
    /// Gauge id for ``amastan_policy_applied_version`` (W4-OBS B08). Set only after a
    /// fetched bundle is parsed and swapped in — never on parse failure.
    policy_applied_version: u32,
    /// Test-visible shadow of the gauge (host record_metric is a no-op off wasm32).
    policy_applied_shadow: Cell<u64>,
    /// W11-S05 scoped-set capability and state gauges.
    scoped: ScopedGauges,
    /// W11-S05 round 2 (F5): `swg_wasm_bundle_over_limit`.
    bundle_over_limit: BundleLimitGauge,
}

/// W11-S05 round 2 (F5): `swg_wasm_bundle_over_limit` is 1 from a bundle answer longer than
/// `MAX_BUNDLE_FETCH_BODY` (not read; the last bundle is kept) until a well-formed answer is read; a transport
/// error (no answer, empty body) or a broken body does not change it. Read per gateway by
/// `edge_policy/applied.py` (`bundle_over_limit`).
#[derive(Default)]
struct BundleLimitGauge {
    id: u32,
    shadow: Cell<u64>,
}

impl BundleLimitGauge {
    fn register() -> Self {
        Self {
            id: define_gauge("swg_wasm_bundle_over_limit"),
            shadow: Cell::new(0),
        }
    }

    fn set(&self, over: bool) {
        let value = u64::from(over);
        self.shadow.set(value);
        #[cfg(target_arch = "wasm32")]
        if self.id != 0 {
            let _ = hostcalls::record_metric(self.id, value);
        }
    }

    #[cfg(test)]
    fn for_test(&self) -> u64 {
        self.shadow.get()
    }
}

/// W11-S05: `swg_wasm_scoped_supported` (1: this filter keeps scoped hosts away from L1 allow, L2 and the static
/// shortcuts), `swg_wasm_scoped_rev` (the applied scoped set's revision) and `swg_wasm_scoped_unreadable` (0, or
/// `ScopedUnreadable::code` while the filter fails closed). Read per gateway by `edge_policy/applied.py`.
#[derive(Default)]
struct ScopedGauges {
    supported: u32,
    rev: u32,
    unreadable: u32,
    /// Test-visible shadow of (supported, rev, unreadable) (host record_metric is a no-op off wasm32).
    shadow: Cell<(u64, u64, u64)>,
}

impl ScopedGauges {
    fn register() -> Self {
        Self {
            supported: define_gauge("swg_wasm_scoped_supported"),
            rev: define_gauge("swg_wasm_scoped_rev"),
            unreadable: define_gauge("swg_wasm_scoped_unreadable"),
            shadow: Cell::new((0, 0, 0)),
        }
    }

    fn record(&self, snapshot: &PolicySnapshot) {
        let values = (
            1,
            snapshot.scoped_rev(),
            snapshot.scoped_unreadable().map(ScopedUnreadable::code).unwrap_or(0),
        );
        self.shadow.set(values);
        #[cfg(target_arch = "wasm32")]
        for (id, value) in [(self.supported, values.0), (self.rev, values.1), (self.unreadable, values.2)] {
            if id != 0 {
                let _ = hostcalls::record_metric(id, value);
            }
        }
    }

    #[cfg(test)]
    fn for_test(&self) -> (u64, u64, u64) {
        self.shadow.get()
    }
}

impl WasmMetrics {
    fn register() -> Self {
        Self {
            l1_suffix: define_counter("swg_l1_hit_total_suffix"),
            l1_exact: define_counter("swg_l1_hit_total_exact"),
            l1_bloom: define_counter("swg_l1_hit_total_bloom"),
            l1_miss: define_counter("swg_l1_hit_total_miss"),
            l2_shared_hit: define_counter("swg_wasm_l2_shared_hit_total"),
            upload_fast_path: define_counter("swg_wasm_upload_fast_path_total"),
            upload_body_tap: define_counter("swg_wasm_upload_body_tap_total"),
            dlp_tap_block_kill: define_counter("swg_wasm_dlp_tap_block_kill_total"),
            fail_open: define_counter("swg_wasm_fail_open_total"),
            ai_ws_unchecked: define_counter("swg_ai_ws_unchecked_total"),
            bundle_version_regressed: define_counter("swg_wasm_bundle_version_regressed_total"),
            edge_drop_total: define_counter(DROP_TOTAL_METRIC),
            edge_drop_buffer_full: define_counter(drop_reason_metric(DropReason::BufferFull)),
            edge_drop_send_failed: define_counter(drop_reason_metric(DropReason::SendFailed)),
            edge_drop_queue_error: define_counter(drop_reason_metric(DropReason::QueueError)),
            edge_drop_no_token: define_counter(drop_reason_metric(DropReason::NoToken)),
            edge_drop_per_client_cap: define_counter(drop_reason_metric(DropReason::PerClientCap)),
            policy_applied_version: define_gauge("amastan_policy_applied_version"),
            policy_applied_shadow: Cell::new(0),
            scoped: ScopedGauges::register(),
            bundle_over_limit: BundleLimitGauge::register(),
        }
    }

    fn policy_applied_version_for_test(&self) -> u64 {
        self.policy_applied_shadow.get()
    }

    fn set_policy_applied_version(&self, version: u64) {
        self.policy_applied_shadow.set(version);
        #[cfg(target_arch = "wasm32")]
        if self.policy_applied_version != 0 {
            let _ = hostcalls::record_metric(self.policy_applied_version, version);
        }
    }

    fn record_edge_drop(&self, reason: DropReason) {
        info!(
            "{} reason={}",
            DROP_TOTAL_METRIC,
            drop_reason_label(reason)
        );
        increment_counter(self.edge_drop_total);
        let id = match reason {
            DropReason::BufferFull => self.edge_drop_buffer_full,
            DropReason::SendFailed => self.edge_drop_send_failed,
            DropReason::QueueError => self.edge_drop_queue_error,
            DropReason::NoToken => self.edge_drop_no_token,
            DropReason::PerClientCap => self.edge_drop_per_client_cap,
        };
        increment_counter(id);
    }

    fn record_l1_hit(&self, kind: L1HitKind) {
        let label = l1_hit_kind_metric_label(kind);
        info!("swg_l1_hit_total kind={}", label);
        let metric_id = match kind {
            L1HitKind::Miss | L1HitKind::Override => self.l1_miss,
            L1HitKind::SuffixBlock | L1HitKind::SuffixAllow => self.l1_suffix,
            L1HitKind::BlockExact | L1HitKind::AllowExact => self.l1_exact,
            L1HitKind::BlockBloom | L1HitKind::AllowBloom => self.l1_bloom,
        };
        increment_counter(metric_id);
    }

    fn record_fail_open(&self) {
        info!("swg_wasm_fail_open_total reason=sidecar_degraded");
        increment_counter(self.fail_open);
    }

    fn record_ai_ws_unchecked(&self) {
        increment_counter(self.ai_ws_unchecked);
    }

    fn record_l2_hit(&self) {
        increment_counter(self.l2_shared_hit);
    }

    fn record_upload_fast_path(&self) {
        increment_counter(self.upload_fast_path);
    }

    fn record_bundle_version_regressed(&self) {
        info!("swg_wasm_bundle_version_regressed_total reason=stale_bundle_fetch");
        #[cfg(target_arch = "wasm32")]
        increment_counter(self.bundle_version_regressed);
    }

    fn record_upload_body_tap(&self) {
        increment_counter(self.upload_body_tap);
    }

    fn record_dlp_tap_block_kill(&self) {
        increment_counter(self.dlp_tap_block_kill);
    }
}

/// W11 round 2: a header value as text, or absent when it is not UTF-8.
fn header_text(value: Bytes) -> Option<String> {
    String::from_utf8(value).ok()
}

/// W11 round 2 (FINDING W11-EDGE-AUTHORITY-LEAK, CTO ruling W11 HEADS): the host of an edge record, its keyed
/// digest and its parse-error class. A parseable authority: the normalised host (after the last `@`), as before. One
/// the edge cannot parse: the placeholder and the class, never any part of the bytes: a digest only when keyed as
/// `path_hash` is (with no key, none: an unkeyed digest of a short authority is a dictionary away from its bytes).
fn record_host(authority: &str, path_hash_key: &str) -> (String, Option<String>, Option<&'static str>) {
    match authority_check(authority) {
        Ok(_) => (normalize_host(authority), None, None),
        Err(e) => {
            let (hex, keyed) = path_hash_keyed(authority, Some(path_hash_key));
            let digest = keyed.then(|| hex[..HOST_DIGEST_HEX_LEN].to_string());
            (UNPARSEABLE_AUTHORITY_HOST.to_string(), digest, Some(e.label()))
        }
    }
}

fn define_counter(name: &str) -> u32 {
    hostcalls::define_metric(MetricType::Counter, name).unwrap_or(0)
}

fn define_gauge(name: &str) -> u32 {
    #[cfg(target_arch = "wasm32")]
    {
        hostcalls::define_metric(MetricType::Gauge, name).unwrap_or(0)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = name;
        0
    }
}

fn increment_counter(metric_id: u32) {
    if metric_id != 0 {
        let _ = hostcalls::increment_metric(metric_id, 1);
    }
}

struct Root {
    policy_dir: String,
    shadow: bool,
    enforce: bool,
    fail_open: bool,
    appeal_bypass_host: String,
    /// CONNECT :8443 data-plane IP (SWG_DATA_IP); empty disables the hole (W3-R1 r8).
    appeal_tls_connect_ip: String,
    /// Absolute appeal base from the plugin/bundle (F-166); empty disables the local-page link.
    appeal_base_url: String,
    /// Per-appliance path-hash key from the edge bundle (F-159); empty → unkeyed legacy hash.
    path_hash_key: String,
    classify_jwt: String,
    upload_body_tap: bool,
    upload_verify_kill: bool,
    upload_tap_one_in_n: u32,
    dlp_tap_redis_stream: bool,
    verdict_cache_ttl_ms: u64,
    saas_rbi_hosts: String,
    tls_inspect: bool,
    ai_apps: Rc<Vec<AiApp>>,
    /// Leak drill key, from the static plugin config only (never from the bundle refresh).
    drill_key: Option<[u8; 32]>,
    /// W2-PF4: texts of the filter's own page (`block_texts`, static plugin config only).
    block_texts: Rc<BlockTexts>,
    snapshot: Rc<PolicySnapshot>,
    /// W11-S05 round 2 (F3): the L2 namespace while no bundle is loaded (version 0), drawn in `on_configure`.
    l2_unloaded_ns: Rc<str>,
    /// Ports a plain request (or an upgrade) may use: 80, 443 and the admin's list, from the bundle.
    http_ports: Rc<Vec<u16>>,
    /// CONNECT may use 443 and the admin list only (no implicit 80, review P4-1).
    connect_ports: Rc<Vec<u16>>,
    metrics: Rc<WasmMetrics>,
    bundle_fetch_token: Option<u32>,
    bundle_version: u64,
    bundle_fetch_inflight: bool,
    /// 1 s until the first well-formed bundle answer, then 5 s (tick itself stays 1 s for B2 flush).
    bundle_fetch_period_ms: u64,
    last_bundle_fetch_attempt_ms: u64,
    /// Shared queue id for per-request edge decision records (`EDGE_DECISIONS_QUEUE`).
    edge_queue: u32,
    edge_batch: DecisionBatch,
    edge_flush_token: Option<u32>,
    edge_drop_warn_ms: Option<u64>,
    /// Per-worker `record_id` mint (prefix ‖ counter); shared by all HTTP contexts on this Root.
    record_ids: Rc<RefCell<RecordIdGen>>,
}

/// Staged on a local decision; completed in `on_log` with the stream's final status.
struct PendingEdgeLog {
    client_ip: String,
    client_identity: String,
    method: String,
    host: String,
    port: u16,
    scheme: &'static str,
    path_hash: String,
    path_hash_keyed: bool,
    verdict: String,
    decided_by: String,
    /// For a cached verdict: why it was cached (W2-PF10).
    cached_from: Option<String>,
    record_id: String,
    host_truncated: bool,
    host_digest: Option<String>,
    /// W11 round 2: the parse-error class of an authority the edge cannot parse (the host is the placeholder).
    authority_class: Option<&'static str>,
}

/// Shared-data key for the bundle's port list: a root context created by a plugin reconfiguration
/// starts with the last list instead of 80 and 443 only.
const HTTP_PORTS_SHARED_KEY: &str = "swg:http_ports";
const CONNECT_PORTS_SHARED_KEY: &str = "swg:connect_ports";
/// Shared-data counter that gives each worker its own record_id prefix (W2-PF4).
const RECORD_WORKER_SEQ_KEY: &str = "swg:record_worker_seq";
/// Sent on every classify call: this filter's L2 key carries the port, so the sidecar may mark an
/// uninspected name tunnel cacheable (sidecar/app/connect_policy.py PORT_KEYED_HEADER).
const L2_PORT_KEYED_HEADER: &str = "x-amastan-l2-port";

struct MyFilter {
    context_id: u32,
    pending_call: Option<u32>,
    async_tunnel_audit_call: Option<u32>,
    /// When true, a 2xx tunnel-audit ack clears `pending_edge` so tunnel is the sole survivor.
    connect_edge_yields_to_tunnel: bool,
    async_dlp_tap_call: Option<u32>,
    l2_cache_key: String,
    /// Host (no port) bound to ``l2_cache_key`` for timed-allow expiry on cache write (W4-H).
    l2_cache_domain: String,
    snapshot: Rc<PolicySnapshot>,
    /// W11-S05 round 2 (F3): this configure's L2 namespace while no bundle is loaded.
    l2_unloaded_ns: Rc<str>,
    http_ports: Rc<Vec<u16>>,
    connect_ports: Rc<Vec<u16>>,
    shadow: bool,
    enforce: bool,
    fail_open: bool,
    appeal_bypass_host: String,
    appeal_tls_connect_ip: String,
    appeal_base_url: String,
    path_hash_key: String,
    classify_jwt: String,
    upload_body_tap: bool,
    upload_verify_kill: bool,
    upload_tap_one_in_n: u32,
    dlp_tap_redis_stream: bool,
    verdict_cache_ttl_ms: u64,
    saas_rbi_hosts: String,
    tls_inspect: bool,
    ai_apps: Rc<Vec<AiApp>>,
    drill_key: Option<[u8; 32]>,
    block_texts: Rc<BlockTexts>,
    /// `POST /block-page` in flight for a block this filter decided itself (the request is held).
    block_page_call: Option<u32>,
    upload_content_type: String,
    upload_tap_active: bool,
    upload_tap_sent: bool,
    tap_url: String,
    tap_method: String,
    tap_jwt: String,
    tap_traceparent: String,
    tap_tracestate: String,
    metrics: Rc<WasmMetrics>,
    local_verdict: LocalVerdict,
    pending_connect: Option<ConnectPendingCtx>,
    edge_queue: u32,
    pending_edge: Option<PendingEdgeLog>,
    record_ids: Rc<RefCell<RecordIdGen>>,
    /// Filter-minted once per stream; never from a client header.
    stream_record_id: String,
    /// Trusted cap identity after client `x-amastan-*` strip (F-160); empty when none.
    client_identity: String,
    /// W11-S05: this request's scoped lookup (its answer never enters L2; sidecar failure may fall back).
    scoped: ScopedMatch,
}

#[derive(Serialize)]
struct DlpTapRequest<'a> {
    url: &'a str,
    method: &'a str,
    chunk_b64: &'a str,
    offset: u64,
    eof: bool,
    jwt_token: &'a str,
}

#[derive(Serialize)]
struct ClassifyRequest<'a> {
    url: &'a str,
    ja3_hash: &'a str,
    method: &'a str,
    jwt_token: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    client_ip: &'a str,
    /// W2-PF4: the browser's language, so the sidecar's block page is in it (absent when none).
    #[serde(skip_serializing_if = "str::is_empty")]
    accept_language: &'a str,
}

#[derive(Serialize)]
struct TunnelAuditRequest<'a> {
    url: &'a str,
    method: &'a str,
    jwt_token: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    client_ip: &'a str,
    verdict: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    ja3_hash: &'a str,
    /// Filter-minted id shared with the edge-decision row so W2-D can keep exactly one.
    #[serde(skip_serializing_if = "str::is_empty")]
    record_id: &'a str,
}

/// CONNECT classify in flight — resume or block after sidecar responds.
struct ConnectPendingCtx {
    host: String,
    url: String,
    jwt_token: String,
    traceparent: String,
    tracestate: String,
}

#[derive(Deserialize)]
struct ClassifyResponse {
    verdict: String,
    score: f32,
    redirect_url: Option<String>,
    #[serde(default)]
    block_html: Option<String>,
    #[serde(default)]
    license_html: Option<String>,
    /// D14: `false` on per-user answers (warn, allow after "Continue") — keep out of the L2 cache.
    #[serde(default)]
    cacheable: Option<bool>,
    /// HTTPS inspection: on CONNECT, `true` sends the tunnel to the TLS bump.
    #[serde(default)]
    inspect: Option<bool>,
    /// Why the sidecar blocked: kept with a cached block for the page of the next views (W2-PF4).
    #[serde(default)]
    decided_by: Option<String>,
}

#[derive(Deserialize)]
struct EdgePolicyBundleResponse {
    version: Option<u64>,
    #[serde(default)]
    content_hash: Option<String>,
    #[serde(default)]
    bundle: Option<serde_json::Value>,
    /// Live AI app list and fail modes; absent or null keeps the current list.
    #[serde(default)]
    ai_guard: Option<serde_json::Value>,
    /// Ports for plain HTTP and upgrades (80, 443 and the admin's list); absent keeps the current list.
    #[serde(default)]
    http_ports: Option<serde_json::Value>,
    #[serde(default)]
    connect_ports: Option<serde_json::Value>,
    /// F-159: path-hash key; absent keeps the current key.
    #[serde(default)]
    path_hash_key: Option<String>,
    /// F-166: appeal base for local pages; absent keeps the current value.
    #[serde(default)]
    appeal_base_url: Option<String>,
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub fn _start() {
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
        Box::new(Root {
            policy_dir: "/etc/envoy/policy".to_string(),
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
            l2_unloaded_ns: Rc::from(verdict_cache::next_unloaded_namespace(0)),
            http_ports: Rc::new(DEFAULT_HTTP_PORTS.to_vec()),
            connect_ports: Rc::new(DEFAULT_CONNECT_PORTS.to_vec()),
            metrics: Rc::new(WasmMetrics::register()),
            bundle_fetch_token: None,
            bundle_version: 0,
            bundle_fetch_inflight: false,
            bundle_fetch_period_ms: 1_000,
            last_bundle_fetch_attempt_ms: 0,
            edge_queue: 0,
            edge_batch: DecisionBatch::default(),
            edge_flush_token: None,
            edge_drop_warn_ms: None,
            record_ids: Rc::new(RefCell::new(RecordIdGen::with_prefix(0))),
        })
    });
}

impl Context for Root {
    fn on_http_call_response(
        &mut self,
        token_id: u32,
        _num_headers: usize,
        body_size: usize,
        _num_trailers: usize,
    ) {
        if self.edge_flush_token == Some(token_id) {
            self.edge_flush_token = None;
            let now = Self::edge_now_ms();
            let status = self
                .get_http_call_response_header_bytes(":status")
                .and_then(header_text)
                .unwrap_or_default();
            if status == "404" {
                let taken = self.edge_batch.take_inflight();
                let n = taken.len();
                let (warn_once, _) = self.edge_batch.on_not_found_with_batch(now, taken);
                for _ in 0..n {
                    self.note_edge_drop(DropReason::SendFailed, now);
                }
                if warn_once {
                    warn!(
                        "POST {} returned 404 (older sidecar); edge decision log quiet for 60s",
                        EDGE_DECISIONS_PATH
                    );
                }
            } else if status.starts_with('2') {
                self.edge_batch.on_success();
            } else {
                info!("edge decision flush HTTP {}", status);
                let taken = self.edge_batch.take_inflight();
                let outcome = self.edge_batch.on_transport_error(taken);
                self.apply_transport_outcome(outcome, now);
            }
            self.flush_edge_decisions_if_due(now);
            return;
        }
        if self.bundle_fetch_token != Some(token_id) {
            return;
        }
        if self.note_bundle_body_size(body_size) {
            return;
        }
        let size = clamp_bundle_fetch_body_size(body_size);
        if let Some(body) = self.get_http_call_response_body(0, size) {
            if self.apply_fetched_bundle(&body) {
                let shared = ports_to_shared(&self.http_ports);
                if let Err(e) =
                    self.set_shared_data(HTTP_PORTS_SHARED_KEY, Some(shared.as_bytes()), None)
                {
                    warn!("Wasm port list not kept in shared data: {:?}", e);
                }
                let cshared = ports_to_shared(&self.connect_ports);
                if let Err(e) =
                    self.set_shared_data(CONNECT_PORTS_SHARED_KEY, Some(cshared.as_bytes()), None)
                {
                    warn!("Wasm CONNECT port list not kept in shared data: {:?}", e);
                }
            }
        } else {
            self.bundle_fetch_inflight = false;
            self.bundle_fetch_token = None;
            warn!("Wasm policy bundle fetch returned empty body");
        }
    }
}

impl Root {
    /// W11-S05 round 2 (F3): a fresh L2 namespace for this configure (used while the bundle version is 0), so an
    /// entry cached in one unloaded window (before the first bundle, after an LDS reload) is never read in the next.
    fn begin_unloaded_l2_window(&mut self) {
        self.l2_unloaded_ns = Rc::from(verdict_cache::next_unloaded_namespace(Self::host_time_ns()));
    }

    fn host_time_ns() -> u128 {
        #[cfg(target_arch = "wasm32")]
        {
            hostcalls::get_current_time()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        }
    }

    /// W11-S05 round 2 (F5): a bundle answer longer than `MAX_BUNDLE_FETCH_BODY` is not read (it would be cut
    /// and fail to parse like a broken body): the last bundle is kept, said once per answer, and
    /// `swg_wasm_bundle_over_limit` goes to 1 until a well-formed answer is read. True when over.
    fn note_bundle_body_size(&mut self, body_size: usize) -> bool {
        if !bundle_body_over_limit(body_size) {
            return false;
        }
        self.bundle_fetch_inflight = false;
        self.bundle_fetch_token = None;
        self.metrics.bundle_over_limit.set(true);
        warn!(
            "swg_wasm_bundle_over_limit: bundle answer is {} bytes, over the {} byte limit; kept bundle v{} \
             (not a transport error)",
            body_size,
            policy_snapshot::MAX_BUNDLE_FETCH_BODY,
            self.bundle_version
        );
        true
    }

    /// Wall clock for batching / back-off. Host unit tests must not link Proxy-Wasm time ABI.
    fn edge_now_ms() -> u64 {
        #[cfg(target_arch = "wasm32")]
        {
            verdict_cache::now_ms()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        }
    }

    /// A number no other worker of this Envoy got (shared data, compare-and-swap); 0 if shared data
    /// keeps refusing (the clock then still separates the workers).
    fn claim_worker_seq(&self) -> u64 {
        for _ in 0..32 {
            let (current, cas) = self.get_shared_data(RECORD_WORKER_SEQ_KEY);
            let next = current
                .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                .map(u64::from_le_bytes)
                .unwrap_or(0)
                .wrapping_add(1);
            match self.set_shared_data(RECORD_WORKER_SEQ_KEY, Some(&next.to_le_bytes()), cas) {
                Ok(()) => return next,
                Err(Status::CasMismatch) => continue,
                Err(_) => break,
            }
        }
        0
    }

    /// After any well-formed bundle HTTP body (parseable JSON), settle the periodic refetch at 5 s (`BUNDLE_FETCH_STEADY_MS`).
    /// The root tick stays at `BATCH_TICK_MS` so edge-decision batches can flush within 2 s (W2-B2).
    fn bundle_fetch_accepted(&mut self) {
        self.bundle_fetch_period_ms = BUNDLE_FETCH_STEADY_MS;
    }

    fn note_edge_drop(&mut self, reason: DropReason, now_ms: u64) {
        self.metrics.record_edge_drop(reason);
        if should_warn_drop(now_ms, self.edge_drop_warn_ms) {
            warn!(
                "edge decision records dropped reason={}",
                drop_reason_label(reason)
            );
            self.edge_drop_warn_ms = Some(now_ms);
        }
    }

    fn apply_push_outcome(&mut self, outcome: PushOutcome, now_ms: u64) {
        match outcome {
            PushOutcome::Flush(_) => self.flush_edge_decisions_if_due(now_ms),
            PushOutcome::Accepted => {}
            PushOutcome::Dropped { reason, .. } => self.note_edge_drop(reason, now_ms),
        }
    }

    fn apply_transport_outcome(&mut self, outcome: TransportOutcome, now_ms: u64) {
        match outcome {
            TransportOutcome::RetryHeld { trimmed } => {
                for _ in 0..trimmed {
                    self.note_edge_drop(DropReason::BufferFull, now_ms);
                }
            }
            TransportOutcome::Dropped { reason, count } => {
                for _ in 0..count {
                    self.note_edge_drop(reason, now_ms);
                }
            }
        }
    }

    fn drain_edge_queue(&mut self, now_ms: u64) {
        if self.edge_queue == 0 {
            return;
        }
        loop {
            match self.dequeue_shared_queue(self.edge_queue) {
                Ok(Some(bytes)) => match serde_json::from_slice::<EdgeDecisionRecord>(&bytes) {
                    Ok(rec) => {
                        let outcome = self.edge_batch.push(rec, now_ms);
                        self.apply_push_outcome(outcome, now_ms);
                    }
                    Err(e) => warn!("edge decision queue JSON ignored: {}", e),
                },
                Ok(None) => break,
                Err(_) => break,
            }
        }
    }

    fn flush_edge_decisions_if_due(&mut self, now_ms: u64) {
        if self.classify_jwt.is_empty() {
            return;
        }
        if self.edge_batch.should_flush(now_ms).is_none() {
            return;
        }
        let Some(records) = self.edge_batch.take_for_send(now_ms) else {
            return;
        };
        let body = match DecisionBatch::serialize_body(&self.classify_jwt, &records) {
            Ok(b) => b,
            Err(e) => {
                info!("edge decision serialize failed: {}", e);
                let outcome = self.edge_batch.on_transport_error(records);
                self.apply_transport_outcome(outcome, now_ms);
                return;
            }
        };
        let n = records.len();
        let auth_header = format!("Bearer {}", self.classify_jwt);
        let headers: Vec<(&str, &str)> = vec![
            (":method", "POST"),
            (":path", EDGE_DECISIONS_PATH),
            (":authority", "sidecar_cluster"),
            ("content-type", "application/json"),
            ("authorization", auth_header.as_str()),
        ];
        match self.dispatch_http_call(
            "sidecar_cluster",
            headers,
            Some(body.as_slice()),
            vec![],
            Duration::from_millis(500),
        ) {
            Ok(token) => {
                self.edge_flush_token = Some(token);
                self.edge_batch.hold_inflight(records);
                info!(
                    "edge decision batch dispatched n={} path={}",
                    n, EDGE_DECISIONS_PATH
                );
            }
            Err(e) => {
                let outcome = self.edge_batch.on_transport_error(records);
                self.apply_transport_outcome(outcome, now_ms);
                info!("edge decision flush dispatch failed: {:?}", e);
            }
        }
    }

    fn dispatch_policy_bundle_fetch(&mut self) {
        if self.classify_jwt.is_empty() || self.bundle_fetch_inflight {
            return;
        }
        let auth_header = format!("Bearer {}", self.classify_jwt);
        let have = have_version_header(self.bundle_version);
        let mut headers: Vec<(&str, &str)> = vec![
            (":method", "GET"),
            (":path", "/edge-policy/bundle"),
            (":authority", "sidecar-b"),
            ("authorization", auth_header.as_str()),
            ("accept", "application/json"),
        ];
        // W2-PF8: the sidecar answers without the snapshot when this is still the current version.
        if let Some(ref v) = have {
            headers.push((HAVE_VERSION_HEADER, v.as_str()));
        }
        match self.dispatch_http_call(
            "sidecar_cluster",
            headers,
            Some(b""),
            vec![],
            Duration::from_secs(5),
        ) {
            Ok(token) => {
                self.bundle_fetch_token = Some(token);
                self.bundle_fetch_inflight = true;
                info!("Wasm policy bundle HTTP fetch dispatched");
            }
            Err(e) => warn!("Wasm policy bundle fetch dispatch failed: {:?}", e),
        }
    }

    /// Returns true when the bundle body was well-formed JSON (ends the 1 s refetch tick).
    fn apply_fetched_bundle(&mut self, body: &[u8]) -> bool {
        self.bundle_fetch_inflight = false;
        self.bundle_fetch_token = None;
        let parsed: EdgePolicyBundleResponse = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                warn!("Wasm policy bundle JSON parse failed: {}", e);
                return false;
            }
        };
        // CTO: 404 quiet window lifts on the next well-formed bundle answer (after the 60 s floor).
        self.edge_batch.on_bundle_answer(Self::edge_now_ms());
        // W11-S05 round 2 (F5): a well-formed answer was read whole, so the served bundle is within the limit again.
        self.metrics.bundle_over_limit.set(false);
        let remote_version = parsed.version.unwrap_or(0);
        // F-106 / HA lag: stale outer versions ignore snapshot and port payload, but still count as a fetch.
        if remote_version > 0 && self.bundle_version > 0 && remote_version < self.bundle_version {
            warn!(
                "Wasm policy bundle version regressed (remote v{} < current v{}) — ignored",
                remote_version, self.bundle_version
            );
            self.metrics.record_bundle_version_regressed();
            self.bundle_fetch_accepted();
            return true;
        }
        if let Some(apps) = bundle_ai_apps(parsed.ai_guard.as_ref()) {
            self.ai_apps = Rc::new(apps);
        }
        if let Some(v) = &parsed.http_ports {
            if v.as_array()
                .is_some_and(|a| a.len() > MAX_BUNDLE_PORT_LIST_ENTRIES)
            {
                warn!(
                    "Wasm policy bundle http_ports has more than {} entries; keeping {:?}",
                    MAX_BUNDLE_PORT_LIST_ENTRIES, self.http_ports
                );
            } else if let Some(ports) = parse_http_ports(v) {
                self.http_ports = Rc::new(ports);
            } else {
                warn!(
                    "Wasm policy bundle http_ports invalid; keeping {:?}",
                    self.http_ports
                );
            }
        }
        if let Some(v) = &parsed.connect_ports {
            if v.as_array()
                .is_some_and(|a| a.len() > MAX_BUNDLE_PORT_LIST_ENTRIES)
            {
                warn!(
                    "Wasm policy bundle connect_ports has more than {} entries; keeping {:?}",
                    MAX_BUNDLE_PORT_LIST_ENTRIES, self.connect_ports
                );
            } else if let Some(ports) = parse_connect_ports(v) {
                self.connect_ports = Rc::new(ports);
            } else {
                warn!(
                    "Wasm policy bundle connect_ports invalid; keeping {:?}",
                    self.connect_ports
                );
            }
        }
        if let Some(key) = parsed.path_hash_key.as_ref() {
            self.path_hash_key = key.trim().to_string();
        }
        if let Some(base) = parsed.appeal_base_url.as_ref() {
            self.appeal_base_url = base.trim().trim_end_matches('/').to_string();
        }
        if remote_version == 0 {
            info!("Wasm policy bundle outer version 0 — port lists only; snapshot payload ignored");
            self.bundle_fetch_accepted();
            return true;
        }
        if remote_version > 0 && remote_version == self.bundle_version {
            self.bundle_fetch_accepted();
            return true;
        }
        let Some(bundle_body) = parsed.bundle.as_ref().filter(|b| !b.is_null()) else {
            info!("Wasm policy bundle has no snapshot payload — port lists only");
            self.bundle_fetch_accepted();
            return true;
        };
        let inner = match serde_json::to_vec(bundle_body) {
            Ok(v) => v,
            Err(e) => {
                warn!("Wasm policy bundle re-encode failed: {}", e);
                self.bundle_fetch_accepted();
                return true;
            }
        };
        match PolicySnapshot::try_parse_plugin_policy(&inner) {
            Ok(snap) if snap.is_loaded() => {
                let new_v = snap.version();
                if self.bundle_version > 0 && new_v < self.bundle_version {
                    warn!(
                        "Wasm policy bundle snapshot version regressed (v{} < current v{}) — ignored",
                        new_v,
                        self.bundle_version
                    );
                    self.metrics.record_bundle_version_regressed();
                } else {
                    let old_scoped_rev = self.snapshot.scoped_rev();
                    self.bundle_version = new_v;
                    self.snapshot = Rc::new(snap);
                    // W4-OBS B08: gauge only after a successful parse+swap (never on failure).
                    self.metrics.set_policy_applied_version(new_v);
                    if self.snapshot.scoped_rev() != old_scoped_rev {
                        info!(
                            "swg_wasm_scoped_rev {} -> {}: L2 verdict cache dropped (its key carries the scoped rev)",
                            old_scoped_rev,
                            self.snapshot.scoped_rev()
                        );
                    }
                    self.metrics.scoped.record(&self.snapshot);
                    info!(
                        "Wasm policy bundle refreshed via HTTP v{} hash={:?}",
                        self.bundle_version, parsed.content_hash
                    );
                }
            }
            Ok(_) => warn!("Wasm policy bundle snapshot payload did not load"),
            Err(e) => {
                warn!("Wasm policy bundle apply failed: {}", e);
                // W11-S05: the last good L1 stays (as before), but a rejected bundle that carried a scoped set
                // leaves the scoped set unknown: fail closed until a bundle applies.
                if bundle_carries_scoped_fields(bundle_body)
                    && self.snapshot.scoped_unreadable() != Some(ScopedUnreadable::BundleRejected)
                {
                    self.snapshot = Rc::new(
                        self.snapshot
                            .with_scoped_unreadable(ScopedUnreadable::BundleRejected),
                    );
                    self.metrics.scoped.record(&self.snapshot);
                }
            }
        }
        self.bundle_fetch_accepted();
        true
    }
}

impl RootContext for Root {
    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }

    fn on_configure(&mut self, plugin_configuration_size: usize) -> bool {
        let mut snap = PolicySnapshot::empty();

        if plugin_configuration_size > 0 {
            if let Some(bytes) = self.get_plugin_configuration() {
                let parsed = parse_plugin_config(&bytes);
                self.policy_dir = parsed.policy_dir;
                self.shadow = parsed.shadow;
                self.enforce = parsed.enforce;
                self.fail_open = parsed.fail_open;
                self.appeal_bypass_host = parsed.appeal_bypass_host;
                self.appeal_tls_connect_ip = parsed.appeal_tls_connect_ip;
                self.appeal_base_url = parsed.appeal_base_url.trim().trim_end_matches('/').to_string();
                self.path_hash_key = parsed.path_hash_key.trim().to_string();
                self.classify_jwt = parsed.classify_jwt;
                self.upload_body_tap = parsed.upload_body_tap;
                self.upload_verify_kill = parsed.upload_verify_kill;
                self.upload_tap_one_in_n = parsed.upload_tap_one_in_n.max(1);
                self.dlp_tap_redis_stream = parsed.dlp_tap_redis_stream;
                self.verdict_cache_ttl_ms = parsed.verdict_cache_ttl_ms.max(60_000);
                self.saas_rbi_hosts = parsed.saas_rbi_hosts;
                self.tls_inspect = parsed.tls_inspect;
                // Malformed ai_guard never fails configure: it just yields no apps.
                let raw_json = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
                let ai_guard = raw_json.as_ref().and_then(|v| v.get("ai_guard").cloned());
                // A bad block_texts costs the translations (English stays), never the mode.
                self.block_texts = Rc::new(BlockTexts::from_config(
                    raw_json.as_ref().and_then(|v| v.get("block_texts")),
                ));
                self.ai_apps = Rc::new(parse_ai_apps(ai_guard.as_ref()));
                // Only here: the bundle refresh never carries the drill key (and never clears it).
                self.drill_key = parse_drill_key(ai_guard.as_ref());

                if let Some(ref bundle) = parsed.policy_bundle {
                    if !bundle.trim().is_empty() {
                        snap = PolicySnapshot::load_from_plugin_config(bundle.as_bytes());
                    }
                }
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        if !snap.is_loaded() {
            snap = PolicySnapshot::load_from_dir(&self.policy_dir);
        }

        if snap.is_loaded() {
            info!(
                "Wasm policy snapshot ready v{} (L1 active, fail_open={})",
                snap.version(),
                self.fail_open
            );
        } else {
            warn!("Wasm policy snapshot not loaded; L1 Miss -> L2 sidecar for all hosts");
        }

        self.snapshot = Rc::new(snap);
        self.bundle_version = self.snapshot.version();
        self.metrics.scoped.record(&self.snapshot);
        self.begin_unloaded_l2_window();
        // A reconfigured plugin starts with the last bundle's port list; a fresh Envoy has none until
        // its first refresh, so plain HTTP and upgrades get 80 and 443 only until then (fail closed).
        if let (Some(raw), _) = self.get_shared_data(HTTP_PORTS_SHARED_KEY) {
            match std::str::from_utf8(&raw).ok().and_then(ports_from_shared) {
                Some(ports) => self.http_ports = Rc::new(ports),
                None => warn!(
                    "Wasm port list in shared data unreadable; 80 and 443 only until the bundle"
                ),
            }
        }
        if let (Some(raw), _) = self.get_shared_data(CONNECT_PORTS_SHARED_KEY) {
            match std::str::from_utf8(&raw)
                .ok()
                .and_then(connect_ports_from_shared)
            {
                Some(ports) => self.connect_ports = Rc::new(ports),
                None => warn!(
                    "Wasm CONNECT port list in shared data unreadable; 443 only until the bundle"
                ),
            }
        }
        self.edge_queue = self.register_shared_queue(EDGE_DECISIONS_QUEUE);
        self.bundle_fetch_period_ms = BUNDLE_FETCH_INITIAL_MS;
        self.last_bundle_fetch_attempt_ms = 0;
        // Per-worker record_id prefix: a worker sequence number ‖ clock (ns) ‖ plugin config ‖ root
        // pointer. W2-PF4: the address is the same in every worker (Wasm linear memory, no ASLR) and
        // workers configure in the same millisecond, so ms ‖ pointer ‖ config gave two workers one
        // prefix and the same record ids (one block-page reference for two views; Activity dedupe
        // dropping the other worker's row). The sequence number comes from shared data (CAS).
        let mut entropy = Vec::with_capacity(96);
        entropy.extend_from_slice(&self.claim_worker_seq().to_le_bytes());
        let now_ns = hostcalls::get_current_time()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        entropy.extend_from_slice(&now_ns.to_le_bytes());
        entropy.extend_from_slice(&Self::edge_now_ms().to_le_bytes());
        entropy.extend_from_slice(&(self as *mut Root as usize).to_le_bytes());
        if let Some(bytes) = self.get_plugin_configuration() {
            entropy.extend_from_slice(&bytes);
        }
        let prefix = RecordIdGen::seed_prefix(&entropy);
        self.record_ids = Rc::new(RefCell::new(RecordIdGen::with_prefix(prefix)));
        #[cfg(target_arch = "wasm32")]
        self.set_tick_period(Duration::from_millis(BATCH_TICK_MS));
        if self.classify_jwt.is_empty() {
            // W11 (CTO ruling W11 S5): the filter's only sidecar credential; without it no call goes out.
            warn!("classify_jwt empty; sidecar calls will fail");
        }
        true
    }

    fn on_tick(&mut self) {
        let now = Self::edge_now_ms();
        self.drain_edge_queue(now);
        self.flush_edge_decisions_if_due(now);
        if now.saturating_sub(self.last_bundle_fetch_attempt_ms) >= self.bundle_fetch_period_ms {
            self.last_bundle_fetch_attempt_ms = now;
            self.dispatch_policy_bundle_fetch();
        }
    }

    fn on_queue_ready(&mut self, queue_id: u32) {
        if queue_id != self.edge_queue || self.edge_queue == 0 {
            return;
        }
        let now = Self::edge_now_ms();
        self.drain_edge_queue(now);
        self.flush_edge_decisions_if_due(now);
    }

    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(MyFilter {
            context_id,
            pending_call: None,
            async_tunnel_audit_call: None,
            connect_edge_yields_to_tunnel: false,
            async_dlp_tap_call: None,
            l2_cache_key: String::new(),
            l2_cache_domain: String::new(),
            snapshot: Rc::clone(&self.snapshot),
            l2_unloaded_ns: Rc::clone(&self.l2_unloaded_ns),
            http_ports: Rc::clone(&self.http_ports),
            connect_ports: Rc::clone(&self.connect_ports),
            shadow: self.shadow,
            enforce: self.enforce,
            fail_open: self.fail_open,
            appeal_bypass_host: self.appeal_bypass_host.clone(),
            appeal_tls_connect_ip: self.appeal_tls_connect_ip.clone(),
            appeal_base_url: self.appeal_base_url.clone(),
            path_hash_key: self.path_hash_key.clone(),
            classify_jwt: self.classify_jwt.clone(),
            upload_body_tap: self.upload_body_tap,
            upload_verify_kill: self.upload_verify_kill,
            upload_tap_one_in_n: self.upload_tap_one_in_n,
            dlp_tap_redis_stream: self.dlp_tap_redis_stream,
            verdict_cache_ttl_ms: self.verdict_cache_ttl_ms,
            saas_rbi_hosts: self.saas_rbi_hosts.clone(),
            tls_inspect: self.tls_inspect,
            ai_apps: Rc::clone(&self.ai_apps),
            drill_key: self.drill_key,
            block_texts: Rc::clone(&self.block_texts),
            block_page_call: None,
            upload_content_type: String::new(),
            upload_tap_active: false,
            upload_tap_sent: false,
            tap_url: String::new(),
            tap_method: String::new(),
            tap_jwt: String::new(),
            tap_traceparent: String::new(),
            tap_tracestate: String::new(),
            metrics: Rc::clone(&self.metrics),
            local_verdict: LocalVerdict::Miss,
            pending_connect: None,
            edge_queue: self.edge_queue,
            pending_edge: None,
            record_ids: Rc::clone(&self.record_ids),
            stream_record_id: String::new(),
            client_identity: String::new(),
            scoped: ScopedMatch::NotScoped,
        }))
    }
}

impl MyFilter {
    /// W11 round 2 (FINDING W11-WASM-NONUTF8-PANIC): a request header as text; a value that is not UTF-8 is absent.
    /// Headers are read as bytes: the SDK's string getter unwraps the UTF-8 decode, so one client byte such as
    /// 0xFF panicked the filter and trapped the VM.
    fn request_header(&self, name: &str) -> Option<String> {
        self.get_http_request_header_bytes(name).and_then(header_text)
    }

    /// A request header whose presence is a gate (`:authority`, `upgrade`, the drill marker): a value that is not
    /// UTF-8 is present, each bad byte read as U+FFFD, so the gate still sees it (an authority with one is refused
    /// as `bad_utf8`; an Upgrade header or a drill marker counts as one that is not `websocket` or does not verify).
    fn request_header_lossy(&self, name: &str) -> Option<String> {
        self.get_http_request_header_bytes(name)
            .map(|v| String::from_utf8_lossy(&v).into_owned())
    }

    fn on_degraded_allow(&mut self) {
        self.set_http_request_header("x-swg-degraded", Some("1"));
        self.resume_http_request();
    }

    /// Fail closed without the sidecar: the filter's own page, in the browser's language (W2-PF4; was
    /// English with a `GET /appeal` link the proxy refuses).
    fn on_degraded_block(&mut self) {
        self.set_http_request_header("x-swg-degraded", Some("1"));
        self.send_local_block(LocalPage::Unavailable);
    }

    /// W11-S05 round 2 (F1): the failure rule for this request (L1 block, then the scoped fallback, then
    /// `fail_open`).
    fn failure_verdict(&self, authority: &str) -> FailureVerdict {
        sidecar_failure_verdict(
            self.scoped,
            self.snapshot.scoped_fallback(authority),
            self.local_verdict == LocalVerdict::Block,
            self.fail_open,
        )
    }

    /// A CONNECT the sidecar could not answer. An L1-blocked host only gets here when it was scoped, the scoped
    /// set unreadable, or the authority carried userinfo (otherwise it was blocked locally): it stays blocked.
    fn connect_sidecar_failure(
        &mut self,
        reason: &str,
        host: &str,
        url: &str,
        jwt_token: &str,
        traceparent: &str,
        tracestate: &str,
        resume: bool,
    ) {
        let verdict = self.failure_verdict(host);
        info!(
            "Sidecar failure on CONNECT ({}) host={} scoped={:?} fail_open={} -> {:?}",
            reason,
            log_host(host),
            self.scoped,
            self.fail_open,
            verdict
        );
        match verdict {
            FailureVerdict::FailOpen | FailureVerdict::FallbackAllow => {
                if verdict == FailureVerdict::FailOpen {
                    self.metrics.record_fail_open();
                }
                self.finish_connect_tunnel(
                    host,
                    url,
                    jwt_token,
                    traceparent,
                    tracestate,
                    "allow",
                    resume,
                    ConnectLocalPath::SidecarFailOpen,
                    DECIDED_BY_DEGRADED,
                );
            }
            FailureVerdict::L1Block | FailureVerdict::FallbackBlock | FailureVerdict::FailClosed => {
                self.finish_connect_tunnel(
                    host,
                    url,
                    jwt_token,
                    traceparent,
                    tracestate,
                    "block",
                    false,
                    ConnectLocalPath::SidecarFailClosed,
                    DECIDED_BY_DEGRADED,
                );
                if verdict == FailureVerdict::FailClosed {
                    self.on_degraded_block();
                } else {
                    self.send_local_block(LocalPage::Blocked);
                }
            }
        }
    }

    fn handle_sidecar_failure(&mut self, reason: &str) {
        if let Some(ctx) = self.pending_connect.take() {
            // CONNECT fail: try tunnel audit; if it cannot land, edge `degraded` (round 2).
            self.connect_sidecar_failure(
                reason,
                &ctx.host,
                &ctx.url,
                &ctx.jwt_token,
                &ctx.traceparent,
                &ctx.tracestate,
                true,
            );
            return;
        }
        let authority = self
            .request_header_lossy(":authority")
            .unwrap_or_default();
        let method = self
            .request_header(":method")
            .unwrap_or_else(|| "GET".into());
        let path = self.request_header(":path").unwrap_or_default();
        let scheme = self.request_header(":scheme");
        let verdict = self.failure_verdict(&authority);
        match verdict {
            // A host on the filter's own block list is blocked whatever the fail mode or a scoped fallback: the
            // local block page (403), not "check unavailable" (W2-PF4; W11-S05 round 2 F1).
            FailureVerdict::L1Block => {
                info!(
                    "Sidecar failure ({}); L1 block (fail_open={}) — local block page",
                    reason, self.fail_open
                );
                self.stage_edge_raw(DECIDED_BY_DEGRADED, "block", &method, &authority, &path, scheme.as_deref());
                self.send_local_block(LocalPage::Blocked);
            }
            FailureVerdict::FallbackAllow | FailureVerdict::FallbackBlock => {
                let allow = verdict == FailureVerdict::FallbackAllow;
                let word = if allow { "allow" } else { "block" };
                info!(
                    "Sidecar failure ({}) on scoped host={}; scoped_fallback={}",
                    reason,
                    log_host(&authority),
                    word
                );
                self.stage_edge_raw(DECIDED_BY_DEGRADED, word, &method, &authority, &path, scheme.as_deref());
                if allow {
                    self.on_degraded_allow();
                } else {
                    self.send_local_block(LocalPage::Blocked);
                }
            }
            FailureVerdict::FailOpen => {
                info!(
                    "Sidecar failure ({}); fail_open=true — allowing request",
                    reason
                );
                self.metrics.record_fail_open();
                self.stage_edge_raw(DECIDED_BY_DEGRADED, "allow", &method, &authority, &path, scheme.as_deref());
                self.on_degraded_allow();
            }
            FailureVerdict::FailClosed => {
                info!(
                    "Sidecar failure ({}); fail_open=false — blocking with 503",
                    reason
                );
                self.stage_edge_raw(DECIDED_BY_DEGRADED, "block", &method, &authority, &path, scheme.as_deref());
                self.on_degraded_block();
            }
        }
    }

    fn apply_classify_verdict(&mut self, resp: ClassifyResponse) {
        let connect_ctx = self.pending_connect.take();
        info!("Verdict: {}, Score: {}", resp.verdict, resp.score);
        if let Some(ref ctx) = connect_ctx {
            if self.tls_inspect && resp.inspect.unwrap_or(false) && is_bump_host(&ctx.host) {
                // HTTPS inspection: every request inside the tunnel is classified with its
                // full URL by the inspected listener (block page, RBI redirect, DLP tap).
                info!(
                    "CONNECT to TLS bump host={} verdict={}",
                    log_host(&ctx.host), resp.verdict
                );
                self.route_connect_to_bump();
                self.resume_http_request();
                return;
            }
        }
        if resp.verdict.eq_ignore_ascii_case("license_block") {
            if let Some(ref ctx) = connect_ctx {
                self.finish_connect_tunnel(
                    &ctx.host,
                    &ctx.url,
                    &ctx.jwt_token,
                    &ctx.traceparent,
                    &ctx.tracestate,
                    "block",
                    false,
                    ConnectLocalPath::L2Block,
                    DECIDED_BY_SIDECAR,
                );
            }
            self.send_license_block_response(resp.license_html.as_deref());
            return;
        }
        match classify_verdict_action(&resp.verdict) {
            ClassifyVerdictAction::Block => {
                if let Some(ref ctx) = connect_ctx {
                    self.finish_connect_tunnel(
                        &ctx.host,
                        &ctx.url,
                        &ctx.jwt_token,
                        &ctx.traceparent,
                        &ctx.tracestate,
                        "block",
                        false,
                        ConnectLocalPath::L2Block,
                        DECIDED_BY_SIDECAR,
                    );
                }
                // The sidecar's page for this request; without one (an older sidecar), the local page.
                match resp.block_html.as_deref().map(str::trim) {
                    Some(h) if !h.is_empty() => self.send_block_page(h),
                    _ => self.send_local_block(LocalPage::Blocked),
                }
            }
            ClassifyVerdictAction::Rbi => {
                // E1: CONNECT+rbi must fail-closed (never silent tunnel allow).
                if connect_ctx.is_some() {
                    let launch = resp.redirect_url.as_deref().unwrap_or("#");
                    let html = connect_rbi_fallback_html(launch);
                    info!("CONNECT RBI fail-closed host launch_page");
                    let base = self.appeal_base_url.trim();
                    let csp = block_page::local_html_csp((!base.is_empty()).then_some(base));
                    self.send_http_response(
                        403,
                        vec![
                            ("content-type", "text/html; charset=utf-8"),
                            ("cache-control", "no-store"),
                            ("content-security-policy", csp.as_str()),
                        ],
                        Some(html.as_bytes()),
                    );
                    return;
                }
                // F-342: prefer Preparing HTML as a local reply so the poll token is not in a :80 Location.
                if rbi_response_prefers_local_html(resp.block_html.as_deref(), resp.redirect_url.as_deref()) {
                    let html = resp.block_html.as_deref().unwrap_or("").trim();
                    info!("RBI preparing page local reply");
                    let base = self.appeal_base_url.trim();
                    let csp = block_page::local_html_csp((!base.is_empty()).then_some(base));
                    self.send_http_response(
                        200,
                        vec![
                            ("content-type", "text/html; charset=utf-8"),
                            ("cache-control", "no-store"),
                            ("content-security-policy", csp.as_str()),
                        ],
                        Some(html.as_bytes()),
                    );
                    return;
                }
                if let Some(redirect_url) = resp.redirect_url {
                    // Legacy sidecar: do not log the token-bearing URL.
                    info!("RBI redirect (legacy, no preparing HTML)");
                    self.send_http_response(
                        302,
                        vec![("location", redirect_url.as_str())],
                        Some(b"Redirecting to isolated browser..."),
                    );
                } else {
                    info!("RBI needed, but no redirect URL provided - continuing request");
                    self.resume_http_request();
                }
            }
            ClassifyVerdictAction::Allow => {
                if let Some(ctx) = connect_ctx {
                    self.finish_connect_tunnel(
                        &ctx.host,
                        &ctx.url,
                        &ctx.jwt_token,
                        &ctx.traceparent,
                        &ctx.tracestate,
                        "allow",
                        true,
                        ConnectLocalPath::L2Allow,
                        DECIDED_BY_SIDECAR,
                    );
                    return;
                }
                self.resume_http_request();
            }
            ClassifyVerdictAction::Warn => {
                // D14: without TLS inspection a CONNECT cannot show a page — allow the tunnel and
                // record "warn" in the tunnel audit (the warning needs inspection to be visible).
                if let Some(ctx) = connect_ctx {
                    self.finish_connect_tunnel(
                        &ctx.host,
                        &ctx.url,
                        &ctx.jwt_token,
                        &ctx.traceparent,
                        &ctx.tracestate,
                        "warn",
                        true,
                        ConnectLocalPath::L2Allow,
                        DECIDED_BY_SIDECAR,
                    );
                    return;
                }
                let fallback: &[u8] = b"<h1>Warning: this site may be unsafe</h1><p>Amastan's AI check flagged this site. Contact your administrator if you need it.</p>";
                let body: Vec<u8> = match resp.block_html.as_deref().map(str::trim) {
                    Some(h) if !h.is_empty() => h.as_bytes().to_vec(),
                    _ => fallback.to_vec(),
                };
                self.send_http_response(
                    403,
                    vec![
                        ("content-type", "text/html; charset=utf-8"),
                        ("cache-control", "no-store"),
                    ],
                    Some(body.as_slice()),
                );
            }
            ClassifyVerdictAction::Unknown => {
                if let Some(ctx) = connect_ctx {
                    self.finish_connect_tunnel(
                        &ctx.host,
                        &ctx.url,
                        &ctx.jwt_token,
                        &ctx.traceparent,
                        &ctx.tracestate,
                        "block",
                        false,
                        ConnectLocalPath::L2Block,
                        DECIDED_BY_SIDECAR,
                    );
                }
                warn!(
                    "Unknown sidecar verdict '{}'; fail-closed 503 (R14)",
                    resp.verdict
                );
                self.on_degraded_block();
            }
        }
    }

    /// The browser's `Accept-Language`, cleaned (printable ASCII, 256 characters at most).
    fn browser_language(&self) -> String {
        clean_accept_language(&self.request_header("accept-language").unwrap_or_default())
    }

    /// A block page from the sidecar, for this request only: never cached, never shared (F-010). The page's
    /// own CSP is a `<meta>`, where browsers ignore `frame-ancestors`: the header keeps the form out of frames.
    fn send_block_page(&mut self, page: &str) {
        self.send_http_response(403, relayed_headers(), Some(page.as_bytes()));
    }

    /// The filter's own page (W2-PF4): only when the sidecar cannot give this request its page, or for
    /// a CONNECT the browser never shows. Small valid HTML in the browser's language, no form.
    fn send_local_block(&mut self, kind: LocalPage) {
        let page = local_page(self.block_texts.pick(&self.browser_language()), kind);
        let (status, headers_owned) = local_response(kind);
        let headers: Vec<(&str, &str)> = headers_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.send_http_response(status, headers, Some(page.as_bytes()));
    }

    /// A block this filter decided itself (its list, a cached verdict): hold the request and ask the
    /// sidecar for this request's page (language, reason, the record id as reference, a fresh appeal
    /// token). The request is blocked whatever the answer: without a page, the local one.
    fn send_edge_block(&mut self, decided_by: &str, url: &str) -> Action {
        let sec_fetch_mode = self.request_header("sec-fetch-mode");
        if self.classify_jwt.is_empty() || !wants_full_page(sec_fetch_mode.as_deref()) {
            self.send_local_block(LocalPage::Blocked);
            return Action::Continue;
        }
        let record_id = self.ensure_record_id();
        let accept_language = self.browser_language();
        let client_ip = self.downstream_client_ip();
        let method = self.request_header(":method").unwrap_or_default();
        let jwt = self.classify_jwt.clone();
        let body = match serde_json::to_vec(&BlockPageRequest {
            url,
            method: &method,
            jwt_token: &jwt,
            client_ip: &client_ip,
            accept_language: &accept_language,
            decided_by,
            record_id: &record_id,
        }) {
            Ok(b) => b,
            Err(e) => {
                info!("block page request serialize failed: {}", e);
                self.send_local_block(LocalPage::Blocked);
                return Action::Continue;
            }
        };
        match self.dispatch_sidecar_post(
            "sidecar_cluster",
            BLOCK_PAGE_PATH,
            &body,
            "",
            "",
            Duration::from_millis(BLOCK_PAGE_TIMEOUT_MS),
            &client_ip,
        ) {
            Ok(call_id) => {
                self.block_page_call = Some(call_id);
                Action::Pause
            }
            Err(e) => {
                info!("block page call dispatch failed: {:?}", e);
                self.send_local_block(LocalPage::Blocked);
                Action::Continue
            }
        }
    }

    fn send_license_block_response(&mut self, html: Option<&str>) {
        let fallback: &[u8] = b"<!DOCTYPE html><html><body><h1>Security gateway unavailable</h1><p>License required. Contact your IT administrator.</p></body></html>";
        let body: Vec<u8> = if let Some(h) = html {
            let t = h.trim();
            if t.is_empty() {
                fallback.to_vec()
            } else {
                t.as_bytes().to_vec()
            }
        } else {
            fallback.to_vec()
        };
        self.send_http_response(
            402,
            vec![
                ("content-type", "text/html; charset=utf-8"),
                ("x-swg-fault", "license"),
            ],
            Some(body.as_slice()),
        );
    }

    fn try_parse_license_fault_html(body: &[u8]) -> Option<String> {
        parse_license_fault_html(body)
    }

    fn process_sidecar_response_body(&mut self, body: &[u8]) {
        let body_str = String::from_utf8_lossy(body);
        // W11: the size only; the answer can carry a URL (an RBI redirect, a page). The verdict is logged below.
        info!("Sidecar response bytes={}", body.len());

        if body_str.contains("upstream request timeout") {
            self.handle_sidecar_failure("upstream request timeout");
            return;
        }

        if let Some(html) = Self::try_parse_license_fault_html(body) {
            info!("License fault from sidecar — serving license block page");
            self.send_license_block_response(Some(html.as_str()));
            return;
        }

        match serde_json::from_slice::<ClassifyResponse>(body) {
            Ok(resp) => {
                if self.shadow && self.local_verdict != LocalVerdict::Miss {
                    let sidecar_verdict = classify_verdict_to_local(&resp.verdict);
                    if sidecar_verdict != LocalVerdict::Miss
                        && sidecar_verdict != self.local_verdict
                    {
                        info!(
                            "SHADOW_MISMATCH local={:?} sidecar_verdict={} score={}",
                            self.local_verdict, resp.verdict, resp.score
                        );
                    }
                }
                self.apply_classify_verdict(resp);
            }
            Err(e) => {
                info!("Failed to parse sidecar response: {}", e);
                self.handle_sidecar_failure("parse error");
            }
        }
    }

    fn cache_verdict_from_body(&mut self, body: &[u8]) {
        if self.l2_cache_key.is_empty() {
            return;
        }
        if let Ok(resp) = serde_json::from_slice::<ClassifyResponse>(body) {
            // W11-S05: a scoped host's answer (or any answer while the scoped set is unreadable) is never cached.
            let local = l2_cache_verdict_for(&resp.verdict, resp.cacheable, self.scoped);
            // The reason only: the page belongs to the request that got it (F-010).
            let reason = verdict_cache::reason_to_keep(local, resp.decided_by.as_deref());
            // W4-H: when this Allow was produced under a timed allow, the cache entry carries
            // that allow's expiry so a hit past it is a miss (CONNECT-deferred included).
            let allow_expires =
                timed_allow_expires_ms(&self.l2_cache_domain, &self.snapshot.allow_expires);
            match local {
                LocalVerdict::Allow | LocalVerdict::Block => {
                    verdict_cache::set(
                        &self.l2_cache_key,
                        local,
                        self.verdict_cache_ttl_ms,
                        reason.as_deref(),
                        allow_expires,
                    );
                }
                LocalVerdict::Miss => {}
            }
        }
    }

    fn body_indicates_block(&self, body: &[u8]) -> bool {
        if let Ok(resp) = serde_json::from_slice::<ClassifyResponse>(body) {
            return classify_verdict_to_local(&resp.verdict) == LocalVerdict::Block;
        }
        false
    }

    fn maybe_kill_upload_on_block(&mut self, body: &[u8], source: &str) {
        if !self.body_indicates_block(body) {
            return;
        }
        self.cache_verdict_from_body(body);
        if !self.upload_verify_kill || !self.enforce {
            info!(
                "Upload async block from {} (kill disabled: verify_kill={} enforce={})",
                source, self.upload_verify_kill, self.enforce
            );
            return;
        }
        info!("Upload session kill after async {} block verdict", source);
        self.metrics.record_dlp_tap_block_kill();
        self.send_local_block(LocalPage::Blocked);
    }

    /// Arm the DLP tap on the detect-and-alert stream path for an upload that the
    /// classify fast path does not cover: an allowed site (L1 or cached allow; rc17:
    /// uploads to allow-listed sites were never scanned) or a chunked upload whose
    /// request waits for a normal classify verdict (rc18). Only with the Redis stream: the
    /// inline `/dlp/tap/chunk` path may kill the upload, and an allowed site must
    /// never be blocked from here. No change to the allow decision itself.
    fn arm_stream_tap(
        &mut self,
        end_of_stream: bool,
        method: &str,
        url: &str,
        jwt: &str,
        traceparent: &str,
        tracestate: &str,
    ) {
        if !self.dlp_tap_redis_stream || !self.is_tappable_upload(method, end_of_stream) {
            return;
        }
        self.upload_content_type = self
            .request_header("content-type")
            .unwrap_or_default();
        self.upload_tap_active = self.should_tap_upload();
        if !self.upload_tap_active {
            return;
        }
        self.tap_url = url.to_string();
        self.tap_method = method.to_string();
        self.tap_jwt = jwt.to_string();
        self.tap_traceparent = traceparent.to_string();
        self.tap_tracestate = tracestate.to_string();
        info!("DLP tap armed (stream path) {} host={}", method, log_url_host(url));
    }

    fn should_tap_upload(&self) -> bool {
        if !self.upload_body_tap {
            return false;
        }
        let n = self.upload_tap_one_in_n.max(1);
        let roll = (verdict_cache::now_ms() ^ (self.context_id as u64)) % n as u64;
        if roll != 0 {
            return false;
        }
        is_high_risk_tap_content_type(&self.upload_content_type)
    }

    fn downstream_client_ip(&self) -> String {
        if let Some(addr) = self.get_property(vec!["source", "address"]) {
            if let Ok(raw) = std::str::from_utf8(&addr) {
                let trimmed = raw.trim();
                if trimmed.starts_with('[') {
                    if let Some(end) = trimmed.find(']') {
                        return trimmed[1..end].to_string();
                    }
                }
                if let Some((host, _port)) = trimmed.rsplit_once(':') {
                    if host.contains('.') {
                        return host.to_string();
                    }
                }
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
        String::new()
    }

    fn tls_sni_host(&self) -> String {
        if let Some(raw) = self.get_property(vec!["connection", "requested_server_name"]) {
            if let Ok(s) = std::str::from_utf8(&raw) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return normalize_host(trimmed);
                }
            }
        }
        String::new()
    }

    fn host_fronting_mismatch(&self, authority: &str) -> bool {
        let sni = self.tls_sni_host();
        if sni.is_empty() {
            return false;
        }
        let auth = normalize_host(authority);
        !auth.is_empty() && sni != auth
    }

    fn dispatch_sidecar_post(
        &mut self,
        cluster: &str,
        path: &str,
        request_body: &[u8],
        traceparent: &str,
        tracestate: &str,
        timeout: Duration,
        client_ip: &str,
    ) -> Result<u32, Status> {
        // W11 (CTO ruling W11 S5): the filter's own classify_jwt is its only sidecar credential (the body
        // jwt_token); a client's Authorization, Proxy-Authorization or Cookie is never sent. Without the token no
        // call goes out: the caller takes its dispatch-failure path (fail mode, scoped rule, local page).
        if self.classify_jwt.is_empty() {
            debug!("sidecar {} not sent: classify_jwt empty", path);
            return Err(Status::BadArgument);
        }
        let mut call_headers: Vec<(&str, &str)> = vec![
            (":method", "POST"),
            (":path", path),
            (":authority", cluster),
            ("content-type", "application/json"),
        ];
        if !client_ip.is_empty() {
            call_headers.push(("x-forwarded-for", client_ip));
        }
        if !traceparent.is_empty() {
            call_headers.push(("traceparent", traceparent));
        }
        if !tracestate.is_empty() {
            call_headers.push(("tracestate", tracestate));
        }
        if self.shadow && self.local_verdict != LocalVerdict::Miss {
            call_headers.push(("x-wasm-shadow-compare", "1"));
            call_headers.push((
                "x-wasm-local-verdict",
                local_verdict_header(self.local_verdict),
            ));
        }
        if path.starts_with("/classify") {
            call_headers.push((L2_PORT_KEYED_HEADER, "1"));
        }
        self.dispatch_http_call(cluster, call_headers, Some(request_body), vec![], timeout)
    }

    fn dispatch_dlp_tap_call(
        &mut self,
        request_body: &[u8],
        traceparent: &str,
        tracestate: &str,
    ) -> Result<u32, Status> {
        let path = if self.dlp_tap_redis_stream {
            "/dlp/tap/enqueue"
        } else {
            "/dlp/tap/chunk"
        };
        self.dispatch_sidecar_post(
            "sidecar_cluster",
            path,
            request_body,
            traceparent,
            tracestate,
            Duration::from_millis(200),
            "",
        )
    }

    /// Is this request chunked (`transfer-encoding: chunked`)?
    fn is_chunked(&self) -> bool {
        self.request_header("transfer-encoding")
            .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"))
    }

    /// POST/PUT/PATCH with a large or chunked body: metadata classify only (held like any request, F-009).
    fn is_large_payload_upload(&self, method: &str) -> bool {
        let content_length = self.request_header("content-length");
        is_large_upload(method, content_length.as_deref(), self.is_chunked())
    }

    /// Large upload, or a body of unknown size: Envoy's HTTP/1 codec removes
    /// `transfer-encoding: chunked` before filters run, so a chunked upload shows up
    /// as a body with no Content-Length (rc18: chunked uploads were never tapped).
    /// Used only to decide the DLP tap; the classify path still uses
    /// `is_large_payload_upload` (no fail-mode change).
    fn is_tappable_upload(&self, method: &str, end_of_stream: bool) -> bool {
        if self.is_large_payload_upload(method) {
            return true;
        }
        let m = method.to_ascii_uppercase();
        (m == "POST" || m == "PUT" || m == "PATCH")
            && streamed_body_without_length(
                end_of_stream,
                self.request_header("content-length").is_some(),
            )
    }

    fn dispatch_classify_call(
        &mut self,
        request_body: &[u8],
        traceparent: &str,
        tracestate: &str,
        classify_path: &str,
        timeout: Duration,
        client_ip: &str,
    ) -> Result<u32, Status> {
        self.dispatch_sidecar_post(
            "sidecar_cluster",
            classify_path,
            request_body,
            traceparent,
            tracestate,
            timeout,
            client_ip,
        )
    }

    fn extract_ja3_hash(&self) -> String {
        match self.get_property(vec![
            "filter_state",
            "envoy.filters.listener.tls_inspector.ja3_hash",
        ]) {
            Some(bytes) => String::from_utf8(bytes).unwrap_or_default(),
            None => match self.get_property(vec![
                "connection",
                "metadata",
                "filter_metadata",
                "envoy.filters.listener.tls_inspector",
                "ja3_hash",
            ]) {
                Some(bytes) => String::from_utf8(bytes).unwrap_or_default(),
                None => String::new(),
            },
        }
    }

    fn connection_has_upgrade_token(&self) -> bool {
        let connection_header = self
            .request_header("connection")
            .unwrap_or_default();
        connection_header
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .any(|token| token == "upgrade")
    }

    /// RFC 8441 extended CONNECT uses :method CONNECT and :protocol, not Upgrade headers.
    fn is_rfc8441_extended_connect(&self, method: &str) -> bool {
        if method != "CONNECT" {
            return false;
        }
        let protocol = self
            .request_header(":protocol")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        !protocol.is_empty() && protocol != "connect-tcp"
    }

    fn is_websocket_upgrade(&self) -> bool {
        let upgrade_header = self
            .request_header_lossy("upgrade")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if upgrade_header == "websocket" {
            return self.connection_has_upgrade_token();
        }
        false
    }

    /// P3-4: a plain request or upgrade to a port outside the list. The same 403 as F-084's CONNECT
    /// refusal, the reason in `x-swg-refused`.
    fn send_port_refused(&mut self) {
        self.send_http_response(
            403,
            vec![
                ("content-type", "text/html; charset=utf-8"),
                ("x-swg-refused", PORT_NOT_ALLOWED),
            ],
            Some(PORT_REFUSED_HTML),
        );
    }

    /// Stage a local plain-request decision for the Activity edge log (`on_log` completes it).
    fn stage_plain_edge(
        &mut self,
        decision: Decision,
        l1: Option<(LocalVerdict, L1HitKind)>,
        method: &str,
        host: &str,
        path: &str,
        scheme: Option<&str>,
    ) {
        let Some(decided_by) = decided_by_for(decision, l1.map(|(_, k)| k)) else {
            return;
        };
        let Some(verdict) = verdict_for(decision) else {
            return;
        };
        self.stage_edge_raw(decided_by, verdict, method, host, path, scheme);
    }

    fn stage_edge_raw(
        &mut self,
        decided_by: &str,
        verdict: &str,
        method: &str,
        host: &str,
        path: &str,
        scheme: Option<&str>,
    ) {
        let (rec_host, keyed_digest, authority_class) = record_host(host, &self.path_hash_key);
        let (host_s, method_s, _, _, host_truncated, host_digest) =
            sanitize_record_fields(&rec_host, method, "", "");
        let (ph, keyed) = path_hash_keyed(
            path,
            (!self.path_hash_key.is_empty()).then_some(self.path_hash_key.as_str()),
        );
        self.pending_edge = Some(PendingEdgeLog {
            client_ip: self.downstream_client_ip(),
            client_identity: self.client_identity.clone(),
            method: method_s,
            host: host_s,
            // No part of an authority the edge cannot parse, its port included.
            port: if authority_class.is_some() { 0 } else { authority_port(host, scheme).unwrap_or(0) },
            scheme: record_scheme(scheme, method),
            path_hash: ph,
            path_hash_keyed: keyed,
            verdict: verdict.to_string(),
            decided_by: decided_by.to_string(),
            cached_from: None,
            record_id: self.ensure_record_id(),
            host_truncated,
            host_digest: host_digest.or(keyed_digest),
            authority_class,
        });
    }

    /// Stage a CONNECT edge-decision (surviving channel when tunnel audit cannot be the record).
    fn stage_connect_edge(&mut self, decided_by: &str, verdict: &str, host: &str) {
        let (rec_host, keyed_digest, authority_class) = record_host(host, &self.path_hash_key);
        let (host_s, _, _, _, host_truncated, host_digest) =
            sanitize_record_fields(&rec_host, "CONNECT", "", "");
        let (ph, keyed) = path_hash_keyed(
            "",
            (!self.path_hash_key.is_empty()).then_some(self.path_hash_key.as_str()),
        );
        self.pending_edge = Some(PendingEdgeLog {
            client_ip: self.downstream_client_ip(),
            client_identity: self.client_identity.clone(),
            method: "CONNECT".to_string(),
            host: host_s,
            port: if authority_class.is_some() { 0 } else { connect_port(host).unwrap_or(0) },
            scheme: record_scheme(None, "CONNECT"),
            path_hash: ph,
            path_hash_keyed: keyed,
            verdict: verdict.to_string(),
            decided_by: decided_by.to_string(),
            cached_from: None,
            record_id: self.ensure_record_id(),
            host_truncated,
            host_digest: host_digest.or(keyed_digest),
            authority_class,
        });
    }

    /// Mint once per stream; identical on tunnel audit and edge row.
    fn ensure_record_id(&mut self) -> String {
        if self.stream_record_id.is_empty() {
            self.stream_record_id =
                mint_stream_record_id(&mut self.record_ids.borrow_mut(), None);
        }
        self.stream_record_id.clone()
    }

    /// At-least-once CONNECT audit: stage edge when tunnel is not yet known-accepted.
    /// A 2xx before `on_log` clears the pending edge (one record); after `on_log` both may
    /// land with the same `record_id` for W2-D dedupe.
    fn apply_connect_surviving_channel(
        &mut self,
        path: ConnectLocalPath,
        tunnel: TunnelAuditOutcome,
        decided_by: &str,
        verdict: &str,
        host: &str,
    ) {
        match surviving_connect_record(path, tunnel) {
            Some(SurvivingChannel::Edge { degraded }) => {
                let by = if degraded {
                    DECIDED_BY_DEGRADED
                } else {
                    decided_by
                };
                self.stage_connect_edge(by, verdict, host);
                self.connect_edge_yields_to_tunnel =
                    matches!(tunnel, TunnelAuditOutcome::DispatchedUnknown);
            }
            Some(SurvivingChannel::Tunnel) | None => {
                self.connect_edge_yields_to_tunnel = false;
            }
        }
    }

    fn enqueue_pending_edge_on_log(&mut self) {
        let Some(pending) = self.pending_edge.take() else {
            return;
        };
        if self.classify_jwt.is_empty() {
            self.metrics.record_edge_drop(DropReason::NoToken);
            return;
        }
        if self.edge_queue == 0 {
            self.metrics.record_edge_drop(DropReason::QueueError);
            return;
        }
        let stream_flags = self.stream_response_flags();
        // W11 round 2: the parse-error class of a placeholder record goes first, so the 64-byte cap never cuts it.
        let flags = match pending.authority_class {
            None => stream_flags,
            Some(class) if stream_flags.is_empty() => format!("{UNPARSEABLE_AUTHORITY_FLAG}={class}"),
            Some(class) => format!("{UNPARSEABLE_AUTHORITY_FLAG}={class},{stream_flags}"),
        };
        let (host, method, request_id, response_flags, host_truncated, host_digest) =
            sanitize_record_fields(&pending.host, &pending.method, &self.stream_request_id(), &flags);
        let record = EdgeDecisionRecord {
            ts_ms: verdict_cache::now_ms(),
            client_ip: pending.client_ip,
            client_identity: pending.client_identity,
            method,
            host,
            port: pending.port,
            scheme: pending.scheme.to_string(),
            path_hash: pending.path_hash,
            path_hash_keyed: pending.path_hash_keyed,
            verdict: pending.verdict,
            decided_by: pending.decided_by,
            cached_from: pending.cached_from,
            status: self.stream_response_status(),
            response_flags,
            bytes_out: self.stream_bytes_out(),
            request_id,
            record_id: pending.record_id,
            host_truncated: host_truncated || pending.host_truncated,
            host_digest: host_digest.or(pending.host_digest),
        };
        match serde_json::to_vec(&record) {
            Ok(bytes) => {
                if let Err(e) = self.enqueue_shared_queue(self.edge_queue, Some(&bytes)) {
                    info!("edge decision enqueue failed: {:?}", e);
                    self.metrics.record_edge_drop(DropReason::QueueError);
                }
            }
            Err(e) => {
                info!("edge decision record serialize failed: {}", e);
                self.metrics.record_edge_drop(DropReason::QueueError);
            }
        }
    }

    fn property_utf8(&self, path: Vec<&str>) -> String {
        self.get_property(path)
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_default()
    }

    fn stream_response_status(&self) -> u16 {
        if let Some(code) = self.get_http_response_header_bytes(":status").and_then(header_text) {
            if let Ok(n) = code.trim().parse::<u16>() {
                return n;
            }
        }
        self.property_utf8(vec!["response", "code"])
            .parse::<u16>()
            .unwrap_or(0)
    }

    fn stream_response_flags(&self) -> String {
        self.property_utf8(vec!["response", "flags"])
    }

    fn stream_bytes_out(&self) -> u64 {
        self.property_utf8(vec!["response", "total_size"])
            .parse::<u64>()
            .unwrap_or(0)
    }

    /// Envoy stream id for observability only — never used as `record_id` (client headers ignored).
    fn stream_request_id(&self) -> String {
        self.property_utf8(vec!["request", "id"])
    }

    /// L1 bookkeeping for a plain request: the hit metric, the shadow-compare verdict, the logs.
    fn note_l1(&mut self, domain: &str, l1: Option<(LocalVerdict, L1HitKind)>, decision: Decision) {
        let Some((verdict, hit_kind)) = l1 else {
            self.local_verdict = LocalVerdict::Miss;
            if !self.snapshot.is_loaded()
                && !matches!(decision, Decision::Exception | Decision::RefusePort)
            {
                self.metrics.record_l1_hit(L1HitKind::Miss);
            }
            return;
        };
        self.metrics.record_l1_hit(hit_kind);
        self.local_verdict = verdict;
        if hit_kind == L1HitKind::SuffixAllow {
            info!(
                "swg_l1_suffix_hit host={} enforce={} shadow={} snapshot_v={}",
                domain,
                self.enforce,
                self.shadow,
                self.snapshot.version()
            );
        }
        info!(
            "Wasm policy lookup host={} local={:?} hit={:?} enforce={} shadow={} snapshot_v={}",
            domain,
            verdict,
            hit_kind,
            self.enforce,
            self.shadow,
            self.snapshot.version()
        );
        if verdict == LocalVerdict::Allow && host_matches_saas_rbi(domain, &self.saas_rbi_hosts) {
            info!(
                "HTTP L1 allow deferred to sidecar for SaaS RBI host={}",
                domain
            );
        }
    }

    /// Ask the sidecar and hold the request on its headers until the verdict: a bypass is not a
    /// verdict (F-005) and an upload of any size waits too (F-009). Only the DLP body tap stays
    /// asynchronous. A timeout or a failed call goes to `handle_sidecar_failure` (fail mode).
    fn classify_and_hold(
        &mut self,
        large_upload: bool,
        static_policy: bool,
        end_of_stream: bool,
        method: &str,
        url: &str,
        ja3_hash: &str,
        jwt_token: &str,
        traceparent: &str,
        tracestate: &str,
    ) -> Action {
        let client_ip = self.downstream_client_ip();
        // GET/HEAD use /classify so DistilBERT runs on intercepted browsing (decision 1
        // partial). CONNECT stays /classify/fast above. Large uploads and static paths use fast.
        let fast_path = large_upload || static_policy;
        let classify_path = if fast_path {
            "/classify/fast"
        } else {
            "/classify"
        };
        if large_upload {
            self.metrics.record_upload_fast_path();
            info!(
                "Upload held for its verdict: {} host={} ({} metadata classify)",
                method,
                log_url_host(url),
                classify_path
            );
        } else if static_policy {
            info!(
                "Static path held for policy-only classify: {} host={} ({})",
                method,
                log_url_host(url),
                classify_path
            );
        } else {
            info!("Wasm intercept: {} host={} | JA3: {}", method, log_url_host(url), ja3_hash);
        }

        let accept_language = self.browser_language();
        let request_body = match serde_json::to_vec(&ClassifyRequest {
            url,
            ja3_hash,
            method,
            jwt_token,
            client_ip: client_ip.as_str(),
            accept_language: accept_language.as_str(),
        }) {
            Ok(body) => body,
            Err(e) => {
                info!("Failed to serialize request: {}", e);
                self.handle_sidecar_failure("serialize error");
                return Action::Continue;
            }
        };

        // One timeout for every held request (uploads had 500 ms while they went on without the verdict).
        match self.dispatch_classify_call(
            &request_body,
            traceparent,
            tracestate,
            classify_path,
            Duration::from_secs(10),
            client_ip.as_str(),
        ) {
            Ok(call_id) => {
                if large_upload {
                    // DLP tap of the first body chunk (detect-and-alert), as before.
                    self.upload_content_type = self
                        .request_header("content-type")
                        .unwrap_or_default();
                    self.upload_tap_active = self.should_tap_upload();
                    self.tap_url = url.to_string();
                    self.tap_method = method.to_string();
                    self.tap_jwt = jwt_token.to_string();
                    self.tap_traceparent = traceparent.to_string();
                    self.tap_tracestate = tracestate.to_string();
                } else {
                    // Chunked upload on the normal classify path: tap it too.
                    self.arm_stream_tap(
                        end_of_stream,
                        method,
                        url,
                        jwt_token,
                        traceparent,
                        tracestate,
                    );
                }
                self.pending_call = Some(call_id);
                Action::Pause
            }
            Err(e) => {
                info!("Failed to dispatch HTTP call to sidecar: {:?}", e);
                // FA-030: fail closed on a classify dispatch error, uploads included.
                self.handle_sidecar_failure(if large_upload {
                    "upload classify dispatch error"
                } else {
                    "dispatch error"
                });
                Action::Continue
            }
        }
    }

    fn dispatch_tunnel_audit(
        &mut self,
        host: &str,
        url: &str,
        verdict: &str,
        jwt_token: &str,
        traceparent: &str,
        tracestate: &str,
    ) -> TunnelAuditOutcome {
        let domain = normalize_host(host);
        if is_subdomain_connect_noise(&domain) {
            info!("Skipping CONNECT audit for subdomain/CDN host {}", domain);
            return TunnelAuditOutcome::SkippedNoise;
        }
        let client_ip = self.downstream_client_ip();
        let record_id = self.ensure_record_id();
        let body = match serde_json::to_vec(&TunnelAuditRequest {
            url,
            method: "CONNECT",
            jwt_token,
            client_ip: client_ip.as_str(),
            verdict,
            ja3_hash: "",
            record_id: record_id.as_str(),
        }) {
            Ok(b) => b,
            Err(e) => {
                info!("Failed to serialize tunnel audit: {}", e);
                return TunnelAuditOutcome::DispatchFailed;
            }
        };
        match self.dispatch_sidecar_post(
            "sidecar_cluster",
            "/audit/tunnel",
            &body,
            traceparent,
            tracestate,
            Duration::from_millis(300),
            client_ip.as_str(),
        ) {
            Ok(call_id) => {
                self.async_tunnel_audit_call = Some(call_id);
                info!(
                    "CONNECT tunnel audit dispatched for host={} verdict={}",
                    log_url_host(url),
                    verdict
                );
                TunnelAuditOutcome::DispatchedUnknown
            }
            Err(e) => {
                info!("CONNECT tunnel audit dispatch failed: {:?}", e);
                TunnelAuditOutcome::DispatchFailed
            }
        }
    }

    fn finish_connect_tunnel(
        &mut self,
        host: &str,
        url: &str,
        jwt_token: &str,
        traceparent: &str,
        tracestate: &str,
        verdict: &str,
        resume: bool,
        path: ConnectLocalPath,
        decided_by: &str,
    ) {
        let tunnel =
            self.dispatch_tunnel_audit(host, url, verdict, jwt_token, traceparent, tracestate);
        self.apply_connect_surviving_channel(path, tunnel, decided_by, verdict, host);
        if verdict == "allow" {
            if self.is_rfc8441_extended_connect("CONNECT") {
                info!(
                    "RFC 8441 extended CONNECT tunnel for host={} (policy checked).",
                    log_url_host(url)
                );
            } else {
                info!("CONNECT tunnel setup for host={} (policy checked).", log_url_host(url));
            }
        }
        if resume {
            self.resume_http_request();
        }
    }

    fn handle_connect_sidecar_failure(
        &mut self,
        host: &str,
        url: &str,
        jwt_token: &str,
        traceparent: &str,
        tracestate: &str,
    ) {
        self.connect_sidecar_failure("dispatch failed", host, url, jwt_token, traceparent, tracestate, false);
    }

    /// Identity the filter trusts for the per-client cap (F-160). See
    /// [`edge_decisions::cap_identity_for_budget`] for the trust boundary.
    fn capture_client_identity(&mut self) {
        self.client_identity = crate::edge_decisions::cap_identity_for_budget(
            self.request_header("x-amastan-device-id")
                .as_deref(),
            self.request_header("x-amastan-user-id").as_deref(),
            self.request_header("x-forwarded-user").as_deref(),
        );
    }

    /// First action on every request: clients can never set or remove `x-amastan-*`
    /// headers, then catalogue AI hosts are tagged for the AI guard ext_proc filters.
    /// Returns true when the request was answered here (an invalid upgrade, R41, or a refused
    /// drill marker, tagged or not): stop.
    fn strip_and_tag_ai(&mut self, method: &str, host: &str) -> bool {
        let is_connect = method == "CONNECT";
        let names: Vec<String> = self
            .get_http_request_headers_bytes()
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| is_amastan_header(name))
            .collect();
        for name in names {
            // handle_connect owns x-amastan-bump on CONNECT (it clears it itself).
            if is_connect && name.eq_ignore_ascii_case(BUMP_HEADER) {
                continue;
            }
            self.set_http_request_header(&name, None);
        }
        // Cap identity only after client `x-amastan-*` strip (F-160 trust boundary).
        self.capture_client_identity();
        if is_connect {
            return false;
        }
        let (id, fail) = match ai_app_for_host(&self.ai_apps, host) {
            Some(app) => (
                app.id.clone(),
                if app.fail_closed { "closed" } else { "open" },
            ),
            // Not a catalogue AI host (or the app list lags the policy): a drill marker is refused.
            None => return self.refuse_untagged_drill_marker(host),
        };
        let has_upgrade = !self
            .request_header_lossy("upgrade")
            .unwrap_or_default()
            .trim()
            .is_empty();
        match upgrade_check(method, has_upgrade, self.is_websocket_upgrade()) {
            UpgradeCheck::Refuse => {
                info!(
                    "AI host {} {} with an Upgrade header refused (400)",
                    log_host(host),
                    method
                );
                self.stage_edge_raw(
                    DECIDED_BY_DEFAULT_BLOCK,
                    "block",
                    method,
                    host,
                    &self.request_header(":path").unwrap_or_default(),
                    self.request_header(":scheme").as_deref(),
                );
                self.send_http_response(
                    400,
                    vec![("content-type", "text/plain; charset=utf-8")],
                    Some(INVALID_UPGRADE_BODY),
                );
                return true;
            }
            UpgradeCheck::Untagged => {
                // A tagged GET upgrade with a body mode hangs (spike Q9): count it, tag nothing.
                self.metrics.record_ai_ws_unchecked();
                return self.refuse_untagged_drill_marker(host);
            }
            UpgradeCheck::Tag => {}
        }
        let ip = self.downstream_client_ip();
        self.set_http_request_header(AI_APP_HEADER, Some(&id));
        self.set_http_request_header(AI_FAIL_HEADER, Some(fail));
        self.set_http_request_header(CLIENT_IP_HEADER, Some(&ip));
        self.take_drill_marker(host)
    }

    /// Leak drill (ai_drill.rs): the marker never goes further. A verified one sets
    /// x-amastan-drill: ok (the drill twin routes to the loopback sink match on it); one that is
    /// present but does not verify is refused here with a local 403 (spec 13.2: nothing reaches a
    /// real vendor). Returns true when the request was answered here.
    fn take_drill_marker(&mut self, host: &str) -> bool {
        let marker = self.request_header_lossy(DRILL_MARKER_HEADER);
        self.set_http_request_header(DRILL_MARKER_HEADER, None);
        let now_s = hostcalls::get_current_time()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let decision = drill_decision(marker.as_deref(), self.drill_key.as_ref(), host, now_s);
        if decision == DrillDecision::Absent {
            return false;
        }
        info!(
            "AI drill marker {:?} host={}",
            decision,
            log_host(host)
        );
        if decision == DrillDecision::Verified {
            self.set_http_request_header(DRILL_OK_HEADER, Some("ok"));
            return false;
        }
        self.send_drill_refused();
        true
    }

    /// A non-CONNECT request that is not tagged for the AI guard: any `amastan-drill` header is
    /// refused with the same local 403, verified or not, and never forwarded to the site (spec 13.2).
    /// The drill twin routes to the loopback sink exist only for tagged traffic, so a verified marker
    /// here gets no route invented for it: it is refused too. Returns true when answered here.
    fn refuse_untagged_drill_marker(&mut self, host: &str) -> bool {
        let marker = self.request_header_lossy(DRILL_MARKER_HEADER);
        if untagged_drill_decision(marker.as_deref()) == DrillDecision::Absent {
            return false;
        }
        info!(
            "AI drill marker on an untagged request refused host={}",
            log_host(host)
        );
        self.send_drill_refused();
        true
    }

    fn send_drill_refused(&mut self) {
        let method = self
            .request_header(":method")
            .unwrap_or_else(|| "GET".into());
        let host = self
            .request_header_lossy(":authority")
            .unwrap_or_default();
        let path = self.request_header(":path").unwrap_or_default();
        self.stage_edge_raw(
            DECIDED_BY_DEFAULT_BLOCK,
            "block",
            &method,
            &host,
            &path,
            self.request_header(":scheme").as_deref(),
        );
        self.send_http_response(
            403,
            vec![
                ("content-type", "text/plain; charset=utf-8"),
                (DRILL_OK_HEADER, DRILL_REFUSED_VALUE),
            ],
            Some(DRILL_REFUSED_BODY),
        );
    }

    fn route_connect_to_bump(&mut self) {
        // Envoy's Wasm host clears the route cache on request header changes, so the
        // CONNECT route that matches this header (tls_bump_cluster) is selected.
        self.set_http_request_header(BUMP_HEADER, Some("1"));
    }

    fn handle_connect(
        &mut self,
        host: &str,
        url: &str,
        jwt_token: &str,
        traceparent: &str,
        tracestate: &str,
    ) -> Action {
        let domain = normalize_host(host);
        // W11-S05: a scoped host (or any host while the scoped set is unreadable) never reads or writes L2.
        self.scoped = self.snapshot.scoped_match(&domain);
        // Only this filter may choose the bump route.
        self.set_http_request_header(BUMP_HEADER, None);
        // W11-S05 round 2 (F2): an authority the edge cannot parse is refused here (the port-refusal answer); one
        // with userinfo is never decided here (no bypass, no local L1 block, no L2): the sidecar decides.
        // W11 (grok P3): the log line says the authority's byte length and parse-error class, never its bytes.
        let shape = match authority_check(host) {
            Ok(shape) => shape,
            Err(err) => {
                info!(
                    "CONNECT refused before classification: unparseable authority {}",
                    unparseable_authority_text(host, err)
                );
                self.stage_connect_edge(DECIDED_BY_PORT, "block", host);
                self.send_port_refused();
                return Action::Continue;
            }
        };
        let userinfo = shape == AuthorityShape::Userinfo;
        // W3-R1 r5/r8: CONNECT to the data TLS listener (SWG_DATA_IP / appeal_tls_connect_ip :8443)
        // for appeals / Preparing — tunnel, never inspect / bump. APPEAL_BYPASS_HOST is path-only.
        if !userinfo && appeal_tls_connect_bypass(host, &self.appeal_tls_connect_ip) {
            info!(
                "CONNECT appeal TLS listener bypass host={} port=8443",
                domain
            );
            self.finish_connect_tunnel(
                host,
                url,
                jwt_token,
                traceparent,
                tracestate,
                "allow",
                true,
                ConnectLocalPath::L2Allow,
                DECIDED_BY_SIDECAR,
            );
            return Action::Continue;
        }
        if self.snapshot.is_loaded() && !domain.is_empty() {
            let (local, hit_kind) = self.snapshot.lookup_l1_at(&domain, verdict_cache::now_ms());
            self.metrics.record_l1_hit(hit_kind);
            self.local_verdict = local;
            if local == LocalVerdict::Block && !connect_l1_block_is_local(shape, self.scoped) {
                // W11-S05 round 2 (F1): a group allow may lift an everyone block, so the sidecar decides (floor
                // first); if it cannot, the failure path still blocks (`FailureVerdict::L1Block`).
                info!(
                    "CONNECT L1 block deferred to sidecar host={} hit={:?} scoped={:?} userinfo={} snapshot_v={}",
                    domain,
                    hit_kind,
                    self.scoped,
                    userinfo,
                    self.snapshot.version()
                );
            } else if local == LocalVerdict::Block {
                info!(
                    "CONNECT blocked by L1 policy host={} hit={:?} snapshot_v={}",
                    domain,
                    hit_kind,
                    self.snapshot.version()
                );
                if self.tls_inspect && is_bump_host(host) {
                    // Show the block page inside the tunnel instead of a connection error.
                    // No /audit/tunnel on this path → edge decision only (CONNECT xor).
                    self.apply_connect_surviving_channel(
                        ConnectLocalPath::L1BlockInspectBump,
                        TunnelAuditOutcome::SkippedNoise,
                        DECIDED_BY_BLOCK_LIST,
                        "block",
                        host,
                    );
                    self.route_connect_to_bump();
                    return Action::Continue;
                }
                // Tunnel audit when possible; edge when skipped/failed (round 2 one-channel).
                self.finish_connect_tunnel(
                    host,
                    url,
                    jwt_token,
                    traceparent,
                    tracestate,
                    "block",
                    false,
                    ConnectLocalPath::L1BlockNoInspect,
                    DECIDED_BY_BLOCK_LIST,
                );
                self.send_local_block(LocalPage::Blocked);
                return Action::Continue;
            }
            if hit_kind == L1HitKind::SuffixAllow {
                info!(
                    "swg_l1_suffix_hit host={} enforce={} shadow={} snapshot_v={} connect=true",
                    domain,
                    self.enforce,
                    self.shadow,
                    self.snapshot.version()
                );
            }
            // E1: never L1-allow-skip CONNECT — SaaS RBI / isolation live in sidecar
            // (Tranco allow_exact would otherwise tunnel chatgpt.com before classify).
            if local == LocalVerdict::Allow {
                info!(
                    "CONNECT L1 allow deferred to sidecar host={} hit={:?} snapshot_v={}",
                    domain,
                    hit_kind,
                    self.snapshot.version()
                );
            }
        } else {
            self.local_verdict = LocalVerdict::Miss;
            self.metrics.record_l1_hit(L1HitKind::Miss);
        }

        // FA-070: CONNECT incurs two sidecar RTTs (policy pre-check + /classify/fast) — acceptable pilot tradeoff.
        let ja3_hash = self.extract_ja3_hash();
        // W2-A review P3-2: the key is bound to the port, so a cached allow for :443 never opens :22. An
        // unparseable port is the sidecar's to refuse; nothing is cached for it.
        let port = connect_port(host);
        self.l2_cache_domain = domain.clone();
        // W11-S05 round 2 (F2): a userinfo authority reads and writes no L2 key.
        self.l2_cache_key = match connect_l2_port(host) {
            Some(p) => verdict_cache::cache_key_for(
                &domain,
                Some(p),
                "CONNECT",
                &ja3_hash,
                self.snapshot.version(),
                &self.l2_unloaded_ns,
                self.snapshot.scoped_rev(),
            ),
            None => String::new(),
        };
        let client_ip = self.downstream_client_ip();
        if self.scoped.asks_sidecar() {
            info!(
                "CONNECT scoped host deferred to sidecar host={} scoped={:?} scoped_rev={}",
                domain,
                self.scoped,
                self.snapshot.scoped_rev()
            );
        }

        // With inspection on, the sidecar decides per CONNECT whether to inspect.
        // W4-H: CONNECT-deferred Allow cached under a timed allow must miss past allow_expires.
        let l2 = if !connect_reads_l2(self.tls_inspect, self.l2_cache_key.is_empty(), self.scoped) {
            None
        } else {
            verdict_cache::get(&self.l2_cache_key).and_then(|v| {
                honour_cached_verdict(v, &domain, &self.snapshot.allow_expires, verdict_cache::now_ms())
            })
        };
        if let Some(cached) = l2 {
            self.metrics.record_l2_hit();
            info!(
                "L2 shared cache hit host={} verdict={:?} connect=true",
                domain, cached
            );
            if cached == LocalVerdict::Block {
                self.finish_connect_tunnel(
                    host,
                    url,
                    jwt_token,
                    traceparent,
                    tracestate,
                    "block",
                    false,
                    ConnectLocalPath::L2Block,
                    DECIDED_BY_L2,
                );
                self.send_local_block(LocalPage::Blocked);
                return Action::Continue;
            }
            // Trust sidecar-verified allow verdicts in L2 (same as HTTP GET path),
            // except SaaS RBI hosts — isolation decisions must re-hit sidecar — and a port the
            // admin has since removed from the list (the bundle carries it; ≤ 5 s behind).
            if self.enforce
                && cached == LocalVerdict::Allow
                && !host_matches_saas_rbi(&domain, &self.saas_rbi_hosts)
                && port_allowed(port, &self.connect_ports)
            {
                info!(
                    "CONNECT L2 allow fast-path host={} snapshot_v={}",
                    domain,
                    self.snapshot.version()
                );
                self.finish_connect_tunnel(
                    host,
                    url,
                    jwt_token,
                    traceparent,
                    tracestate,
                    "allow",
                    false,
                    ConnectLocalPath::L2Allow,
                    DECIDED_BY_L2,
                );
                return Action::Continue;
            }
        }

        info!("Wasm CONNECT classify: host={} path=/classify/fast", log_url_host(url));
        let request_body = match serde_json::to_vec(&ClassifyRequest {
            url,
            ja3_hash: ja3_hash.as_str(),
            method: "CONNECT",
            jwt_token,
            client_ip: client_ip.as_str(),
            // A browser never shows an answer to CONNECT: no page, no language.
            accept_language: "",
        }) {
            Ok(body) => body,
            Err(e) => {
                info!("Failed to serialize CONNECT classify request: {}", e);
                self.handle_connect_sidecar_failure(host, url, jwt_token, traceparent, tracestate);
                return Action::Continue;
            }
        };

        self.pending_connect = Some(ConnectPendingCtx {
            host: host.to_string(),
            url: url.to_string(),
            jwt_token: jwt_token.to_string(),
            traceparent: traceparent.to_string(),
            tracestate: tracestate.to_string(),
        });

        match self.dispatch_classify_call(
            &request_body,
            traceparent,
            tracestate,
            "/classify/fast",
            Duration::from_secs(10),
            client_ip.as_str(),
        ) {
            Ok(call_id) => {
                self.pending_call = Some(call_id);
                Action::Pause
            }
            Err(e) => {
                info!("CONNECT classify dispatch failed: {:?}", e);
                self.pending_connect = None;
                self.handle_connect_sidecar_failure(host, url, jwt_token, traceparent, tracestate);
                Action::Continue
            }
        }
    }
}

impl Context for MyFilter {
    fn on_http_call_response(
        &mut self,
        token_id: u32,
        _num_headers: usize,
        body_size: usize,
        _num_trailers: usize,
    ) {
        let size = clamp_classify_body_size(body_size);
        let body = self.get_http_call_response_body(0, size);

        if Some(token_id) == self.async_dlp_tap_call {
            self.async_dlp_tap_call = None;
            if let Some(ref b) = body {
                info!("Async DLP body tap response");
                self.maybe_kill_upload_on_block(b, "dlp_tap");
            }
            return;
        }

        if Some(token_id) == self.async_tunnel_audit_call {
            self.async_tunnel_audit_call = None;
            let status = self
                .get_http_call_response_header_bytes(":status")
                .and_then(header_text)
                .unwrap_or_default();
            if status.starts_with('2') {
                info!("CONNECT tunnel audit ack");
                // Tunnel accepted: that is the surviving record — drop the edge fallback.
                if self.connect_edge_yields_to_tunnel {
                    self.pending_edge = None;
                    self.connect_edge_yields_to_tunnel = false;
                }
            } else {
                info!("CONNECT tunnel audit HTTP {} — keeping edge record", status);
                self.connect_edge_yields_to_tunnel = false;
                // Sidecar rejected/timed out the audit → mark edge degraded for Activity.
                if let Some(ref mut pe) = self.pending_edge {
                    pe.decided_by = DECIDED_BY_DEGRADED.to_string();
                }
            }
            return;
        }

        if Some(token_id) == self.block_page_call {
            self.block_page_call = None;
            let status = self
                .get_http_call_response_header_bytes(":status")
                .and_then(header_text)
                .unwrap_or_default();
            match body.as_deref().and_then(|b| page_from_response(&status, b)) {
                Some(page) => self.send_block_page(&page),
                None => {
                    info!("block page call HTTP {:?}: local page", status);
                    self.send_local_block(LocalPage::Blocked);
                }
            }
            return;
        }

        if Some(token_id) != self.pending_call {
            info!(
                "Ignoring stale http call response token={} pending={:?} async_dlp={:?}",
                token_id, self.pending_call, self.async_dlp_tap_call
            );
            return;
        }
        self.pending_call = None;
        if let Some(ref b) = body {
            self.cache_verdict_from_body(b);
            self.process_sidecar_response_body(b);
        } else {
            self.handle_sidecar_failure("empty response body");
        }
    }
}

impl HttpContext for MyFilter {
    fn on_http_request_headers(&mut self, _num_headers: usize, end_of_stream: bool) -> Action {
        let method = self.request_header(":method").unwrap_or_default();
        let host = self
            .request_header_lossy(":authority")
            .unwrap_or_default();
        if self.strip_and_tag_ai(&method, &host) {
            return Action::Pause;
        }
        let path = self.request_header(":path").unwrap_or_default();
        // W11 (CTO ruling W11 S5): the filter's own token only; the client's Authorization is never read.
        let jwt_owned = self.classify_jwt.clone();
        let jwt_token = jwt_owned.as_str();
        let traceparent = self
            .request_header("traceparent")
            .unwrap_or_default();
        let tracestate = self
            .request_header("tracestate")
            .unwrap_or_default();

        let scheme = self.request_header(":scheme");
        // W11-S05 round 2 (F2): the sidecar decides on the true host; userinfo never goes into the URL (or a log).
        // W11 round 2: an authority the edge cannot parse goes into no body: the placeholder.
        let url = build_classify_url(scheme.as_deref(), &method, body_authority(&host), &path);

        if method == "CONNECT" {
            return self.handle_connect(&host, &url, jwt_token, &traceparent, &tracestate);
        }

        // W11-S05 round 2 (CTO addition 3): with enforce on, a mismatch is planned by `plan_sni_mismatch` (the
        // sidecar decides on the authority the upstream uses; never an L1 allow, never cached; either name on the
        // block list: blocked). The shipped listeners terminate no TLS in Envoy, so the SNI property is empty there
        // (the TLS bump refuses a Host that differs from its SNI with 421 before Envoy sees the request).
        let mismatch_sni = self.host_fronting_mismatch(&host).then(|| self.tls_sni_host());
        if let Some(sni) = mismatch_sni.as_deref() {
            info!(
                "Host/SNI mismatch authority={} sni={} enforce={}",
                log_host(&host),
                log_host(sni),
                self.enforce
            );
            if self.enforce {
                // FA-063: the sidecar answers with its signed appeal block_html (plan_sni_mismatch below).
            } else {
                self.stage_edge_raw(
                    DECIDED_BY_DEFAULT_BLOCK,
                    "block",
                    &method,
                    &host,
                    &path,
                    scheme.as_deref(),
                );
                return self.send_edge_block(PAGE_REASON_DEFAULT, &url);
            }
        }

        // F-005 / P3-4: the order of checks is request_plan's (exceptions, port list, L1, L2, static
        // asset, then the sidecar with the request held).
        let domain = normalize_host(&host);
        let ja3_hash = self.extract_ja3_hash();
        let l2_static_key = verdict_cache::cache_key_for(
            &domain,
            l2_key_port(&host, scheme.as_deref()),
            &l2_static_method(&method),
            &ja3_hash,
            self.snapshot.version(),
            &self.l2_unloaded_ns,
            self.snapshot.scoped_rev(),
        );
        let l2_key = verdict_cache::cache_key_for(
            &domain,
            l2_key_port(&host, scheme.as_deref()),
            &method,
            &ja3_hash,
            self.snapshot.version(),
            &self.l2_unloaded_ns,
            self.snapshot.scoped_rev(),
        );
        let upgrade = !self
            .request_header_lossy("upgrade")
            .unwrap_or_default()
            .trim()
            .is_empty();
        let content_length = self.request_header("content-length");
        let request = PlainRequest {
            method: &method,
            path: &path,
            authority: &host,
            scheme: scheme.as_deref(),
            upgrade,
            content_length: content_length.as_deref(),
            chunked: self.is_chunked(),
        };
        let edge = EdgePolicy {
            snapshot: &self.snapshot,
            http_ports: &self.http_ports,
            enforce: self.enforce,
            appeal_bypass_host: &self.appeal_bypass_host,
            appeal_tls_connect_ip: &self.appeal_tls_connect_ip,
            saas_rbi_hosts: &self.saas_rbi_hosts,
            now_ms: verdict_cache::now_ms(),
        };
        let plan = match mismatch_sni.as_deref() {
            Some(sni) => plan_sni_mismatch(&request, &edge, sni),
            None => plan_plain_request(
                &request,
                &edge,
                || {
                    verdict_cache::get(&l2_key).and_then(|v| {
                        honour_cached_verdict(v, &domain, &self.snapshot.allow_expires, edge.now_ms)
                    })
                },
                || {
                    verdict_cache::get(&l2_static_key).and_then(|v| {
                        honour_cached_verdict(v, &domain, &self.snapshot.allow_expires, edge.now_ms)
                    })
                },
            ),
        };
        // Why a cached verdict was cached (W2-PF4 for the block page; W2-PF10 for the Activity row).
        let l2_cached = match plan.decision {
            Decision::L2Block => Some(LocalVerdict::Block),
            Decision::L2Allow => Some(LocalVerdict::Allow),
            _ => None,
        };
        let l2_reason = l2_cached.and_then(|want| {
            [&l2_key, &l2_static_key].into_iter().find_map(|k| match verdict_cache::get_entry(k) {
                Some((v, reason, _)) if v == want => reason,
                _ => None,
            })
        });
        let l2_block_reason = if plan.decision == Decision::L2Block { l2_reason.clone() } else { None };
        self.scoped = plan.scoped;
        if plan.scoped.asks_sidecar() {
            info!(
                "Scoped host held for the sidecar host={} scoped={:?} scoped_rev={}",
                domain,
                plan.scoped,
                self.snapshot.scoped_rev()
            );
        }
        self.l2_cache_domain = domain.clone();
        // W11-S05 round 2 (F2): a userinfo authority writes no L2 key (and the plan read none).
        self.l2_cache_key = plain_l2_write_key(&plan, l2_key, l2_static_key);
        self.note_l1(&domain, plan.l1, plan.decision);
        self.stage_plain_edge(
            plan.decision,
            plan.l1,
            &method,
            &host,
            &path,
            scheme.as_deref(),
        );
        if let Some(pending) = self.pending_edge.as_mut() {
            pending.cached_from = l2_reason;
        }

        match plan.decision {
            Decision::Exception => {
                info!(
                    "Appeal POST, inspection CRL or lab benchmark exception: {} host={}",
                    method,
                    log_url_host(&url)
                );
                Action::Continue
            }
            Decision::RefusePort => {
                info!(
                    "Refused before classification ({}): {} host={}",
                    PORT_NOT_ALLOWED,
                    method,
                    log_url_host(&url)
                );
                self.send_port_refused();
                Action::Continue
            }
            Decision::L1Block => self.send_edge_block(PAGE_REASON_BLOCK_LIST, &url),
            Decision::L1Allow => {
                self.arm_stream_tap(
                    end_of_stream,
                    &method,
                    &url,
                    jwt_token,
                    &traceparent,
                    &tracestate,
                );
                Action::Continue
            }
            Decision::L2Block | Decision::L2Allow => {
                self.metrics.record_l2_hit();
                info!(
                    "L2 shared cache hit host={} decision={:?}",
                    domain, plan.decision
                );
                if plan.decision == Decision::L2Block {
                    // Why the sidecar blocked, kept with the cached verdict (W2-PF4).
                    let reason = l2_block_reason.unwrap_or_else(|| PAGE_REASON_CACHED.to_string());
                    return self.send_edge_block(&reason, &url);
                }
                self.arm_stream_tap(
                    end_of_stream,
                    &method,
                    &url,
                    jwt_token,
                    &traceparent,
                    &tracestate,
                );
                Action::Continue
            }
            Decision::Classify {
                large_upload,
                static_policy,
            } => self.classify_and_hold(
                large_upload,
                static_policy,
                end_of_stream,
                &method,
                &url,
                &ja3_hash,
                jwt_token,
                &traceparent,
                &tracestate,
            ),
        }
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        self.tap_request_body(body_size, end_of_stream);
        body_action(self.pending_call.is_some() || self.block_page_call.is_some())
    }

    fn on_log(&mut self) {
        self.enqueue_pending_edge_on_log();
    }
}

impl MyFilter {
    /// DLP body tap (detect-and-alert) of the first chunk: asynchronous, never decides the request.
    fn tap_request_body(&mut self, body_size: usize, end_of_stream: bool) {
        if !self.upload_tap_active || self.upload_tap_sent || body_size == 0 {
            return;
        }

        const MAX_TAP: usize = 4096;
        let to_read = body_size.min(MAX_TAP);
        let chunk = self.get_http_request_body(0, to_read);
        let Some(chunk) = chunk else {
            return;
        };

        self.upload_tap_sent = true;
        self.metrics.record_upload_body_tap();
        let chunk_b64 = BASE64_STANDARD.encode(chunk);
        let tap_body = match serde_json::to_vec(&DlpTapRequest {
            url: self.tap_url.as_str(),
            method: self.tap_method.as_str(),
            chunk_b64: chunk_b64.as_str(),
            offset: 0,
            eof: end_of_stream,
            jwt_token: self.tap_jwt.as_str(),
        }) {
            Ok(body) => body,
            Err(e) => {
                info!("DLP tap serialize failed: {}", e);
                return;
            }
        };

        let traceparent = self.tap_traceparent.clone();
        let tracestate = self.tap_tracestate.clone();
        match self.dispatch_dlp_tap_call(&tap_body, traceparent.as_str(), tracestate.as_str()) {
            Ok(call_id) => {
                if self.dlp_tap_redis_stream {
                    info!(
                        "DLP body tap enqueued to Redis stream ({} bytes, eof={})",
                        to_read, end_of_stream
                    );
                } else {
                    self.async_dlp_tap_call = Some(call_id);
                    info!(
                        "DLP body tap dispatched ({} bytes, eof={})",
                        to_read, end_of_stream
                    );
                }
            }
            Err(e) => {
                info!("DLP tap dispatch failed (non-fatal): {:?}", e);
            }
        }
    }
}

#[cfg(test)]
mod bundle_response_tests {
    use super::*;

    // The response parse path, and (bare_root below) apply_fetched_bundle itself, which makes no host call.
    #[test]
    fn response_carries_ai_guard_even_when_the_version_is_unchanged() {
        let body = br#"{"version":5,"bundle":{},"ai_guard":{"enabled":true,"apps":[{"id":"x","hosts":["x.test"],"fail_mode":"open"}]}}"#;
        let r: EdgePolicyBundleResponse = serde_json::from_slice(body).unwrap();
        let apps = bundle_ai_apps(r.ai_guard.as_ref()).unwrap();
        assert_eq!(apps.len(), 1);
        assert!(!apps[0].fail_closed);
    }

    /// A Root with no host behind it: apply_fetched_bundle makes no host call. W11: also the root the fake-host
    /// tests configure (`no_client_auth_tests.rs`).
    pub(crate) fn bare_root(drill_key: Option<[u8; 32]>) -> Root {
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
            drill_key,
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
            record_ids: Rc::new(RefCell::new(RecordIdGen::with_prefix(
                RecordIdGen::seed_prefix(b"bare-root-test"),
            ))),
        }
    }

    fn minimal_policy_bundle_json(version: u64, block: &[&str]) -> String {
        let mut out = b"SWGSUF1\0".to_vec();
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(std::iter::repeat_n(0u8, 14));
        let suffix = base64::engine::general_purpose::STANDARD.encode(&out);
        serde_json::json!({
            "version": version,
            "suffix_b64": suffix,
            "block_exact": block,
        })
        .to_string()
    }

    /// The drill key comes from the static plugin config only (it never travels in the bundle):
    /// a refreshed ai_guard without one, or even with one, leaves the static key as it was.
    #[test]
    fn a_bundle_refresh_never_touches_the_static_drill_key() {
        let mut root = bare_root(Some([0x0f; 32]));
        root.apply_fetched_bundle(br#"{"version":5,"bundle":{},"ai_guard":{"enabled":true,"apps":[{"id":"x","hosts":["x.test"],"fail_mode":"open"}]}}"#);
        assert_eq!(root.ai_apps.len(), 1, "the app list is refreshed");
        assert_eq!(root.drill_key, Some([0x0f; 32]));
        root.apply_fetched_bundle(br#"{"version":6,"bundle":{},"ai_guard":{"enabled":false}}"#);
        assert!(root.ai_apps.is_empty());
        assert_eq!(root.drill_key, Some([0x0f; 32]));
        let forged = format!(
            r#"{{"version":7,"bundle":{{}},"ai_guard":{{"enabled":true,"apps":[],"drill_key":"{}"}}}}"#,
            "ff".repeat(32)
        );
        root.apply_fetched_bundle(forged.as_bytes());
        assert_eq!(root.drill_key, Some([0x0f; 32]));
        let mut keyless = bare_root(None);
        keyless.apply_fetched_bundle(forged.as_bytes());
        assert_eq!(keyless.drill_key, None, "a bundle never adds a key either");
    }

    /// W2-B1 (review P3-4): the port list for plain HTTP and upgrades rides on the 60 s refresh, like
    /// ai_guard (an unchanged L1 version does not skip it). A missing or bad list keeps the current one.
    #[test]
    fn a_bundle_refresh_carries_the_port_list() {
        let mut root = bare_root(None);
        assert_eq!(
            *root.http_ports,
            vec![80, 443],
            "until a bundle says otherwise: 80 and 443 only"
        );
        assert!(
            root.apply_fetched_bundle(br#"{"version":5,"bundle":{},"http_ports":[443,8443,80]}"#)
        );
        assert_eq!(*root.http_ports, vec![80, 443, 8443]);
        assert!(root.apply_fetched_bundle(br#"{"version":5,"bundle":{},"http_ports":["8443"]}"#));
        assert_eq!(
            *root.http_ports,
            vec![80, 443, 8443],
            "a bad list keeps the current one"
        );
        assert!(root.apply_fetched_bundle(br#"{"version":5,"bundle":{}}"#));
        assert_eq!(
            *root.http_ports,
            vec![80, 443, 8443],
            "no list keeps the current one"
        );
    }

    #[test]
    fn response_without_or_with_null_ai_guard_keeps_the_list() {
        let a: EdgePolicyBundleResponse =
            serde_json::from_slice(br#"{"version":1,"bundle":{}}"#).unwrap();
        assert!(bundle_ai_apps(a.ai_guard.as_ref()).is_none());
        let b: EdgePolicyBundleResponse =
            serde_json::from_slice(br#"{"version":1,"bundle":{},"ai_guard":null}"#).unwrap();
        assert!(bundle_ai_apps(b.ai_guard.as_ref()).is_none());
    }

    /// Port lists ride on every successful bundle response; L1 snapshot is optional in the payload.
    #[test]
    fn a_ports_only_bundle_with_no_snapshot_keeps_l1_unloaded() {
        let mut root = bare_root(None);
        assert!(!root.snapshot.is_loaded());
        assert!(root.apply_fetched_bundle(
            br#"{"version":0,"bundle":null,"http_ports":[80,443,2222],"connect_ports":[443,8443]}"#
        ));
        assert_eq!(*root.http_ports, vec![80, 443, 2222]);
        assert_eq!(*root.connect_ports, vec![443, 8443]);
        assert!(!root.snapshot.is_loaded());
        assert_eq!(root.bundle_version, 0);
    }

    #[test]
    fn a_bundle_with_a_snapshot_loads_when_l1_was_not_preloaded() {
        let mut root = bare_root(None);
        let inner = minimal_policy_bundle_json(10, &["evil.test"]);
        let body = format!(r#"{{"version":10,"bundle":{inner},"http_ports":[80,443]}}"#);
        assert!(root.apply_fetched_bundle(body.as_bytes()));
        assert_eq!(root.bundle_version, 10);
        assert!(root.snapshot.is_loaded());
        let (v, _) = root.snapshot.lookup_l1("evil.test");
        assert_eq!(v, LocalVerdict::Block);
    }

    /// F-106 (Wasm): a lagging sidecar must not regress snapshot version or port lists in the bundle.
    #[test]
    fn a_regressive_bundle_version_keeps_the_current_snapshot_and_ports() {
        let mut root = bare_root(None);
        let inner10 = minimal_policy_bundle_json(10, &["evil.test"]);
        let fetch10 = format!(r#"{{"version":10,"bundle":{inner10},"http_ports":[80,443]}}"#);
        assert!(root.apply_fetched_bundle(fetch10.as_bytes()));
        assert_eq!(root.bundle_version, 10);
        let (v10, _) = root.snapshot.lookup_l1("evil.test");
        assert_eq!(v10, LocalVerdict::Block);

        let inner8 = minimal_policy_bundle_json(8, &[]);
        let stale = format!(r#"{{"version":8,"bundle":{inner8},"http_ports":[80,443,2222]}}"#);
        assert!(
            root.apply_fetched_bundle(stale.as_bytes()),
            "a parseable 200 ends the fast bundle retry even when content is stale"
        );
        assert_eq!(root.bundle_version, 10, "stale v8 must not replace v10");
        assert_eq!(
            *root.http_ports,
            vec![80, 443],
            "stale bundle must not change http_ports"
        );
        let (still, _) = root.snapshot.lookup_l1("evil.test");
        assert_eq!(still, LocalVerdict::Block);

        let inner11 = minimal_policy_bundle_json(11, &[]);
        let fetch11 = format!(r#"{{"version":11,"bundle":{inner11}}}"#);
        assert!(root.apply_fetched_bundle(fetch11.as_bytes()));
        assert_eq!(root.bundle_version, 11);
    }

    /// P4: outer ``version: 0`` is ports-only; embedded snapshots must not regress a loaded L1.
    #[test]
    fn outer_version_zero_ignores_bundle_and_never_downgrades_snapshot() {
        let mut root = bare_root(None);
        let inner10 = minimal_policy_bundle_json(10, &["evil.test"]);
        let fetch10 = format!(r#"{{"version":10,"bundle":{inner10},"http_ports":[80,443]}}"#);
        assert!(root.apply_fetched_bundle(fetch10.as_bytes()));
        assert_eq!(root.bundle_version, 10);

        let inner_trap = minimal_policy_bundle_json(0, &[]);
        let trap = format!(r#"{{"version":0,"bundle":{inner_trap},"http_ports":[80,443]}}"#);
        assert!(root.apply_fetched_bundle(trap.as_bytes()));
        assert_eq!(root.bundle_version, 10);
        let (v, _) = root.snapshot.lookup_l1("evil.test");
        assert_eq!(v, LocalVerdict::Block);

        assert!(root.apply_fetched_bundle(br#"{"version":0,"bundle":null,"http_ports":[80,443]}"#));
        assert_eq!(root.bundle_version, 10);

        let inner8 = minimal_policy_bundle_json(8, &[]);
        let stale = format!(r#"{{"version":8,"bundle":{inner8},"http_ports":[80,443,2222]}}"#);
        assert!(root.apply_fetched_bundle(stale.as_bytes()));
        assert_eq!(root.bundle_version, 10);
        assert_eq!(*root.http_ports, vec![80, 443]);

        assert!(root.apply_fetched_bundle(br#"{"version":0,"bundle":null}"#));
        assert_eq!(root.bundle_version, 10);

        let inner11 = minimal_policy_bundle_json(11, &[]);
        let fetch11 = format!(r#"{{"version":11,"bundle":{inner11}}}"#);
        assert!(root.apply_fetched_bundle(fetch11.as_bytes()));
        assert_eq!(root.bundle_version, 11);
    }

    /// W4-OBS B08: gauge moves only after a successful snapshot swap; parse failure leaves it alone.
    #[test]
    fn policy_applied_gauge_set_on_swap_unchanged_when_bundle_json_fails_to_parse() {
        let mut root = bare_root(None);
        let inner = minimal_policy_bundle_json(10, &["evil.test"]);
        let body = format!(r#"{{"version":10,"bundle":{inner}}}"#);
        assert!(root.apply_fetched_bundle(body.as_bytes()));
        assert_eq!(root.bundle_version, 10);
        assert_eq!(
            root.metrics.policy_applied_version_for_test(),
            10,
            "gauge must record the applied snapshot version after a successful swap"
        );

        let before = root.metrics.policy_applied_version_for_test();
        assert!(!root.apply_fetched_bundle(b"NOT-JSON{{{"));
        assert_eq!(
            root.metrics.policy_applied_version_for_test(),
            before,
            "gauge must not change when the fetched bundle fails to parse"
        );
        assert_eq!(root.bundle_version, 10);
    }

    /// A well-formed bundle body ends the 1 s tick even when the sidecar omits port lists (the filter keeps 80/443).
    #[test]
    fn a_well_formed_bundle_without_port_lists_is_still_a_successful_fetch() {
        let mut root = bare_root(None);
        assert_eq!(*root.http_ports, vec![80, 443]);
        assert!(root.apply_fetched_bundle(br#"{"version":0,"bundle":null}"#));
        assert_eq!(*root.http_ports, vec![80, 443]);
    }

    #[test]
    fn bundle_connect_port_lists_reject_more_than_64_entries() {
        let many: Vec<u64> = (1..=65).collect();
        assert!(parse_connect_ports(&serde_json::json!(many)).is_none());
    }

    // ---- W11-S05: the scoped set through apply_fetched_bundle (gauges, revision, rejected bundles).

    fn scoped_bundle(version: u64, extra: serde_json::Value) -> String {
        let inner: serde_json::Value =
            serde_json::from_str(&minimal_policy_bundle_json(version, &["evil.test"])).unwrap();
        let inner = crate::scoped_tests::merged(&inner, &extra);
        format!(r#"{{"version":{version},"bundle":{inner}}}"#)
    }

    fn scoped_extra(rev: u64) -> serde_json::Value {
        serde_json::json!({
            "scoped_exact_b64": crate::scoped_tests::exact_b64(&["scoped.test"]),
            "scoped_suffix": ["corp.test"],
            "scoped_rev": rev,
            "scoped_fallback": {"scoped.test": "allow"},
        })
    }

    fn scoped(root: &Root, host: &str) -> ScopedMatch {
        root.snapshot.scoped_match(&normalize_host(host))
    }

    #[test]
    fn a_bundle_with_a_scoped_set_reports_the_capability_and_its_revision() {
        let mut root = bare_root(None);
        assert!(root.apply_fetched_bundle(scoped_bundle(10, scoped_extra(7)).as_bytes()));
        assert_eq!(root.bundle_version, 10);
        assert_eq!(scoped(&root, "scoped.test"), ScopedMatch::Scoped);
        assert_eq!(scoped(&root, "a.corp.test"), ScopedMatch::Scoped);
        assert_eq!(root.metrics.scoped.for_test(), (1, 7, 0), "supported, scoped_rev, unreadable");
        // A bundle without scoped fields: supported, revision 0, readable.
        let mut plain = bare_root(None);
        assert!(plain.apply_fetched_bundle(scoped_bundle(10, serde_json::json!({})).as_bytes()));
        assert_eq!(plain.metrics.scoped.for_test(), (1, 0, 0));
    }

    #[test]
    fn a_new_scoped_rev_moves_the_l2_key_space() {
        let mut root = bare_root(None);
        assert!(root.apply_fetched_bundle(scoped_bundle(10, scoped_extra(7)).as_bytes()));
        let key = |r: &Root| {
            verdict_cache::cache_key_at("unlisted.test", None, "GET", "", r.snapshot.version(), r.snapshot.scoped_rev())
        };
        let before = key(&root);
        assert!(root.apply_fetched_bundle(scoped_bundle(11, scoped_extra(8)).as_bytes()));
        assert_eq!(root.snapshot.scoped_rev(), 8);
        assert_ne!(key(&root), before);
        assert_eq!(root.metrics.scoped.for_test(), (1, 8, 0));
    }

    #[test]
    fn a_malformed_scoped_field_applies_the_lists_and_fails_the_scoped_set_closed() {
        let mut root = bare_root(None);
        let bad = serde_json::json!({"scoped_suffix": ["corp.test"], "scoped_rev": "7"});
        assert!(root.apply_fetched_bundle(scoped_bundle(10, bad).as_bytes()));
        assert_eq!(root.bundle_version, 10, "the bundle applies, as a bad exact_b64 does today");
        assert_eq!(root.snapshot.lookup_l1("evil.test").0, LocalVerdict::Block);
        assert_eq!(root.snapshot.scoped_unreadable(), Some(ScopedUnreadable::Rev));
        assert_eq!(scoped(&root, "unlisted.test"), ScopedMatch::Unreadable);
        assert_eq!(root.metrics.scoped.for_test(), (1, 0, ScopedUnreadable::Rev.code()));
    }

    #[test]
    fn a_rejected_bundle_with_a_scoped_set_keeps_the_last_l1_and_fails_the_scoped_set_closed() {
        let mut root = bare_root(None);
        assert!(root.apply_fetched_bundle(scoped_bundle(10, scoped_extra(7)).as_bytes()));
        // No suffix_b64: rejected as a whole (today), the last good L1 stays...
        let rejected = format!(
            r#"{{"version":11,"bundle":{}}}"#,
            serde_json::json!({"version": 11, "block_exact": ["new.test"], "scoped_rev": 8, "scoped_suffix": ["x.test"]})
        );
        assert!(root.apply_fetched_bundle(rejected.as_bytes()));
        assert_eq!(root.bundle_version, 10);
        assert_eq!(root.snapshot.lookup_l1("evil.test").0, LocalVerdict::Block);
        assert_eq!(root.snapshot.lookup_l1("new.test").0, LocalVerdict::Miss);
        // ...but its scoped set is unknown: every host goes to the sidecar.
        assert_eq!(root.snapshot.scoped_unreadable(), Some(ScopedUnreadable::BundleRejected));
        assert_eq!(scoped(&root, "unlisted.test"), ScopedMatch::Unreadable);
        assert_eq!(root.metrics.scoped.for_test(), (1, 0, ScopedUnreadable::BundleRejected.code()));
        // The same rejected bundle again changes nothing; the next good bundle reads again.
        assert!(root.apply_fetched_bundle(rejected.as_bytes()));
        assert_eq!(root.snapshot.scoped_unreadable(), Some(ScopedUnreadable::BundleRejected));
        assert!(root.apply_fetched_bundle(scoped_bundle(12, scoped_extra(9)).as_bytes()));
        assert_eq!(root.snapshot.scoped_unreadable(), None);
        assert_eq!(root.metrics.scoped.for_test(), (1, 9, 0));
    }

    #[test]
    fn a_rejected_bundle_without_a_scoped_set_is_handled_as_today() {
        let mut root = bare_root(None);
        assert!(root.apply_fetched_bundle(scoped_bundle(10, scoped_extra(7)).as_bytes()));
        let rejected = format!(
            r#"{{"version":11,"bundle":{}}}"#,
            serde_json::json!({"version": 11, "block_exact": ["new.test"]})
        );
        assert!(root.apply_fetched_bundle(rejected.as_bytes()));
        assert_eq!(root.bundle_version, 10);
        assert_eq!(root.snapshot.scoped_unreadable(), None);
        assert_eq!(root.snapshot.scoped_rev(), 7, "the last good scoped set stays with the last good L1");
        assert_eq!(scoped(&root, "scoped.test"), ScopedMatch::Scoped);
    }

    // W11-S05 round 2 (F3): each configure draws its own L2 namespace for the unloaded window.
    #[test]
    fn each_unloaded_window_has_its_own_l2_namespace_and_a_loaded_bundle_keeps_todays_key() {
        let mut root = bare_root(None);
        let key = |r: &Root| {
            verdict_cache::cache_key_for(
                "unlisted.test",
                None,
                "GET",
                "",
                r.snapshot.version(),
                &r.l2_unloaded_ns,
                r.snapshot.scoped_rev(),
            )
        };
        root.begin_unloaded_l2_window();
        let first = key(&root);
        assert_eq!(key(&root), first, "the same within a window");
        assert!(!first.ends_with(":v0"), "never the shared v0 namespace: {first}");
        // An LDS reload is a new configure: a new window, so the first window's entries are not read.
        root.begin_unloaded_l2_window();
        assert_ne!(key(&root), first);
        // A loaded bundle's key is exactly today's, whatever the window.
        assert!(root.apply_fetched_bundle(scoped_bundle(10, serde_json::json!({})).as_bytes()));
        assert_eq!(key(&root), verdict_cache::cache_key("unlisted.test", None, "GET", "", 10));
        root.begin_unloaded_l2_window();
        assert_eq!(key(&root), verdict_cache::cache_key("unlisted.test", None, "GET", "", 10));
    }

    // W11-S05 round 2 (F5): a bundle answer over the fetch limit is told apart from a transport error.
    #[test]
    fn a_bundle_answer_over_the_limit_is_not_read_and_raises_the_gauge_until_a_good_answer() {
        use crate::policy_snapshot::{bundle_body_over_limit, MAX_BUNDLE_FETCH_BODY};
        assert!(!bundle_body_over_limit(MAX_BUNDLE_FETCH_BODY));
        assert!(bundle_body_over_limit(MAX_BUNDLE_FETCH_BODY + 1));
        let mut root = bare_root(None);
        assert!(root.apply_fetched_bundle(scoped_bundle(10, scoped_extra(7)).as_bytes()));
        assert_eq!(root.metrics.bundle_over_limit.for_test(), 0);
        let in_flight = |r: &mut Root| {
            r.bundle_fetch_inflight = true;
            r.bundle_fetch_token = Some(3);
        };
        // At the limit, and an empty answer (the transport-error path): read as today, no gauge.
        for size in [MAX_BUNDLE_FETCH_BODY, 0] {
            in_flight(&mut root);
            assert!(!root.note_bundle_body_size(size), "{size}");
            assert_eq!(root.metrics.bundle_over_limit.for_test(), 0, "{size}");
            assert!(root.bundle_fetch_inflight, "{size}: the answer is still read");
        }
        // Over: not read; the last bundle stays; the gauge is 1; the fetch slot is free for the next tick.
        in_flight(&mut root);
        assert!(root.note_bundle_body_size(MAX_BUNDLE_FETCH_BODY + 1));
        assert_eq!(root.metrics.bundle_over_limit.for_test(), 1);
        assert_eq!((root.bundle_version, root.snapshot.scoped_rev()), (10, 7));
        assert_eq!((root.bundle_fetch_inflight, root.bundle_fetch_token), (false, None));
        assert!(root.note_bundle_body_size(usize::MAX));
        // A broken answer (cut or bad JSON) is a different failure and does not clear it...
        assert!(!root.apply_fetched_bundle(br#"{"version":11,"bundle":{"suffix_b64""#));
        assert_eq!(root.metrics.bundle_over_limit.for_test(), 1);
        // ...a well-formed answer, read whole, does.
        assert!(root.apply_fetched_bundle(scoped_bundle(11, scoped_extra(8)).as_bytes()));
        assert_eq!(root.metrics.bundle_over_limit.for_test(), 0);
        assert_eq!(root.bundle_version, 11);
    }
}
