//! Envoy Proxy-Wasm HTTP filter for AI-driven URL classification.
//!
//! Intercepts downstream HTTP requests, applies bypass rules (CONNECT tunnels,
//! WebSocket upgrades, static assets), optional local policy snapshot lookup,
//! and dispatches an async POST to the sidecar `/classify` cluster when needed.

mod policy_snapshot;
mod verdict_cache;

use log::{info, warn};
use policy_snapshot::{
    appeal_path_bypass, build_classify_url, classify_verdict_action, classify_verdict_to_local,
    clamp_classify_body_size, l1_hit_kind_metric_label, local_verdict_header, normalize_host,
    parse_license_fault_html, ClassifyVerdictAction, L1HitKind, LocalVerdict, PolicySnapshot,
    parse_plugin_config,
};
use proxy_wasm::hostcalls;
use proxy_wasm::types::MetricType;
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use serde::{Deserialize, Serialize};
use std::rc::Rc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

struct WasmMetrics {
    l1_suffix: u32,
    l1_exact: u32,
    l1_bloom: u32,
    l1_miss: u32,
    l2_shared_hit: u32,
    upload_fast_path: u32,
    upload_body_tap: u32,
    upload_async_block_kill: u32,
    dlp_tap_block_kill: u32,
    fail_open: u32,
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
            upload_async_block_kill: define_counter("swg_wasm_upload_async_block_kill_total"),
            dlp_tap_block_kill: define_counter("swg_wasm_dlp_tap_block_kill_total"),
            fail_open: define_counter("swg_wasm_fail_open_total"),
        }
    }

    fn record_l1_hit(&self, kind: L1HitKind) {
        let label = l1_hit_kind_metric_label(kind);
        info!("swg_l1_hit_total kind={}", label);
        let metric_id = match kind {
            L1HitKind::Miss => self.l1_miss,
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

    fn record_l2_hit(&self) {
        increment_counter(self.l2_shared_hit);
    }

    fn record_upload_fast_path(&self) {
        increment_counter(self.upload_fast_path);
    }

    fn record_upload_body_tap(&self) {
        increment_counter(self.upload_body_tap);
    }

    fn record_upload_async_block_kill(&self) {
        increment_counter(self.upload_async_block_kill);
    }

    fn record_dlp_tap_block_kill(&self) {
        increment_counter(self.dlp_tap_block_kill);
    }
}

fn define_counter(name: &str) -> u32 {
    hostcalls::define_metric(MetricType::Counter, name).unwrap_or(0)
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
    classify_jwt: String,
    upload_body_tap: bool,
    upload_verify_kill: bool,
    snapshot: Rc<PolicySnapshot>,
    metrics: Rc<WasmMetrics>,
}

struct MyFilter {
    context_id: u32,
    pending_call: Option<u32>,
    async_classify_call: Option<u32>,
    async_dlp_tap_call: Option<u32>,
    l2_cache_key: String,
    snapshot: Rc<PolicySnapshot>,
    shadow: bool,
    enforce: bool,
    fail_open: bool,
    appeal_bypass_host: String,
    classify_jwt: String,
    upload_body_tap: bool,
    upload_verify_kill: bool,
    upload_tap_active: bool,
    upload_tap_sent: bool,
    tap_url: String,
    tap_method: String,
    tap_jwt: String,
    tap_traceparent: String,
    tap_tracestate: String,
    metrics: Rc<WasmMetrics>,
    local_verdict: LocalVerdict,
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
            classify_jwt: String::new(),
            upload_body_tap: true,
            upload_verify_kill: true,
            snapshot: Rc::new(PolicySnapshot::empty()),
            metrics: Rc::new(WasmMetrics::register()),
        })
    });
}

impl Context for Root {}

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
                self.classify_jwt = parsed.classify_jwt;
                self.upload_body_tap = parsed.upload_body_tap;
                self.upload_verify_kill = parsed.upload_verify_kill;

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
        true
    }

    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(MyFilter {
            context_id,
            pending_call: None,
            async_classify_call: None,
            async_dlp_tap_call: None,
            l2_cache_key: String::new(),
            snapshot: Rc::clone(&self.snapshot),
            shadow: self.shadow,
            enforce: self.enforce,
            fail_open: self.fail_open,
            appeal_bypass_host: self.appeal_bypass_host.clone(),
            classify_jwt: self.classify_jwt.clone(),
            upload_body_tap: self.upload_body_tap,
            upload_verify_kill: self.upload_verify_kill,
            upload_tap_active: false,
            upload_tap_sent: false,
            tap_url: String::new(),
            tap_method: String::new(),
            tap_jwt: String::new(),
            tap_traceparent: String::new(),
            tap_tracestate: String::new(),
            metrics: Rc::clone(&self.metrics),
            local_verdict: LocalVerdict::Miss,
        }))
    }
}

impl MyFilter {
    fn on_degraded_allow(&mut self) {
        self.set_http_request_header("x-swg-degraded", Some("1"));
        self.resume_http_request();
    }

    fn on_degraded_block(&mut self) {
        self.set_http_request_header("x-swg-degraded", Some("1"));
        self.send_http_response(
            503,
            vec![
                ("content-type", "text/plain; charset=utf-8"),
                ("retry-after", "5"),
                ("x-swg-degraded", "1"),
            ],
            Some(b"Classification service unavailable".as_slice()),
        );
    }

    fn handle_sidecar_failure(&mut self, reason: &str) {
        if self.fail_open {
            info!("Sidecar failure ({}); fail_open=true — allowing request", reason);
            self.metrics.record_fail_open();
            self.on_degraded_allow();
        } else {
            info!("Sidecar failure ({}); fail_open=false — blocking with 503", reason);
            self.on_degraded_block();
        }
    }

    fn apply_classify_verdict(&mut self, resp: ClassifyResponse) {
        info!("Verdict: {}, Score: {}", resp.verdict, resp.score);
        if resp.verdict.eq_ignore_ascii_case("license_block") {
            self.send_license_block_response(resp.license_html.as_deref());
            return;
        }
        match classify_verdict_action(&resp.verdict) {
            ClassifyVerdictAction::Block => {
                let fallback: &[u8] = b"<h1>Blocked by AI Security Gateway</h1><p>This site is malicious.</p>";
                let body: Vec<u8> = if let Some(ref h) = resp.block_html {
                    let t = h.trim();
                    if !t.is_empty() {
                        t.as_bytes().to_vec()
                    } else {
                        fallback.to_vec()
                    }
                } else {
                    fallback.to_vec()
                };
                self.send_http_response(
                    403,
                    vec![("content-type", "text/html; charset=utf-8")],
                    Some(body.as_slice()),
                );
            }
            ClassifyVerdictAction::Rbi => {
                if let Some(redirect_url) = resp.redirect_url {
                    info!("RBI redirect to: {}", redirect_url);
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
                self.resume_http_request();
            }
            ClassifyVerdictAction::Unknown => {
                warn!(
                    "Unknown sidecar verdict '{}'; fail-closed 503 (R14)",
                    resp.verdict
                );
                self.on_degraded_block();
            }
        }
    }

    fn send_block_response(&mut self) {
        let body = b"<h1>Blocked by AI Security Gateway</h1><p>This site is blocked by policy.</p>";
        self.send_http_response(
            403,
            vec![("content-type", "text/html; charset=utf-8")],
            Some(body.as_slice()),
        );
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
        info!("Sidecar response: {:?}", body_str);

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
                    if sidecar_verdict != LocalVerdict::Miss && sidecar_verdict != self.local_verdict {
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
            let local = classify_verdict_to_local(&resp.verdict);
            match local {
                LocalVerdict::Allow | LocalVerdict::Block => {
                    verdict_cache::set(
                        &self.l2_cache_key,
                        local,
                        verdict_cache::DEFAULT_CACHE_TTL_MS,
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
        if source == "classify" {
            self.metrics.record_upload_async_block_kill();
        } else {
            self.metrics.record_dlp_tap_block_kill();
        }
        self.send_block_response();
    }

    fn dispatch_sidecar_post(
        &mut self,
        path: &str,
        request_body: &[u8],
        traceparent: &str,
        tracestate: &str,
        timeout: Duration,
    ) -> Result<u32, Status> {
        let mut call_headers: Vec<(&str, &str)> = vec![
            (":method", "POST"),
            (":path", path),
            (":authority", "sidecar_cluster"),
            ("content-type", "application/json"),
        ];
        if !traceparent.is_empty() {
            call_headers.push(("traceparent", traceparent));
        }
        if !tracestate.is_empty() {
            call_headers.push(("tracestate", tracestate));
        }
        if self.shadow && self.local_verdict != LocalVerdict::Miss {
            call_headers.push(("x-wasm-shadow-compare", "1"));
            call_headers.push(("x-wasm-local-verdict", local_verdict_header(self.local_verdict)));
        }
        self.dispatch_http_call(
            "sidecar_cluster",
            call_headers,
            Some(request_body),
            vec![],
            timeout,
        )
    }

    fn dispatch_dlp_tap_call(
        &mut self,
        request_body: &[u8],
        traceparent: &str,
        tracestate: &str,
    ) -> Result<u32, Status> {
        self.dispatch_sidecar_post(
            "/dlp/tap/chunk",
            request_body,
            traceparent,
            tracestate,
            Duration::from_millis(500),
        )
    }

    /// POST/PUT/PATCH with large or chunked body — metadata classify only; do not pause.
    fn is_large_payload_upload(&self, method: &str) -> bool {
        const UPLOAD_THRESHOLD: u64 = 65_536;
        let m = method.to_ascii_uppercase();
        if m != "POST" && m != "PUT" && m != "PATCH" {
            return false;
        }
        if let Some(te) = self.get_http_request_header("transfer-encoding") {
            if te.to_ascii_lowercase().contains("chunked") {
                return true;
            }
        }
        if let Some(cl) = self.get_http_request_header("content-length") {
            if let Ok(n) = cl.parse::<u64>() {
                return n >= UPLOAD_THRESHOLD;
            }
        }
        false
    }

    fn dispatch_classify_call(
        &mut self,
        request_body: &[u8],
        traceparent: &str,
        tracestate: &str,
        classify_path: &str,
        timeout: Duration,
    ) -> Result<u32, Status> {
        self.dispatch_sidecar_post(classify_path, request_body, traceparent, tracestate, timeout)
    }

    fn extract_ja3_hash(&self) -> String {
        match self.get_property(vec!["filter_state", "envoy.filters.listener.tls_inspector.ja3_hash"]) {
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
            .get_http_request_header("connection")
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
            .get_http_request_header(":protocol")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        !protocol.is_empty() && protocol != "connect-tcp"
    }

    fn is_websocket_upgrade(&self) -> bool {
        let upgrade_header = self
            .get_http_request_header("upgrade")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if upgrade_header == "websocket" {
            return self.connection_has_upgrade_token();
        }
        false
    }

    fn should_bypass(&self, method: &str, path: &str, host: &str, url: &str) -> bool {
        if appeal_path_bypass(method, path, host, &self.appeal_bypass_host) {
            info!(
                "Appeal POST on configured vhost {}; bypassing AI inspection.",
                normalize_host(host)
            );
            return true;
        }
        let path_only = path.split('?').next().unwrap_or("");
        if path_only == "/appeal" {
            info!(
                "Appeal path {} {} on host={}; continuing inspection (POST+vhost required).",
                method,
                path_only,
                normalize_host(host)
            );
        }
        if self.is_websocket_upgrade() {
            info!("WebSocket upgrade detected for {}. Bypassing AI inspection.", url);
            return true;
        }
        let m = method.to_ascii_uppercase();
        let is_safe_method = m == "GET" || m == "HEAD";
        if is_safe_method {
            let lowercase_path = path_only.to_ascii_lowercase();
            let static_extensions = [
                ".css", ".js", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico",
                ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".ogg", ".pdf",
                ".txt", ".map",
            ];
            if static_extensions.iter().any(|ext| lowercase_path.ends_with(ext)) {
                info!("Static asset bypass: {}", url);
                return true;
            }
        }
        false
    }

    fn handle_connect(&mut self, host: &str, url: &str) -> Action {
        let domain = normalize_host(host);
        if self.snapshot.is_loaded() && !domain.is_empty() {
            let (verdict, hit_kind) = self.snapshot.lookup_l1(&domain);
            self.metrics.record_l1_hit(hit_kind);
            if verdict == LocalVerdict::Block {
                info!(
                    "CONNECT blocked by L1 policy host={} hit={:?} snapshot_v={}",
                    domain,
                    hit_kind,
                    self.snapshot.version()
                );
                self.send_block_response();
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
        }
        if self.is_rfc8441_extended_connect("CONNECT") {
            info!(
                "RFC 8441 extended CONNECT tunnel for {} (L1 checked). Bypassing AI inspection.",
                url
            );
        } else {
            info!("CONNECT tunnel setup for {}. Bypassing AI inspection.", url);
        }
        Action::Continue
    }
}

impl Context for MyFilter {
    fn on_http_call_response(&mut self, token_id: u32, _num_headers: usize, body_size: usize, _num_trailers: usize) {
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

        if Some(token_id) == self.async_classify_call {
            self.async_classify_call = None;
            if let Some(ref b) = body {
                info!("Async metadata classify response (upload fast path)");
                self.maybe_kill_upload_on_block(b, "classify");
            }
            return;
        }

        if Some(token_id) != self.pending_call {
            info!(
                "Ignoring stale http call response token={} pending={:?} async_classify={:?} async_dlp={:?}",
                token_id, self.pending_call, self.async_classify_call, self.async_dlp_tap_call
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
    fn on_http_request_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        let method = self.get_http_request_header(":method").unwrap_or_default();
        let host = self.get_http_request_header(":authority").unwrap_or_default();
        let path = self.get_http_request_header(":path").unwrap_or_default();
        let user_jwt = self
            .get_http_request_header("authorization")
            .unwrap_or_default();
        let jwt_token = if !self.classify_jwt.is_empty() {
            self.classify_jwt.as_str()
        } else {
            user_jwt.as_str()
        };
        let traceparent = self
            .get_http_request_header("traceparent")
            .unwrap_or_default();
        let tracestate = self
            .get_http_request_header("tracestate")
            .unwrap_or_default();

        let scheme = self.get_http_request_header(":scheme");
        let url = build_classify_url(scheme.as_deref(), &method, &host, &path);

        if method == "CONNECT" {
            return self.handle_connect(&host, &url);
        }

        if self.should_bypass(&method, &path, &host, &url) {
            return Action::Continue;
        }

        let domain = normalize_host(&host);

        if self.snapshot.is_loaded() {
            let (verdict, hit_kind) = self.snapshot.lookup_l1(&domain);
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
                self.local_verdict,
                hit_kind,
                self.enforce,
                self.shadow,
                self.snapshot.version()
            );

            if self.local_verdict == LocalVerdict::Block {
                self.send_block_response();
                return Action::Continue;
            }

            if self.enforce && self.local_verdict == LocalVerdict::Allow {
                return Action::Continue;
            }
        } else {
            self.local_verdict = LocalVerdict::Miss;
            self.metrics.record_l1_hit(L1HitKind::Miss);
        }

        let ja3_hash = self.extract_ja3_hash();
        self.l2_cache_key = verdict_cache::cache_key(&domain, &method, &ja3_hash);

        if let Some(cached) = verdict_cache::get(&self.l2_cache_key) {
            self.metrics.record_l2_hit();
            info!(
                "L2 shared cache hit host={} verdict={:?}",
                domain, cached
            );
            if cached == LocalVerdict::Block {
                self.send_block_response();
                return Action::Continue;
            }
            if self.enforce && cached == LocalVerdict::Allow {
                return Action::Continue;
            }
        }

        let large_upload = self.is_large_payload_upload(&method);
        let method_upper = method.to_ascii_uppercase();
        let use_fast_path = large_upload || method_upper == "GET" || method_upper == "HEAD";
        let classify_path = if use_fast_path {
            "/classify/fast"
        } else {
            "/classify"
        };
        if large_upload {
            self.metrics.record_upload_fast_path();
            info!(
                "Upload fast path: {} {} — async {} metadata classify, continue stream",
                method, url, classify_path
            );
        } else if use_fast_path {
            info!("Wasm fast classify: {} {} path={}", method, url, classify_path);
        } else {
            info!("Wasm intercept: {} {} | JA3: {}", method, url, ja3_hash);
        }

        let request_body = match serde_json::to_vec(&ClassifyRequest {
            url: url.as_str(),
            ja3_hash: ja3_hash.as_str(),
            method: method.as_str(),
            jwt_token,
        }) {
            Ok(body) => body,
            Err(e) => {
                info!("Failed to serialize request: {}", e);
                if large_upload {
                    return Action::Continue;
                }
                self.handle_sidecar_failure("serialize error");
                return Action::Continue;
            }
        };

        let timeout = if large_upload {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(10)
        };

        match self.dispatch_classify_call(
            &request_body,
            &traceparent,
            &tracestate,
            classify_path,
            timeout,
        ) {
            Ok(call_id) => {
                if large_upload {
                    self.async_classify_call = Some(call_id);
                    self.upload_tap_active = self.upload_body_tap;
                    self.tap_url = url.clone();
                    self.tap_method = method.clone();
                    self.tap_jwt = if !self.classify_jwt.is_empty() {
                        self.classify_jwt.clone()
                    } else {
                        user_jwt.clone()
                    };
                    self.tap_traceparent = traceparent.clone();
                    self.tap_tracestate = tracestate.clone();
                    return Action::Continue;
                }
                self.pending_call = Some(call_id);
                Action::Pause
            }
            Err(e) => {
                info!("Failed to dispatch HTTP call to sidecar: {:?}", e);
                if large_upload {
                    return Action::Continue;
                }
                self.handle_sidecar_failure("dispatch error");
                Action::Continue
            }
        }
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        if !self.upload_tap_active || self.upload_tap_sent || body_size == 0 {
            return Action::Continue;
        }

        const MAX_TAP: usize = 4096;
        let to_read = body_size.min(MAX_TAP);
        let chunk = self.get_http_request_body(0, to_read);
        let Some(chunk) = chunk else {
            return Action::Continue;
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
                return Action::Continue;
            }
        };

        let traceparent = self.tap_traceparent.clone();
        let tracestate = self.tap_tracestate.clone();
        match self.dispatch_dlp_tap_call(&tap_body, traceparent.as_str(), tracestate.as_str()) {
            Ok(call_id) => {
                self.async_dlp_tap_call = Some(call_id);
                info!(
                    "DLP body tap dispatched ({} bytes, eof={})",
                    to_read, end_of_stream
                );
            }
            Err(e) => {
                info!("DLP tap dispatch failed (non-fatal): {:?}", e);
            }
        }
        Action::Continue
    }
}
