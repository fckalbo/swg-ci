//! W2-B2: every request Wasm decides locally (L1, L2, bypass, refusal) is posted once to
//! `POST /audit/edge-decisions`, batched (≤ 100 records or ≤ 2 s) with the classify JWT.
//! Pure helpers so host-side tests cover batching and the 404 back-off without Envoy.

use crate::policy_snapshot::L1HitKind;
use crate::request_plan::Decision;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Max records per POST (plan: ≤ 100).
pub const MAX_BATCH_RECORDS: usize = 100;
/// Per-worker bound for the in-memory batch (and the logical shared-queue occupancy).
/// 2,000 ≈ 20 full POSTs; at ~200 B/record ≈ 400 KiB — enough to ride a 60 s quiet window
/// without letting one noisy client hide another client's blocks.
pub const MAX_BUFFER_RECORDS: usize = 2_000;
/// Flush when the oldest buffered record is this old (plan: ≤ 2 s).
pub const FLUSH_AFTER_MS: u64 = 2_000;
/// Root tick period for batch flush (bundle fetch uses its own period independently).
pub const BATCH_TICK_MS: u64 = 1_000;
/// After a 404 (older sidecar), do not send again for this long (plan: 60 s; matches the
/// steady-state bundle interval so a rolling upgrade does not retry-storm).
pub const BACKOFF_AFTER_404_MS: u64 = 60_000;

/// Host prefix kept when truncated; full host identity is the digest (CTO round 2).
pub const MAX_HOST_BYTES: usize = 200;
pub const HOST_DIGEST_HEX_LEN: usize = 16;
pub const MAX_METHOD_BYTES: usize = 16;
pub const MAX_META_BYTES: usize = 64;
/// At most this many block/refusal records per `client_ip` in the buffer (CTO round 2 P3).
pub const MAX_BLOCKS_PER_CLIENT: usize = 200;
/// Bundle refetch: 1 s until the first well-formed answer, then 5 s (Root `on_tick`). W2-PF8 (R28): the
/// filter learns a list change only from this refresh; at 60 s an unblock took 60-77 s on the proof box. The
/// refresh says which version it has (`HAVE_VERSION_HEADER`), so an unchanged answer carries no snapshot.
pub const BUNDLE_FETCH_INITIAL_MS: u64 = 1_000;
pub const BUNDLE_FETCH_STEADY_MS: u64 = 5_000;
/// The snapshot version this worker has; the sidecar leaves the snapshot out when it is the current one.
pub const HAVE_VERSION_HEADER: &str = "x-amastan-have-version";

/// The header value for the version this worker has; none before any snapshot is loaded (ask for all).
pub fn have_version_header(version: u64) -> Option<String> {
    (version > 0).then(|| version.to_string())
}

/// The scheme the user asked for, for the Activity row (D4): a tunnel is TLS to the site; otherwise the
/// request's `:scheme` when it is http or https; empty when unknown (the sidecar falls back to the port).
pub fn record_scheme(scheme: Option<&str>, method: &str) -> &'static str {
    if method.eq_ignore_ascii_case("CONNECT") {
        return "https";
    }
    match scheme.map(|s| s.trim().to_ascii_lowercase()) {
        Some(s) if s == "http" => "http",
        Some(s) if s == "https" => "https",
        _ => "",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    BufferFull,
    SendFailed,
    QueueError,
    NoToken,
    PerClientCap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Accepted,
    Flush(FlushReason),
    Dropped { reason: DropReason, kept_block: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportOutcome {
    /// Batch put back for one retry; `trimmed` is how many were dropped to re-enter the bound.
    RetryHeld { trimmed: usize },
    /// Final drop; `count` is every record discarded (not one per batch).
    Dropped { reason: DropReason, count: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectLocalPath {
    L1BlockInspectBump,
    L1BlockNoInspect,
    L2Block,
    L2Allow,
    PortRefused,
    SidecarFailOpen,
    SidecarFailClosed,
}

/// Outcome of the `/audit/tunnel` attempt for a CONNECT the filter answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelAuditOutcome {
    /// Multi-label / CDN host — tunnel audit skipped as noise.
    SkippedNoise,
    /// `dispatch_http_call` / serialize failed (sidecar unreachable for audit).
    DispatchFailed,
    /// Call left the filter; acceptance not yet known — prefer edge + request_id dedupe.
    DispatchedUnknown,
    /// Sidecar accepted the tunnel audit (2xx).
    Accepted,
    /// Dispatched but sidecar rejected / timed out.
    RejectedOrTimedOut,
}

/// Exactly one surviving Activity channel for a CONNECT answer (never two, never neither).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurvivingChannel {
    Tunnel,
    Edge { degraded: bool },
}

/// True when the CONNECT path should stage an edge row for the given tunnel-audit outcome.
pub fn connect_emits_edge(path: ConnectLocalPath, tunnel: TunnelAuditOutcome) -> bool {
    matches!(
        surviving_connect_record(path, tunnel),
        Some(SurvivingChannel::Edge { .. })
    )
}

/// Exactly one surviving Activity channel for a CONNECT the filter answered.
/// Tunnel wins only when the sidecar accepted `/audit/tunnel`; every other case is edge
/// (`degraded` when the sidecar was unavailable). `DispatchedUnknown` prefers edge and
/// carries `request_id` so W2-D can dedupe if the tunnel audit also lands.
pub fn surviving_connect_record(
    path: ConnectLocalPath,
    tunnel: TunnelAuditOutcome,
) -> Option<SurvivingChannel> {
    if matches!(path, ConnectLocalPath::L1BlockInspectBump) {
        // Never sends /audit/tunnel.
        return Some(SurvivingChannel::Edge { degraded: false });
    }
    match tunnel {
        TunnelAuditOutcome::Accepted => Some(SurvivingChannel::Tunnel),
        _
            if matches!(
                path,
                ConnectLocalPath::SidecarFailOpen | ConnectLocalPath::SidecarFailClosed
            ) =>
        {
            Some(SurvivingChannel::Edge { degraded: true })
        }
        TunnelAuditOutcome::SkippedNoise | TunnelAuditOutcome::DispatchedUnknown => {
            Some(SurvivingChannel::Edge { degraded: false })
        }
        TunnelAuditOutcome::DispatchFailed | TunnelAuditOutcome::RejectedOrTimedOut => {
            Some(SurvivingChannel::Edge { degraded: true })
        }
    }
}

fn scrub_controls(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn truncate_bytes(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn host_digest16(full_host: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(full_host.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    hex[..HOST_DIGEST_HEX_LEN].to_string()
}

/// Truncate / scrub client-controlled fields. Host > 200 bytes → first 200 + 16-hex digest of full host.
pub fn sanitize_record_fields(
    host: &str,
    method: &str,
    request_id: &str,
    response_flags: &str,
) -> (String, String, String, String, bool, Option<String>) {
    let scrubbed = scrub_controls(host);
    let digest = if scrubbed.len() > MAX_HOST_BYTES {
        Some(host_digest16(&scrubbed))
    } else {
        None
    };
    let (host, truncated) = truncate_bytes(&scrubbed, MAX_HOST_BYTES);
    let (method, _) = truncate_bytes(&scrub_controls(method), MAX_METHOD_BYTES);
    let (request_id, _) = truncate_bytes(&scrub_controls(request_id), MAX_META_BYTES);
    let (response_flags, _) = truncate_bytes(&scrub_controls(response_flags), MAX_META_BYTES);
    (host, method, request_id, response_flags, truncated, digest)
}

/// Bundle refetch period (1 s → 60 s), independent of `BATCH_TICK_MS`.
#[derive(Debug)]
pub struct BundleFetchCadence {
    period_ms: u64,
}

impl BundleFetchCadence {
    pub fn new() -> Self {
        Self {
            period_ms: BUNDLE_FETCH_INITIAL_MS,
        }
    }

    pub fn period_ms(&self) -> u64 {
        self.period_ms
    }

    pub fn on_well_formed_bundle(&mut self) {
        self.period_ms = BUNDLE_FETCH_STEADY_MS;
    }
}

/// Mirrors Root's tick + `bundle_fetch_period_ms` fields that `on_tick` actually uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootTickCadence {
    pub tick_period_ms: u64,
    pub bundle_fetch_period_ms: u64,
}

impl RootTickCadence {
    pub fn new() -> Self {
        Self {
            tick_period_ms: BATCH_TICK_MS,
            bundle_fetch_period_ms: BUNDLE_FETCH_INITIAL_MS,
        }
    }

    pub fn on_well_formed_bundle(&mut self) {
        self.bundle_fetch_period_ms = BUNDLE_FETCH_STEADY_MS;
    }

    pub fn should_fetch_bundle(&self, now_ms: u64, last_attempt_ms: u64) -> bool {
        now_ms.saturating_sub(last_attempt_ms) >= self.bundle_fetch_period_ms
    }
}

/// At most one drop warning per minute while drops continue.
pub fn should_warn_drop(now_ms: u64, last_warn_ms: Option<u64>) -> bool {
    match last_warn_ms {
        None => true,
        Some(t) => now_ms.saturating_sub(t) >= 60_000,
    }
}

pub fn drop_reason_label(r: DropReason) -> &'static str {
    match r {
        DropReason::BufferFull => "buffer_full",
        DropReason::SendFailed => "send_failed",
        DropReason::QueueError => "queue_error",
        DropReason::NoToken => "no_token",
        DropReason::PerClientCap => "per_client_cap",
    }
}

/// Canonical Envoy counter name for the undifferentiated drop total.
pub const DROP_TOTAL_METRIC: &str = "swg_wasm_edge_decision_dropped_total";

/// Fixed per-reason counter names (Proxy-Wasm has no label API).
pub fn drop_reason_metric(r: DropReason) -> &'static str {
    match r {
        DropReason::BufferFull => "swg_wasm_edge_decision_dropped_buffer_full_total",
        DropReason::SendFailed => "swg_wasm_edge_decision_dropped_send_failed_total",
        DropReason::QueueError => "swg_wasm_edge_decision_dropped_queue_error_total",
        DropReason::NoToken => "swg_wasm_edge_decision_dropped_no_token_total",
        DropReason::PerClientCap => "swg_wasm_edge_decision_dropped_per_client_cap_total",
    }
}

/// Host-testable drop tallies: total + one series per reason.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DropCounters {
    pub total: u64,
    pub buffer_full: u64,
    pub send_failed: u64,
    pub queue_error: u64,
    pub no_token: u64,
    pub per_client_cap: u64,
}

impl DropCounters {
    pub fn record(&mut self, reason: DropReason) {
        self.total = self.total.saturating_add(1);
        match reason {
            DropReason::BufferFull => self.buffer_full = self.buffer_full.saturating_add(1),
            DropReason::SendFailed => self.send_failed = self.send_failed.saturating_add(1),
            DropReason::QueueError => self.queue_error = self.queue_error.saturating_add(1),
            DropReason::NoToken => self.no_token = self.no_token.saturating_add(1),
            DropReason::PerClientCap => {
                self.per_client_cap = self.per_client_cap.saturating_add(1)
            }
        }
    }

    pub fn for_reason(&self, reason: DropReason) -> u64 {
        match reason {
            DropReason::BufferFull => self.buffer_full,
            DropReason::SendFailed => self.send_failed,
            DropReason::QueueError => self.queue_error,
            DropReason::NoToken => self.no_token,
            DropReason::PerClientCap => self.per_client_cap,
        }
    }
}

/// 32 hex chars = 128 bits (`worker_prefix` ‖ `counter`).
pub const RECORD_ID_HEX_LEN: usize = 32;

/// Per-worker id mint: 64-bit worker prefix + 64-bit counter → 128-bit hex `record_id`.
/// Prefix is seeded once per Root/worker from host entropy (time ‖ plugin bytes); the counter
/// is unique within that worker. Collision across workers needs the same 64-bit prefix (≈2⁻⁶⁴)
/// and the same counter; a restart reseeds the prefix from a new clock sample.
#[derive(Debug, Clone)]
pub struct RecordIdGen {
    pub worker_prefix: u64,
    counter: u64,
}

impl RecordIdGen {
    pub fn with_prefix(worker_prefix: u64) -> Self {
        Self {
            worker_prefix,
            counter: 0,
        }
    }

    /// Seed a worker prefix from opaque entropy (clock + plugin config + root context id).
    pub fn seed_prefix(entropy: &[u8]) -> u64 {
        let mut h = Sha256::new();
        h.update(entropy);
        let dig = h.finalize();
        u64::from_be_bytes(dig[0..8].try_into().expect("sha256 >= 8"))
    }

    /// Next 128-bit hex id: `{worker_prefix:016x}{counter:016x}`.
    pub fn next(&mut self) -> String {
        self.counter = self.counter.wrapping_add(1);
        format!("{:016x}{:016x}", self.worker_prefix, self.counter)
    }
}

/// Build the stream `record_id`. Never takes a client header (including `x-request-id`).
pub fn mint_stream_record_id(gen: &mut RecordIdGen, _client_x_request_id: Option<&str>) -> String {
    gen.next()
}

/// Models CONNECT dual-channel emit: 2xx before queue clears edge; 2xx after `on_log` leaves both
/// with the same `record_id` (at-least-once; sidecar dedupes).
#[derive(Debug, Clone)]
pub struct ConnectAtLeastOnce {
    pub record_id: String,
    edge_pending: bool,
    edge_queued: bool,
    tunnel_accepted: bool,
}

impl ConnectAtLeastOnce {
    pub fn new(record_id: String) -> Self {
        Self {
            record_id,
            edge_pending: false,
            edge_queued: false,
            tunnel_accepted: false,
        }
    }

    pub fn dispatch_tunnel_and_stage_edge(&mut self) {
        self.edge_pending = true;
    }

    /// Stream end: queue the edge fallback if still pending.
    pub fn on_log(&mut self) -> Option<String> {
        if !self.edge_pending {
            return None;
        }
        self.edge_pending = false;
        self.edge_queued = true;
        Some(self.record_id.clone())
    }

    /// Returns true if the pending edge was cleared (2xx arrived before queue).
    pub fn on_tunnel_2xx(&mut self) -> bool {
        self.tunnel_accepted = true;
        if self.edge_pending {
            self.edge_pending = false;
            true
        } else {
            false
        }
    }

    pub fn channels(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.tunnel_accepted {
            out.push("tunnel");
        }
        if self.edge_queued {
            out.push("edge");
        }
        out
    }
}

pub fn is_priority_keep(record: &EdgeDecisionRecord) -> bool {
    record.verdict != "allow"
}

/// Shared-queue name: each HTTP context enqueues one JSON record; the root drains it.
pub const EDGE_DECISIONS_QUEUE: &str = "swg:edge-decisions";
/// Sidecar path (W2-D owns the handler; this filter tolerates 404).
pub const EDGE_DECISIONS_PATH: &str = "/audit/edge-decisions";

/// W2-D Activity vocabulary (Wave 2 plan). Aliases keep older unit names compiling until the fix.
pub const DECIDED_BY_BLOCK_LIST: &str = "block_list";
pub const DECIDED_BY_ALLOW_LIST: &str = "allow_list";
/// F-327: allow-bloom hit (may be a false positive); not the exact allow list.
pub const DECIDED_BY_ALLOW_BLOOM: &str = "allow_bloom";
pub const DECIDED_BY_SUFFIX_ALLOW: &str = "suffix_allow";
pub const DECIDED_BY_L2: &str = "l2_cache";
pub const DECIDED_BY_PORT: &str = "port_refused";
pub const DECIDED_BY_DEFAULT_ALLOW: &str = "default_allow";
pub const DECIDED_BY_DEFAULT_BLOCK: &str = "default_block";
pub const DECIDED_BY_DEGRADED: &str = "degraded";
pub const DECIDED_BY_SIDECAR: &str = "sidecar";
// F-076 / C-3: `guard_refused` is intentionally not a pub DECIDED_BY_* until the host
// live proof shows the filter's on_log hook sees an :authority RBAC refusal. Do not
// emit a decided_by the edge intake rejects.

/// One Activity row from a stream that ended (`on_log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeDecisionRecord {
    pub ts_ms: u64,
    pub client_ip: String,
    /// Trusted identity for the F-160 cap (with `client_ip`); empty → address-only. Never from
    /// client-spoofable headers — see `cap_identity_for_budget`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_identity: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    /// `http` / `https` as the user asked (D4); absent when unknown. The path is never sent in clear.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scheme: String,
    pub path_hash: String,
    /// False when the appliance path-hash key was missing (HA rolling upgrade / older bundle).
    #[serde(default = "default_path_hash_keyed")]
    pub path_hash_keyed: bool,
    pub verdict: String,
    pub decided_by: String,
    /// W2-PF10: for a verdict from the verdict cache (`decided_by` l2_cache), why it was cached (the
    /// sidecar's `decided_by` kept with the entry); absent when the entry had none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_from: Option<String>,
    pub status: u16,
    pub response_flags: String,
    pub bytes_out: u64,
    pub request_id: String,
    /// Filter-minted 128-bit hex id (never from a client header); W2-D dedupes on this.
    pub record_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_truncated: bool,
    /// First 16 hex chars of SHA-256(full host) when `host_truncated` (distinguishes collisions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_digest: Option<String>,
}

fn default_path_hash_keyed() -> bool {
    // Legacy records / missing key: treat as unkeyed until F-159 lands.
    false
}

impl EdgeDecisionRecord {
    /// Cap key: address plus identity when present (F-160); address alone otherwise.
    pub fn cap_key(&self) -> String {
        if self.client_identity.is_empty() {
            self.client_ip.clone()
        } else {
            format!("{}\0{}", self.client_ip, self.client_identity)
        }
    }
}

/// Candidate identity values taken from request headers for the F-160 per-client cap.
///
/// Trust boundary (W3-W r2 / review P2): client-supplied `x-amastan-device-id`,
/// `x-amastan-user-id`, and `x-forwarded-user` are **not** trusted for the block
/// budget — any LAN client can rotate them before this filter strips `x-amastan-*`,
/// minting a fresh 200-block budget and crowding out other clients on the same
/// address. Prefer identity injected by a trusted hop *after* client headers are
/// stripped, or leave empty (address-only keying). Pre-strip client values are
/// never that hop; until such a hop exists, this returns empty so the cap keys on
/// address alone. Callers that already hold a trusted identity may still set
/// `EdgeDecisionRecord.client_identity` directly (DecisionBatch keying unchanged).
pub fn cap_identity_for_budget(
    device_id: Option<&str>,
    user_id: Option<&str>,
    forwarded_user: Option<&str>,
) -> String {
    let _ = (device_id, user_id, forwarded_user);
    String::new()
}

#[derive(Debug, Serialize)]
pub struct EdgeDecisionsBody<'a> {
    pub jwt_token: &'a str,
    pub records: &'a [EdgeDecisionRecord],
}

/// SHA-256 hex of the request path (never the clear path; AI pack privacy).
pub fn path_hash(path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// F-159: keyed path digest. Missing/empty key → legacy unsalted hash + `keyed=false`.
pub fn path_hash_keyed(path: &str, key: Option<&str>) -> (String, bool) {
    match key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => {
            let mut hasher = Sha256::new();
            hasher.update(k.as_bytes());
            hasher.update(path.as_bytes());
            (format!("{:x}", hasher.finalize()), true)
        }
        None => (path_hash(path), false),
    }
}

/// Map a local plain-request decision to Activity `decided_by`. `None` = sidecar classify (not
/// emitted on this channel: the sidecar already writes the row).
pub fn decided_by_for(decision: Decision, l1_hit: Option<L1HitKind>) -> Option<&'static str> {
    match decision {
        Decision::L1Block => Some(DECIDED_BY_BLOCK_LIST),
        Decision::L1Allow => {
            if l1_hit == Some(L1HitKind::SuffixAllow) {
                Some(DECIDED_BY_SUFFIX_ALLOW)
            } else if l1_hit == Some(L1HitKind::AllowBloom) {
                Some(DECIDED_BY_ALLOW_BLOOM)
            } else {
                Some(DECIDED_BY_ALLOW_LIST)
            }
        }
        Decision::L2Block | Decision::L2Allow => Some(DECIDED_BY_L2),
        Decision::RefusePort => Some(DECIDED_BY_PORT),
        Decision::Exception => Some(DECIDED_BY_DEFAULT_ALLOW),
        Decision::Classify { .. } => None,
    }
}

/// `allow` / `block` for the record. Port refusal is a block; appeal/lab exception is allow.
pub fn verdict_for(decision: Decision) -> Option<&'static str> {
    match decision {
        Decision::L1Allow | Decision::L2Allow | Decision::Exception => Some("allow"),
        Decision::L1Block | Decision::L2Block | Decision::RefusePort => Some("block"),
        Decision::Classify { .. } => None,
    }
}

/// Whether the batcher may dispatch right now (not in a 404 quiet window).
pub fn sending_allowed(now_ms: u64, quiet_until_ms: Option<u64>) -> bool {
    match quiet_until_ms {
        None => true,
        Some(until) => now_ms >= until,
    }
}

/// After a 404: one warning when arming a new quiet window. A 404 while still quiet keeps the
/// original deadline (no extend, no second warning — we are not sending during quiet).
pub fn quiet_until_after_404(now_ms: u64, previous: Option<u64>) -> (Option<u64>, bool) {
    match previous {
        Some(prev) if now_ms < prev => (Some(prev), false),
        _ => (Some(now_ms.saturating_add(BACKOFF_AFTER_404_MS)), true),
    }
}

/// A bundle HTTP answer may lift a quiet window that has already expired, so the next tick can
/// probe the new sidecar once (CTO: quiet until the next bundle answer; 60 s floor stops 1 s storms).
pub fn quiet_after_bundle_answer(now_ms: u64, quiet_until_ms: Option<u64>) -> Option<u64> {
    match quiet_until_ms {
        None => None,
        Some(until) if now_ms >= until => None,
        other => other,
    }
}

/// In-memory batch for the root context: push from the shared queue, flush on size or age.
#[derive(Debug, Default)]
pub struct DecisionBatch {
    records: Vec<EdgeDecisionRecord>,
    first_ts_ms: Option<u64>,
    quiet_until_ms: Option<u64>,
    /// True after a 404 until sending is allowed again (drives the single warning).
    quiet_armed: bool,
    inflight: bool,
    /// Records currently in flight (awaiting HTTP response); used for retry / 404 drop.
    inflight_records: Vec<EdgeDecisionRecord>,
    /// True after the first transport failure retained a retry.
    retry_used: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushReason {
    Size,
    Age,
}

impl DecisionBatch {
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn quiet_until_ms(&self) -> Option<u64> {
        self.quiet_until_ms
    }

    pub fn inflight(&self) -> bool {
        self.inflight
    }

    pub fn set_inflight(&mut self, v: bool) {
        self.inflight = v;
    }

    pub fn records_snapshot(&self) -> &[EdgeDecisionRecord] {
        &self.records
    }

    pub fn hold_inflight(&mut self, records: Vec<EdgeDecisionRecord>) {
        self.inflight_records = records;
        self.inflight = true;
    }

    pub fn take_inflight(&mut self) -> Vec<EdgeDecisionRecord> {
        std::mem::take(&mut self.inflight_records)
    }

    /// Buffer one completed record under `MAX_BUFFER_RECORDS`. Never blocks the request path.
    /// Full buffer: new allows are dropped; blocks/refusals evict the oldest allow; only when the
    /// buffer is all blocks is the oldest block dropped. Blocks are also capped per `client_ip`
    /// (`MAX_BLOCKS_PER_CLIENT`) so one address cannot flood out another client's blocks.
    pub fn push(&mut self, record: EdgeDecisionRecord, now_ms: u64) -> PushOutcome {
        let per_client = if is_priority_keep(&record) {
            self.evict_oldest_block_for_client_if_capped(&record.cap_key())
        } else {
            false
        };

        let outcome = if self.records.len() < MAX_BUFFER_RECORDS {
            if self.records.is_empty() {
                self.first_ts_ms = Some(now_ms);
            }
            self.records.push(record);
            if per_client {
                PushOutcome::Dropped {
                    reason: DropReason::PerClientCap,
                    kept_block: true,
                }
            } else if self.records.len() >= MAX_BATCH_RECORDS {
                PushOutcome::Flush(FlushReason::Size)
            } else {
                PushOutcome::Accepted
            }
        } else if !is_priority_keep(&record) {
            PushOutcome::Dropped {
                reason: DropReason::BufferFull,
                kept_block: false,
            }
        } else if let Some(idx) = self.records.iter().position(|r| !is_priority_keep(r)) {
            self.records.remove(idx);
            self.records.push(record);
            self.first_ts_ms = self.records.first().map(|r| r.ts_ms);
            PushOutcome::Dropped {
                reason: if per_client {
                    DropReason::PerClientCap
                } else {
                    DropReason::BufferFull
                },
                kept_block: true,
            }
        } else if per_client {
            // Already dropped this client's oldest above; room may exist only if that eviction ran
            // while at the bound — then len is still max, so drop global oldest allow-first path.
            self.records.remove(0);
            self.records.push(record);
            self.first_ts_ms = self.records.first().map(|r| r.ts_ms);
            PushOutcome::Dropped {
                reason: DropReason::PerClientCap,
                kept_block: true,
            }
        } else {
            self.records.remove(0);
            self.records.push(record);
            self.first_ts_ms = self.records.first().map(|r| r.ts_ms);
            PushOutcome::Dropped {
                reason: DropReason::BufferFull,
                kept_block: true,
            }
        };
        outcome
    }

    /// If `cap_key` already has `MAX_BLOCKS_PER_CLIENT` blocks, drop that key's oldest.
    /// Returns true when a record was dropped for the per-client cap (F-160: address + identity).
    fn evict_oldest_block_for_client_if_capped(&mut self, cap_key: &str) -> bool {
        let count = self
            .records
            .iter()
            .filter(|r| r.cap_key() == cap_key && is_priority_keep(r))
            .count();
        if count < MAX_BLOCKS_PER_CLIENT {
            return false;
        }
        if let Some(idx) = self
            .records
            .iter()
            .position(|r| r.cap_key() == cap_key && is_priority_keep(r))
        {
            self.records.remove(idx);
            self.first_ts_ms = self.records.first().map(|r| r.ts_ms);
            true
        } else {
            false
        }
    }

    /// After retry reassembly, drop until `len <= MAX_BUFFER_RECORDS` (allows first, then oldest).
    fn trim_to_bound(&mut self) -> usize {
        let mut trimmed = 0;
        while self.records.len() > MAX_BUFFER_RECORDS {
            if let Some(idx) = self.records.iter().position(|r| !is_priority_keep(r)) {
                self.records.remove(idx);
            } else {
                self.records.remove(0);
            }
            trimmed += 1;
        }
        if trimmed > 0 {
            self.first_ts_ms = self.records.first().map(|r| r.ts_ms);
        }
        trimmed
    }

    pub fn should_flush(&self, now_ms: u64) -> Option<FlushReason> {
        if self.records.is_empty() {
            return None;
        }
        if self.records.len() >= MAX_BATCH_RECORDS {
            return Some(FlushReason::Size);
        }
        if self
            .first_ts_ms
            .is_some_and(|t| now_ms.saturating_sub(t) >= FLUSH_AFTER_MS)
        {
            return Some(FlushReason::Age);
        }
        None
    }

    /// Take up to `MAX_BATCH_RECORDS` when sending is allowed and nothing is in flight.
    pub fn take_for_send(&mut self, now_ms: u64) -> Option<Vec<EdgeDecisionRecord>> {
        if self.inflight || self.records.is_empty() {
            return None;
        }
        if !sending_allowed(now_ms, self.quiet_until_ms) {
            return None;
        }
        let n = self.records.len().min(MAX_BATCH_RECORDS);
        let took: Vec<_> = self.records.drain(..n).collect();
        self.first_ts_ms = self.records.first().map(|r| r.ts_ms);
        self.inflight = true;
        // Leaving the quiet window by sending clears the arm so a later 404 can warn once again.
        if self.quiet_armed && sending_allowed(now_ms, self.quiet_until_ms) {
            self.quiet_armed = false;
            self.quiet_until_ms = None;
        }
        Some(took)
    }

    /// 404 from `/audit/edge-decisions`: arm quiet, return whether to emit the one warning.
    pub fn on_not_found(&mut self, now_ms: u64) -> bool {
        let (warn, _) = self.on_not_found_with_batch(now_ms, Vec::new());
        warn
    }

    /// 404 with the taken batch: drop it immediately (counted as send_failed).
    pub fn on_not_found_with_batch(
        &mut self,
        now_ms: u64,
        taken: Vec<EdgeDecisionRecord>,
    ) -> (bool, usize) {
        let dropped = taken.len();
        self.inflight_records.clear();
        self.inflight = false;
        self.retry_used = false;
        let previous = if self.quiet_armed {
            self.quiet_until_ms
        } else {
            None
        };
        let (until, warn) = quiet_until_after_404(now_ms, previous);
        self.quiet_until_ms = until;
        if warn {
            self.quiet_armed = true;
        }
        (warn, dropped)
    }

    pub fn on_success(&mut self) {
        self.inflight_records.clear();
        self.inflight = false;
        self.retry_used = false;
        self.quiet_armed = false;
        self.quiet_until_ms = None;
    }

    /// First failure: put the batch back for one retry, then trim to `MAX_BUFFER_RECORDS`.
    /// Second: drop every taken record (`count` = taken.len()).
    pub fn on_transport_error(&mut self, taken: Vec<EdgeDecisionRecord>) -> TransportOutcome {
        self.inflight = false;
        self.inflight_records.clear();
        if !self.retry_used && !taken.is_empty() {
            let mut rest = std::mem::take(&mut self.records);
            let mut held = taken;
            held.append(&mut rest);
            self.records = held;
            self.first_ts_ms = self.records.first().map(|r| r.ts_ms);
            let trimmed = self.trim_to_bound();
            self.retry_used = true;
            TransportOutcome::RetryHeld { trimmed }
        } else {
            let count = taken.len();
            self.retry_used = false;
            TransportOutcome::Dropped {
                reason: DropReason::SendFailed,
                count,
            }
        }
    }

    pub fn on_bundle_answer(&mut self, now_ms: u64) {
        self.quiet_until_ms = quiet_after_bundle_answer(now_ms, self.quiet_until_ms);
        if self.quiet_until_ms.is_none() {
            self.quiet_armed = false;
        }
    }

    pub fn serialize_body(
        jwt_token: &str,
        records: &[EdgeDecisionRecord],
    ) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&EdgeDecisionsBody { jwt_token, records })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_snapshot::L1HitKind;
    use crate::request_plan::Decision;

    fn sample(n: u64) -> EdgeDecisionRecord {
        EdgeDecisionRecord {
            ts_ms: n,
            client_ip: "10.213.84.1".into(),
            client_identity: String::new(),
            method: "GET".into(),
            host: "blocked.test".into(),
            port: 80,
            scheme: "http".into(),
            path_hash: path_hash("/app.js"),
            path_hash_keyed: false,
            verdict: "block".into(),
            decided_by: DECIDED_BY_BLOCK_LIST.into(),
            cached_from: None,
            status: 403,
            response_flags: String::new(),
            bytes_out: 120,
            request_id: format!("req-{n}"),
            record_id: format!("{:032x}", n + 1),
            host_truncated: false,
            host_digest: None,
        }
    }

    fn sample_block_for(client: &str, n: u64) -> EdgeDecisionRecord {
        let mut r = sample(n);
        r.client_ip = client.into();
        r.verdict = "block".into();
        r.decided_by = DECIDED_BY_BLOCK_LIST.into();
        r.request_id = format!("{client}-block-{n}");
        r
    }

    #[test]
    fn path_hash_is_sha256_hex_not_the_clear_path() {
        let h = path_hash("/secret/path?q=1");
        assert_eq!(h.len(), 64, "full sha256 hex");
        assert!(!h.contains("secret"), "path never in clear");
        assert_ne!(h, path_hash("/other"), "different paths differ");
        let mut hasher = Sha256::new();
        hasher.update(b"/secret/path?q=1");
        assert_eq!(h, format!("{:x}", hasher.finalize()));
    }

    #[test]
    fn decided_by_maps_local_decisions() {
        assert_eq!(
            decided_by_for(Decision::L1Block, Some(L1HitKind::BlockExact)),
            Some(DECIDED_BY_BLOCK_LIST)
        );
        assert_eq!(
            decided_by_for(Decision::L1Allow, Some(L1HitKind::AllowExact)),
            Some(DECIDED_BY_ALLOW_LIST)
        );
        assert_eq!(
            decided_by_for(Decision::L1Allow, Some(L1HitKind::SuffixAllow)),
            Some(DECIDED_BY_SUFFIX_ALLOW)
        );
        assert_eq!(decided_by_for(Decision::L2Allow, None), Some(DECIDED_BY_L2));
        assert_eq!(decided_by_for(Decision::L2Block, None), Some(DECIDED_BY_L2));
        assert_eq!(
            decided_by_for(Decision::RefusePort, None),
            Some(DECIDED_BY_PORT)
        );
        assert_eq!(
            decided_by_for(Decision::Exception, None),
            Some(DECIDED_BY_DEFAULT_ALLOW)
        );
        assert_eq!(
            decided_by_for(
                Decision::Classify {
                    large_upload: false,
                    static_policy: false
                },
                None
            ),
            None,
            "sidecar classify is not emitted here"
        );
    }

    #[test]
    fn verdict_maps_allow_or_block() {
        assert_eq!(verdict_for(Decision::L1Allow), Some("allow"));
        assert_eq!(verdict_for(Decision::L2Allow), Some("allow"));
        assert_eq!(verdict_for(Decision::Exception), Some("allow"));
        assert_eq!(verdict_for(Decision::L1Block), Some("block"));
        assert_eq!(verdict_for(Decision::L2Block), Some("block"));
        assert_eq!(verdict_for(Decision::RefusePort), Some("block"));
        assert_eq!(
            verdict_for(Decision::Classify {
                large_upload: true,
                static_policy: false
            }),
            None
        );
    }

    #[test]
    fn batch_flushes_at_100_records() {
        let mut b = DecisionBatch::default();
        for i in 0..99 {
            assert_eq!(b.push(sample(i), 1_000), PushOutcome::Accepted);
        }
        assert_eq!(
            b.push(sample(99), 1_000),
            PushOutcome::Flush(FlushReason::Size)
        );
        assert_eq!(b.len(), 100);
        let took = b.take_for_send(1_000).expect("full batch");
        assert_eq!(took.len(), 100);
        assert!(b.is_empty());
    }

    #[test]
    fn batch_flushes_after_two_seconds() {
        let mut b = DecisionBatch::default();
        assert_eq!(b.push(sample(1), 10_000), PushOutcome::Accepted);
        assert_eq!(b.should_flush(10_000), None);
        assert_eq!(b.should_flush(11_999), None);
        assert_eq!(b.should_flush(12_000), Some(FlushReason::Age));
        let took = b.take_for_send(12_000).expect("aged batch");
        assert_eq!(took.len(), 1);
    }

    #[test]
    fn four_oh_four_backs_off_sixty_seconds_with_one_warning() {
        let mut b = DecisionBatch::default();
        assert_eq!(b.push(sample(1), 50_000), PushOutcome::Accepted);
        let _ = b.take_for_send(50_000);
        b.set_inflight(true);
        assert!(b.on_not_found(50_000), "first 404 warns once");
        assert!(!b.on_not_found(50_100), "second 404 is quiet");
        assert_eq!(b.push(sample(2), 50_200), PushOutcome::Accepted);
        assert!(b.take_for_send(50_200).is_none(), "no send during back-off");
        assert!(b.take_for_send(50_000 + BACKOFF_AFTER_404_MS - 1).is_none());
        b.on_bundle_answer(50_000 + BACKOFF_AFTER_404_MS);
        let took = b
            .take_for_send(50_000 + BACKOFF_AFTER_404_MS)
            .expect("after back-off");
        assert_eq!(took.len(), 1);
        assert_eq!(took[0].request_id, "req-2");
    }

    #[test]
    fn bundle_answer_before_back_off_expires_stays_quiet() {
        let mut b = DecisionBatch::default();
        b.set_inflight(true);
        assert!(b.on_not_found(1_000));
        b.on_bundle_answer(1_500);
        assert!(
            !sending_allowed(1_500, b.quiet_until_ms()),
            "CTO: quiet until the next bundle *after* the 60 s floor, no retry storm on 1 s ticks"
        );
        assert!(b.take_for_send(1_500).is_none());
    }

    #[test]
    fn serialize_body_carries_jwt_and_records_not_clear_path() {
        let rec = sample(7);
        let body = DecisionBatch::serialize_body("test-jwt", &[rec]).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["jwt_token"], "test-jwt");
        let records = v["records"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].get("path").is_none());
        assert!(records[0]["path_hash"].as_str().unwrap().len() > 0);
        assert_eq!(records[0]["decided_by"], DECIDED_BY_BLOCK_LIST);
    }

    #[test]
    fn take_skips_while_inflight() {
        let mut b = DecisionBatch::default();
        assert_eq!(b.push(sample(1), 1), PushOutcome::Accepted);
        b.set_inflight(true);
        assert!(b.take_for_send(3_000).is_none());
        b.on_success();
        assert_eq!(b.take_for_send(3_000).unwrap().len(), 1);
    }

    #[test]
    fn sidecar_decided_by_token_is_in_the_contract() {
        // W2-D may see this from other writers; the Wasm emitter does not send classify rows.
        assert_eq!(DECIDED_BY_SIDECAR, "sidecar");
        assert!(inflight_accessor_compiles());
    }

    fn inflight_accessor_compiles() -> bool {
        let b = DecisionBatch::default();
        !b.inflight()
    }

    #[test]
    fn quiet_until_helpers() {
        let (until, warn) = quiet_until_after_404(1_000, None);
        assert!(warn);
        assert_eq!(until, Some(1_000 + BACKOFF_AFTER_404_MS));
        let (until2, warn2) = quiet_until_after_404(1_100, until);
        assert!(!warn2);
        assert_eq!(until2, until, "still-quiet 404 does not extend the window");
        assert!(!sending_allowed(1_100, until2));
        assert!(sending_allowed(1_000 + BACKOFF_AFTER_404_MS, until2));
        assert_eq!(
            quiet_after_bundle_answer(1_100, until2),
            until2,
            "bundle before expiry keeps quiet"
        );
        assert_eq!(
            quiet_after_bundle_answer(1_000 + BACKOFF_AFTER_404_MS, until2),
            None,
            "bundle at/after expiry clears"
        );
    }

    // ---- Fix round 1 (review): these fail until the bound / retry / sanitize land.

    fn sample_allow(n: u64) -> EdgeDecisionRecord {
        let mut r = sample(n);
        r.verdict = "allow".into();
        r.decided_by = DECIDED_BY_ALLOW_LIST.into();
        r.request_id = format!("allow-{n}");
        r
    }

    fn sample_block(n: u64) -> EdgeDecisionRecord {
        let mut r = sample(n);
        r.verdict = "block".into();
        r.decided_by = DECIDED_BY_BLOCK_LIST.into();
        r.request_id = format!("block-{n}");
        r
    }

    #[test]
    fn buffer_is_bounded_and_prefers_dropping_allows() {
        assert_eq!(MAX_BUFFER_RECORDS, 2_000, "per-worker default");
        let mut b = DecisionBatch::default();
        for i in 0..MAX_BUFFER_RECORDS {
            let d = b.push(sample_allow(i as u64), 1);
            assert!(matches!(d, PushOutcome::Accepted | PushOutcome::Flush(_)));
        }
        assert_eq!(b.len(), MAX_BUFFER_RECORDS);
        // A new allow is dropped; buffer stays full of the original allows.
        assert_eq!(
            b.push(sample_allow(9_999), 2),
            PushOutcome::Dropped {
                reason: DropReason::BufferFull,
                kept_block: false
            }
        );
        assert_eq!(b.len(), MAX_BUFFER_RECORDS);
        assert!(b.records_snapshot().iter().all(|r| r.verdict == "allow"));
        // A block evicts the oldest allow.
        assert_eq!(
            b.push(sample_block(1), 3),
            PushOutcome::Dropped {
                reason: DropReason::BufferFull,
                kept_block: true
            }
        );
        assert_eq!(b.len(), MAX_BUFFER_RECORDS);
        assert_eq!(b.records_snapshot()[0].request_id, "allow-1");
        assert_eq!(
            b.records_snapshot().last().unwrap().request_id,
            "block-1"
        );
    }

    #[test]
    fn buffer_of_only_blocks_drops_the_oldest_block() {
        let mut b = DecisionBatch::default();
        // Distinct clients so the per-client cap does not fire before the global bound.
        for i in 0..MAX_BUFFER_RECORDS {
            b.push(sample_block_for(&format!("10.0.{}.{}", i / 256, i % 256), i as u64), 1);
        }
        assert_eq!(
            b.push(sample_block_for("10.9.9.9", 9_999), 2),
            PushOutcome::Dropped {
                reason: DropReason::BufferFull,
                kept_block: true
            }
        );
        assert_eq!(
            b.records_snapshot()[0].request_id,
            "10.0.0.1-block-1"
        );
        assert_eq!(
            b.records_snapshot().last().unwrap().request_id,
            "10.9.9.9-block-9999"
        );
    }

    #[test]
    fn failed_send_retries_once_then_drops_counted() {
        let mut b = DecisionBatch::default();
        b.push(sample_block(1), 1_000);
        let took = b.take_for_send(3_000).expect("first take");
        assert_eq!(took.len(), 1);
        assert_eq!(
            b.on_transport_error(took),
            TransportOutcome::RetryHeld { trimmed: 0 },
            "first failure keeps the batch"
        );
        assert!(b.inflight() == false);
        let again = b.take_for_send(5_000).expect("retry");
        assert_eq!(again[0].request_id, "block-1");
        assert_eq!(
            b.on_transport_error(again),
            TransportOutcome::Dropped {
                reason: DropReason::SendFailed,
                count: 1
            },
            "second failure drops"
        );
        assert!(b.take_for_send(7_000).is_none());
    }

    #[test]
    fn four_oh_four_drops_taken_batch_immediately() {
        let mut b = DecisionBatch::default();
        b.push(sample_block(1), 1_000);
        let took = b.take_for_send(3_000).unwrap();
        let (warn, dropped) = b.on_not_found_with_batch(50_000, took);
        assert!(warn);
        assert_eq!(dropped, 1);
        assert!(b.take_for_send(50_000 + BACKOFF_AFTER_404_MS).is_none());
    }

    #[test]
    fn sanitize_truncates_hostile_host_and_method() {
        let host = "a".repeat(64 * 1024);
        let method = "GET\nX-Injected: 1\0EXTRA";
        let (h, m, id, flags, truncated, digest) =
            sanitize_record_fields(&host, method, &"id".repeat(100), &"f".repeat(100));
        assert!(h.len() <= MAX_HOST_BYTES);
        assert!(truncated, "overlong host is flagged");
        assert!(m.len() <= MAX_METHOD_BYTES);
        assert!(!m.contains('\n') && !m.contains('\0'));
        assert!(id.len() <= MAX_META_BYTES);
        assert!(flags.len() <= MAX_META_BYTES);
        let _ = digest; // round-2 digest asserted separately
    }

    #[test]
    fn decided_by_uses_activity_vocabulary() {
        assert_eq!(
            decided_by_for(Decision::L1Block, Some(L1HitKind::BlockExact)),
            Some(DECIDED_BY_BLOCK_LIST)
        );
        assert_eq!(
            decided_by_for(Decision::L1Allow, Some(L1HitKind::AllowExact)),
            Some(DECIDED_BY_ALLOW_LIST)
        );
        assert_eq!(
            decided_by_for(Decision::L1Allow, Some(L1HitKind::SuffixAllow)),
            Some(DECIDED_BY_SUFFIX_ALLOW)
        );
        assert_eq!(decided_by_for(Decision::Exception, None), Some(DECIDED_BY_DEFAULT_ALLOW));
        assert_eq!(DECIDED_BY_DEGRADED, "degraded");
        assert_eq!(DECIDED_BY_DEFAULT_BLOCK, "default_block");
    }

    #[test]
    fn connect_edge_only_when_no_tunnel_audit() {
        // Inspected L1 block bumps without /audit/tunnel → edge yes.
        assert!(connect_emits_edge(
            ConnectLocalPath::L1BlockInspectBump,
            TunnelAuditOutcome::SkippedNoise
        ));
        // Tunnel accepted → edge no.
        assert!(!connect_emits_edge(
            ConnectLocalPath::L1BlockNoInspect,
            TunnelAuditOutcome::Accepted
        ));
        assert!(!connect_emits_edge(
            ConnectLocalPath::L2Block,
            TunnelAuditOutcome::Accepted
        ));
        assert!(!connect_emits_edge(
            ConnectLocalPath::L2Allow,
            TunnelAuditOutcome::Accepted
        ));
        // Noise / fail → edge yes (round 2).
        assert!(connect_emits_edge(
            ConnectLocalPath::L1BlockNoInspect,
            TunnelAuditOutcome::SkippedNoise
        ));
        assert!(connect_emits_edge(
            ConnectLocalPath::SidecarFailOpen,
            TunnelAuditOutcome::DispatchFailed
        ));
        assert!(connect_emits_edge(
            ConnectLocalPath::SidecarFailClosed,
            TunnelAuditOutcome::DispatchFailed
        ));
    }

    #[test]
    fn bundle_cadence_stays_independent_of_batch_tick() {
        let mut c = BundleFetchCadence::new();
        assert_eq!(c.period_ms(), BUNDLE_FETCH_INITIAL_MS);
        assert_eq!(BATCH_TICK_MS, 1_000);
        c.on_well_formed_bundle();
        assert_eq!(
            c.period_ms(),
            BUNDLE_FETCH_STEADY_MS,
            "first well-formed answer slows refetch"
        );
        assert_eq!(BATCH_TICK_MS, 1_000, "batch tick stays 1 s");
        c.on_well_formed_bundle();
        assert_eq!(c.period_ms(), BUNDLE_FETCH_STEADY_MS);
    }

    // ---- Fix round 2 (re-review): these fail until CONNECT one-channel, drop counts,
    // retry trim, host digest, Root cadence pin, and per-client cap land.

    #[test]
    fn connect_every_path_exactly_one_surviving_channel() {
        use crate::policy_snapshot::is_subdomain_connect_noise;
        assert!(is_subdomain_connect_noise("mail.blocked.test"));
        assert!(!is_subdomain_connect_noise("blocked.test"));

        let paths = [
            ConnectLocalPath::L1BlockInspectBump,
            ConnectLocalPath::L1BlockNoInspect,
            ConnectLocalPath::L2Block,
            ConnectLocalPath::L2Allow,
            ConnectLocalPath::PortRefused,
            ConnectLocalPath::SidecarFailOpen,
            ConnectLocalPath::SidecarFailClosed,
        ];
        let tunnels = [
            TunnelAuditOutcome::SkippedNoise,
            TunnelAuditOutcome::DispatchFailed,
            TunnelAuditOutcome::DispatchedUnknown,
            TunnelAuditOutcome::Accepted,
            TunnelAuditOutcome::RejectedOrTimedOut,
        ];
        for path in paths {
            for tunnel in tunnels {
                // Inspect bump never sends tunnel audit — only Edge is valid.
                let tunnel = if matches!(path, ConnectLocalPath::L1BlockInspectBump) {
                    TunnelAuditOutcome::SkippedNoise
                } else {
                    tunnel
                };
                let ch = surviving_connect_record(path, tunnel);
                assert!(
                    ch.is_some(),
                    "CONNECT path={path:?} tunnel={tunnel:?} must not be nobody"
                );
                let ch = ch.unwrap();
                match (path, tunnel) {
                    (ConnectLocalPath::L1BlockInspectBump, _) => {
                        assert_eq!(ch, SurvivingChannel::Edge { degraded: false });
                    }
                    (_, TunnelAuditOutcome::Accepted) => {
                        assert_eq!(ch, SurvivingChannel::Tunnel);
                    }
                    (ConnectLocalPath::SidecarFailOpen | ConnectLocalPath::SidecarFailClosed, _) => {
                        assert_eq!(ch, SurvivingChannel::Edge { degraded: true });
                    }
                    (_, TunnelAuditOutcome::SkippedNoise) => {
                        assert_eq!(ch, SurvivingChannel::Edge { degraded: false });
                    }
                    (
                        _,
                        TunnelAuditOutcome::DispatchFailed
                        | TunnelAuditOutcome::RejectedOrTimedOut,
                    ) => {
                        assert_eq!(ch, SurvivingChannel::Edge { degraded: true });
                    }
                    (_, TunnelAuditOutcome::DispatchedUnknown) => {
                        // Prefer edge; request_id lets W2-D dedupe if tunnel also lands.
                        assert_eq!(ch, SurvivingChannel::Edge { degraded: false });
                    }
                }
            }
        }
    }

    #[test]
    fn send_failed_counts_every_dropped_record() {
        let mut b = DecisionBatch::default();
        for i in 0..50 {
            b.push(sample_block(i), 1);
        }
        let took = b.take_for_send(3_000).expect("batch");
        assert_eq!(took.len(), 50);
        assert_eq!(
            b.on_transport_error(took.clone()),
            TransportOutcome::RetryHeld { trimmed: 0 }
        );
        let again = b.take_for_send(5_000).unwrap();
        match b.on_transport_error(again) {
            TransportOutcome::Dropped {
                reason: DropReason::SendFailed,
                count,
            } => assert_eq!(count, 50, "every record, not one per batch"),
            other => panic!("expected Dropped send_failed, got {other:?}"),
        }
    }

    #[test]
    fn retry_trims_back_to_buffer_bound() {
        let mut b = DecisionBatch::default();
        for i in 0..MAX_BUFFER_RECORDS {
            b.push(sample_allow(i as u64), 1);
        }
        let took = b.take_for_send(3_000).unwrap();
        assert_eq!(took.len(), MAX_BATCH_RECORDS);
        // Refill while in flight.
        for i in 0..MAX_BUFFER_RECORDS {
            b.push(sample_block(i as u64), 2);
        }
        assert_eq!(b.len(), MAX_BUFFER_RECORDS);
        match b.on_transport_error(took) {
            TransportOutcome::RetryHeld { trimmed } => {
                assert_eq!(b.len(), MAX_BUFFER_RECORDS, "must not exceed 2_000");
                assert_eq!(trimmed, MAX_BATCH_RECORDS, "100 extras trimmed");
            }
            other => panic!("expected RetryHeld, got {other:?}"),
        }
    }

    #[test]
    fn truncated_host_carries_digest_of_full_host() {
        let prefix = "a".repeat(MAX_HOST_BYTES);
        let host_x = format!("{prefix}X-unique-suffix");
        let host_y = format!("{prefix}Y-other-suffix");
        let (hx, _, _, _, tx, dx) = sanitize_record_fields(&host_x, "GET", "id", "");
        let (hy, _, _, _, ty, dy) = sanitize_record_fields(&host_y, "GET", "id", "");
        assert!(tx && ty);
        assert_eq!(hx, hy, "prefixes collide by design");
        assert_eq!(hx.len(), MAX_HOST_BYTES);
        let dx = dx.expect("digest required when truncated");
        let dy = dy.expect("digest required when truncated");
        assert_eq!(dx.len(), HOST_DIGEST_HEX_LEN);
        assert_eq!(dy.len(), HOST_DIGEST_HEX_LEN);
        assert_ne!(dx, dy, "digest distinguishes truncated hosts");
        let expect_x = {
            let mut h = Sha256::new();
            h.update(host_x.as_bytes());
            let hex = format!("{:x}", h.finalize());
            hex[..HOST_DIGEST_HEX_LEN].to_string()
        };
        let expect_y = {
            let mut h = Sha256::new();
            h.update(host_y.as_bytes());
            let hex = format!("{:x}", h.finalize());
            hex[..HOST_DIGEST_HEX_LEN].to_string()
        };
        assert_eq!(dx, expect_x);
        assert_eq!(dy, expect_y);
    }

    #[test]
    fn root_tick_cadence_pins_real_constants() {
        let mut c = RootTickCadence::new();
        assert_eq!(
            c.tick_period_ms, BATCH_TICK_MS,
            "Root tick must use BATCH_TICK_MS"
        );
        assert_eq!(
            c.bundle_fetch_period_ms, BUNDLE_FETCH_INITIAL_MS,
            "initial bundle period"
        );
        assert_ne!(
            BATCH_TICK_MS, BUNDLE_FETCH_STEADY_MS,
            "merging tick with steady bundle period must fail this test"
        );
        c.on_well_formed_bundle();
        assert_eq!(c.bundle_fetch_period_ms, BUNDLE_FETCH_STEADY_MS);
        // After steady, a 1 s tick must not imply a fetch every tick.
        assert!(
            !c.should_fetch_bundle(1_000 + BATCH_TICK_MS, 1_000),
            "1 s after last attempt is not enough once period is 60 s"
        );
        assert!(c.should_fetch_bundle(1_000 + BUNDLE_FETCH_STEADY_MS, 1_000));
    }

    #[test]
    fn per_client_block_cap_protects_other_clients() {
        assert_eq!(MAX_BLOCKS_PER_CLIENT, 200);
        let mut b = DecisionBatch::default();
        // Victim: one block from another client.
        b.push(sample_block_for("10.0.0.2", 1), 1);
        for i in 0..MAX_BLOCKS_PER_CLIENT {
            let o = b.push(sample_block_for("10.0.0.1", i as u64), 2);
            assert!(
                matches!(
                    o,
                    PushOutcome::Accepted
                        | PushOutcome::Flush(_)
                        | PushOutcome::Dropped {
                            reason: DropReason::PerClientCap,
                            ..
                        }
                ),
                "unexpected {o:?} at i={i}"
            );
        }
        // 201st block from attacker: drops attacker's oldest, keeps victim.
        assert_eq!(
            b.push(sample_block_for("10.0.0.1", 9_999), 3),
            PushOutcome::Dropped {
                reason: DropReason::PerClientCap,
                kept_block: true
            }
        );
        assert!(
            b.records_snapshot()
                .iter()
                .any(|r| r.client_ip == "10.0.0.2"),
            "victim block must survive"
        );
        let attacker_blocks = b
            .records_snapshot()
            .iter()
            .filter(|r| r.client_ip == "10.0.0.1" && r.verdict == "block")
            .count();
        assert_eq!(attacker_blocks, MAX_BLOCKS_PER_CLIENT);
    }

    // ---- Fix round 3 (re-review 2): record_id at-least-once + per-reason counters.

    #[test]
    fn record_id_ignores_client_x_request_id() {
        let mut gen = RecordIdGen::with_prefix(0xAABB_CCDD_EEFF_0011);
        let forged = "client-forced-collapse-id";
        let id = mint_stream_record_id(&mut gen, Some(forged));
        assert_ne!(id, forged, "client x-request-id must not become record_id");
        assert_eq!(id.len(), RECORD_ID_HEX_LEN);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        let id2 = mint_stream_record_id(&mut gen, Some(forged));
        assert_ne!(id, id2, "each stream gets a fresh id");
    }

    #[test]
    fn two_workers_record_ids_never_collide() {
        let mut a = RecordIdGen::with_prefix(RecordIdGen::seed_prefix(b"worker-a\0v1"));
        let mut b = RecordIdGen::with_prefix(RecordIdGen::seed_prefix(b"worker-b\0v1"));
        assert_ne!(a.worker_prefix, b.worker_prefix);
        let mut set_a = std::collections::HashSet::new();
        let mut set_b = std::collections::HashSet::new();
        for _ in 0..2_000 {
            set_a.insert(a.next());
            set_b.insert(b.next());
        }
        assert!(
            set_a.is_disjoint(&set_b),
            "distinct worker prefixes must not share record_ids"
        );
        assert!(set_a.iter().all(|id| id.len() == RECORD_ID_HEX_LEN));
    }

    #[test]
    fn tunnel_ack_after_on_log_yields_two_with_same_record_id() {
        let mut gen = RecordIdGen::with_prefix(7);
        let id = mint_stream_record_id(&mut gen, Some("x-request-id-ignored"));
        let mut s = ConnectAtLeastOnce::new(id.clone());
        s.dispatch_tunnel_and_stage_edge();
        let edge_id = s.on_log().expect("edge queued at on_log");
        assert_eq!(edge_id, id);
        assert!(
            !s.on_tunnel_2xx(),
            "2xx after queue cannot un-enqueue; both channels keep the id"
        );
        assert_eq!(s.channels(), vec!["tunnel", "edge"]);
        assert_eq!(s.record_id, id);
    }

    #[test]
    fn tunnel_ack_before_on_log_keeps_tunnel_only() {
        let id = RecordIdGen::with_prefix(9).next();
        let mut s = ConnectAtLeastOnce::new(id);
        s.dispatch_tunnel_and_stage_edge();
        assert!(s.on_tunnel_2xx(), "2xx clears pending edge");
        assert!(s.on_log().is_none());
        assert_eq!(s.channels(), vec!["tunnel"]);
    }

    #[test]
    fn drop_counters_bump_reason_and_total() {
        assert_eq!(DROP_TOTAL_METRIC, "swg_wasm_edge_decision_dropped_total");
        assert_eq!(
            drop_reason_metric(DropReason::BufferFull),
            "swg_wasm_edge_decision_dropped_buffer_full_total"
        );
        assert_eq!(
            drop_reason_metric(DropReason::SendFailed),
            "swg_wasm_edge_decision_dropped_send_failed_total"
        );
        assert_eq!(
            drop_reason_metric(DropReason::QueueError),
            "swg_wasm_edge_decision_dropped_queue_error_total"
        );
        assert_eq!(
            drop_reason_metric(DropReason::NoToken),
            "swg_wasm_edge_decision_dropped_no_token_total"
        );
        assert_eq!(
            drop_reason_metric(DropReason::PerClientCap),
            "swg_wasm_edge_decision_dropped_per_client_cap_total"
        );
        let mut c = DropCounters::default();
        for reason in [
            DropReason::BufferFull,
            DropReason::SendFailed,
            DropReason::QueueError,
            DropReason::NoToken,
            DropReason::PerClientCap,
        ] {
            c.record(reason);
            assert_eq!(c.for_reason(reason), 1, "{reason:?}");
        }
        assert_eq!(c.total, 5);
    }
}
