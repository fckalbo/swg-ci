//! Load edge-policy snapshot files (exact domain sets + bloom filters + suffix table) for local allow/block lookup.

use crate::scoped_hosts::{
    bundle_carries_scoped_fields, ScopedFallback, ScopedFields, ScopedHosts, ScopedMatch, ScopedUnreadable,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use log::{info, warn};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const SUFFIX_MAGIC: &[u8; 8] = b"SWGSUF1\0";
const SUFFIX_FORMAT_VERSION: u16 = 1;
const SUFFIX_HEADER_SIZE: usize = 32;
const SUFFIX_INDEX_ENTRY_SIZE: usize = 8;

const EXACT_MAGIC: &[u8; 8] = b"SWGEXCT1";
const EXACT_FORMAT_VERSION: u16 = 1;
const EXACT_HEADER_SIZE: usize = 32;
const EXACT_INDEX_ENTRY_SIZE: usize = 8;

pub const VERDICT_ALLOW: u8 = 0;
pub const VERDICT_BLOCK: u8 = 1;
pub const CDN_CLASS_DEDICATED: u8 = 0;
pub const CDN_CLASS_TENANT: u8 = 1;
pub const CDN_CLASS_SHARED: u8 = 2;

/// Borrowing view over a loaded ``suffix.bin`` artifact (single buffer, no per-entry strings).
#[derive(Clone)]
pub struct SuffixTable {
    raw: Vec<u8>,
    count: u32,
    index_off: usize,
    payload_off: usize,
}

impl SuffixTable {
    /// Parse ``swg-suffix-v1`` bytes; the buffer is retained for index/payload slices.
    pub fn from_bytes(data: Vec<u8>) -> Option<Self> {
        if data.len() < SUFFIX_HEADER_SIZE {
            return None;
        }
        if &data[0..8] != SUFFIX_MAGIC {
            return None;
        }
        let fmt_version = u16::from_le_bytes(data[8..10].try_into().ok()?);
        if fmt_version != SUFFIX_FORMAT_VERSION {
            return None;
        }
        let count = u32::from_le_bytes(data[10..14].try_into().ok()?);
        let index_off = SUFFIX_HEADER_SIZE;
        let index_len = (count as usize).checked_mul(SUFFIX_INDEX_ENTRY_SIZE)?;
        let payload_off = index_off.checked_add(index_len)?;
        if payload_off > data.len() {
            return None;
        }
        let table = Self {
            raw: data,
            count,
            index_off,
            payload_off,
        };
        if !table.validate_suffix_table() {
            return None;
        }
        Some(table)
    }

    fn validate_suffix_table(&self) -> bool {
        let mut prev_end = self.payload_off;
        for i in 0..self.count as usize {
            let (offset, len, verdict, _cdn, _flags) = match self.read_entry(i) {
                Some(x) => x,
                None => return false,
            };
            if len == 0 {
                return false;
            }
            let start = self.payload_off + offset as usize;
            let end = start + len as usize;
            if start < prev_end || end > self.raw.len() {
                return false;
            }
            let bytes = match self.suffix_bytes_at(offset, len) {
                Some(b) => b,
                None => return false,
            };
            if !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || *b == b'.' || b.is_ascii_digit())
            {
                return false;
            }
            if verdict != VERDICT_ALLOW && verdict != VERDICT_BLOCK {
                return false;
            }
            if offset as usize + len as usize > self.raw.len() - self.payload_off {
                return false;
            }
            prev_end = end;
        }
        if prev_end != self.raw.len() {
            return false;
        }
        true
    }

    pub fn entry_count(&self) -> u32 {
        self.count
    }

    fn index_slice(&self) -> &[u8] {
        &self.raw[self.index_off..self.payload_off]
    }

    fn read_entry(&self, index: usize) -> Option<(u32, u8, u8, u8, u8)> {
        let base = index.checked_mul(SUFFIX_INDEX_ENTRY_SIZE)?;
        let chunk = self.index_slice().get(base..base + SUFFIX_INDEX_ENTRY_SIZE)?;
        let offset = u32::from_le_bytes(chunk[0..4].try_into().ok()?);
        let len = chunk[4];
        let verdict = chunk[5];
        let cdn_class = chunk[6];
        let flags = chunk[7];
        Some((offset, len, verdict, cdn_class, flags))
    }

    fn suffix_bytes_at(&self, offset: u32, len: u8) -> Option<&[u8]> {
        let start = self.payload_off + offset as usize;
        let end = start + len as usize;
        self.raw.get(start..end)
    }

    fn cmp_ascii_ignore_case(candidate: &str, mid_bytes: &[u8]) -> std::cmp::Ordering {
        if eq_ascii_ignore_case(candidate, mid_bytes) {
            return std::cmp::Ordering::Equal;
        }
        let needle = candidate.as_bytes();
        let ord = mid_bytes
            .iter()
            .zip(needle.iter())
            .find_map(|(a, b)| {
                let la = a.to_ascii_lowercase();
                let lb = b.to_ascii_lowercase();
                if la != lb {
                    Some(la.cmp(&lb))
                } else {
                    None
                }
            })
            .unwrap_or_else(|| mid_bytes.len().cmp(&needle.len()));
        ord
    }

    fn find_exact(&self, candidate: &str) -> Option<(u8, u8)> {
        if candidate.is_empty() {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.count as usize;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (offset, len, verdict, cdn_class, _flags) = self.read_entry(mid)?;
            let mid_bytes = self.suffix_bytes_at(offset, len)?;
            match Self::cmp_ascii_ignore_case(candidate, mid_bytes) {
                std::cmp::Ordering::Equal => return Some((verdict, cdn_class)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// Longest dot-boundary suffix match; returns ``(verdict, cdn_class)``.
    pub fn lookup(&self, host: &str) -> Option<(u8, u8)> {
        self.lookup_with_base(host).map(|(verdict, cdn_class, _)| (verdict, cdn_class))
    }

    /// ``lookup`` plus the suffix that matched: a slice of ``host`` (no allocation on the hot path). W11 s07a: a
    /// tenant base's end time is looked up by it.
    pub fn lookup_with_base<'h>(&self, host: &'h str) -> Option<(u8, u8, &'h str)> {
        let mut best_len = 0usize;
        let mut best: Option<(u8, u8, &'h str)> = None;
        for candidate in dot_boundary_suffixes(host) {
            if let Some((verdict, cdn_class)) = self.find_exact(candidate) {
                let len = candidate.len();
                if len > best_len {
                    best_len = len;
                    best = Some((verdict, cdn_class, candidate));
                }
            }
        }
        best
    }
}

/// Borrowing view over ``swg-exact-v1`` bytes for O(log n) hostname membership (no hot-path alloc).
#[derive(Clone)]
pub struct ExactDomainSet {
    raw: Vec<u8>,
    count: u32,
    index_off: usize,
    payload_off: usize,
}

impl ExactDomainSet {
    pub fn from_bytes(data: Vec<u8>) -> Option<Self> {
        if data.len() < EXACT_HEADER_SIZE {
            return None;
        }
        if &data[0..8] != EXACT_MAGIC {
            return None;
        }
        let fmt_version = u16::from_le_bytes(data[8..10].try_into().ok()?);
        if fmt_version != EXACT_FORMAT_VERSION {
            return None;
        }
        let count = u32::from_le_bytes(data[10..14].try_into().ok()?);
        let index_off = EXACT_HEADER_SIZE;
        let index_len = (count as usize).checked_mul(EXACT_INDEX_ENTRY_SIZE)?;
        let payload_off = index_off.checked_add(index_len)?;
        if payload_off > data.len() {
            return None;
        }
        let set = Self {
            raw: data,
            count,
            index_off,
            payload_off,
        };
        if !set.validate_exact_set() {
            return None;
        }
        Some(set)
    }

    pub fn compile_from_domains(domains: &[String]) -> Option<Self> {
        let mut sorted: Vec<String> = domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty() && d.is_ascii())
            .collect();
        sorted.sort();
        sorted.dedup();
        let mut payload = Vec::new();
        let mut index_blob = Vec::new();
        for domain in &sorted {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                continue;
            }
            let offset = payload.len() as u32;
            payload.extend_from_slice(bytes);
            index_blob.extend_from_slice(&offset.to_le_bytes());
            index_blob.push(bytes.len() as u8);
            index_blob.extend_from_slice(&[0u8; 3]);
        }
        let kept = (index_blob.len() / EXACT_INDEX_ENTRY_SIZE) as u32;
        let mut out = Vec::with_capacity(EXACT_HEADER_SIZE + index_blob.len() + payload.len());
        out.extend_from_slice(EXACT_MAGIC);
        out.extend_from_slice(&EXACT_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&kept.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(std::iter::repeat_n(0u8, 14));
        out.extend(index_blob);
        out.extend(payload);
        Self::from_bytes(out)
    }

    fn validate_exact_set(&self) -> bool {
        let mut prev_end = self.payload_off;
        for i in 0..self.count as usize {
            let (offset, len) = match self.read_entry(i) {
                Some(x) => x,
                None => return false,
            };
            if len == 0 {
                return false;
            }
            let start = self.payload_off + offset as usize;
            let end = start + len as usize;
            if start < prev_end || end > self.raw.len() {
                return false;
            }
            let bytes = match self.domain_bytes_at(offset, len) {
                Some(b) => b,
                None => return false,
            };
            if !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || *b == b'.' || b.is_ascii_digit() || *b == b'-')
            {
                return false;
            }
            prev_end = end;
        }
        if self.count > 0 && prev_end != self.raw.len() {
            return false;
        }
        true
    }

    pub fn entry_count(&self) -> u32 {
        self.count
    }

    /// True when every entry sorts strictly after the one before it (byte order, what `contains` searches).
    pub fn entries_strictly_ascending(&self) -> bool {
        let mut prev: Option<&[u8]> = None;
        for i in 0..self.count as usize {
            let Some(bytes) = self.read_entry(i).and_then(|(offset, len)| self.domain_bytes_at(offset, len)) else {
                return false;
            };
            if prev.is_some_and(|p| p >= bytes) {
                return false;
            }
            prev = Some(bytes);
        }
        true
    }

    fn index_slice(&self) -> &[u8] {
        &self.raw[self.index_off..self.payload_off]
    }

    fn read_entry(&self, index: usize) -> Option<(u32, u8)> {
        let base = index.checked_mul(EXACT_INDEX_ENTRY_SIZE)?;
        let chunk = self.index_slice().get(base..base + EXACT_INDEX_ENTRY_SIZE)?;
        let offset = u32::from_le_bytes(chunk[0..4].try_into().ok()?);
        let len = chunk[4];
        Some((offset, len))
    }

    fn domain_bytes_at(&self, offset: u32, len: u8) -> Option<&[u8]> {
        let start = self.payload_off + offset as usize;
        let end = start + len as usize;
        self.raw.get(start..end)
    }

    pub fn contains(&self, domain: &str) -> bool {
        if domain.is_empty() || self.count == 0 {
            return false;
        }
        let needle = domain.as_bytes();
        let mut lo = 0usize;
        let mut hi = self.count as usize;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (offset, len) = match self.read_entry(mid) {
                Some(x) => x,
                None => return false,
            };
            let mid_bytes = match self.domain_bytes_at(offset, len) {
                Some(b) => b,
                None => return false,
            };
            match cmp_ascii_ignore_case_bytes(needle, mid_bytes) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => hi = mid,
                std::cmp::Ordering::Greater => lo = mid + 1,
            }
        }
        false
    }
}

fn cmp_ascii_ignore_case_bytes(needle: &[u8], mid_bytes: &[u8]) -> std::cmp::Ordering {
    if eq_ascii_ignore_case_str_bytes(needle, mid_bytes) {
        return std::cmp::Ordering::Equal;
    }
    needle
        .iter()
        .zip(mid_bytes.iter())
        .find_map(|(a, b)| {
            let la = a.to_ascii_lowercase();
            let lb = b.to_ascii_lowercase();
            if la != lb {
                Some(la.cmp(&lb))
            } else {
                None
            }
        })
        .unwrap_or_else(|| needle.len().cmp(&mid_bytes.len()))
}

fn eq_ascii_ignore_case_str_bytes(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn dot_boundary_suffixes(host: &str) -> impl Iterator<Item = &str> {
    host.char_indices()
        .filter(|(_, ch)| *ch == '.')
        .map(|(i, _)| &host[i + 1..])
        .filter(|s| !s.is_empty())
}

fn eq_ascii_ignore_case(left: &str, right: &[u8]) -> bool {
    let lb = left.as_bytes();
    lb.len() == right.len()
        && lb
            .iter()
            .zip(right.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L1HitKind {
    Miss,
    /// Operator override host — edge defers to the sidecar (W2-PF23).
    Override,
    SuffixBlock,
    BlockExact,
    BlockBloom,
    SuffixAllow,
    AllowExact,
    AllowBloom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalVerdict {
    Allow,
    Block,
    Miss,
}

#[derive(Clone)]
pub struct BloomFilter {
    size_bits: usize,
    num_hashes: usize,
    bytes: Vec<u8>,
}


fn digest_u64_pair(digest: &[u8]) -> Option<(u64, u64)> {
    let h1: [u8; 8] = digest.get(0..8)?.try_into().ok()?;
    let h2: [u8; 8] = digest.get(8..16)?.try_into().ok()?;
    Some((u64::from_le_bytes(h1), u64::from_le_bytes(h2)))
}

impl BloomFilter {
    pub fn from_bytes(data: &[u8], size_bits: usize, num_hashes: usize) -> Option<Self> {
        if size_bits < 8 || num_hashes == 0 || data.is_empty() {
            return None;
        }
        let expected_len = (size_bits + 7) / 8;
        if data.len() < expected_len {
            return None;
        }
        Some(Self {
            size_bits,
            num_hashes,
            bytes: data[..expected_len].to_vec(),
        })
    }

    pub fn might_contain(&self, value: &str) -> bool {
        if value.is_empty() {
            return false;
        }
        let digest = Sha256::digest(value.as_bytes());
        let (h1, h2) = match digest_u64_pair(&digest) {
            Some(p) => p,
            None => return false,
        };
        for i in 0..self.num_hashes {
            let combined = h1.wrapping_add((i as u64).wrapping_mul(h2));
            let idx = (combined % self.size_bits as u64) as usize;
            let byte_i = idx / 8;
            let bit_i = idx % 8;
            if byte_i >= self.bytes.len() {
                return false;
            }
            if self.bytes[byte_i] & (1 << bit_i) == 0 {
                return false;
            }
        }
        true
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn bit_indexes(value: &str, size_bits: usize, num_hashes: usize) -> Vec<usize> {
    let digest = Sha256::digest(value.as_bytes());
    let (h1, h2) = match digest_u64_pair(&digest) {
        Some(p) => p,
        None => return vec![],
    };
    (0..num_hashes)
        .map(|i| {
            let combined = h1.wrapping_add((i as u64).wrapping_mul(h2));
            (combined % size_bits as u64) as usize
        })
        .collect()
}

/// W4-H: per-host allow end time from the snapshot (`allow_expires`).
///
/// ``Some(ms)`` = unix epoch milliseconds; ``None`` = present but malformed
/// (fail closed for that entry). Missing key = no expiry (permanent allow).
pub type AllowExpiresMap = HashMap<String, Option<u64>>;

#[derive(Clone)]
pub struct PolicySnapshot {
    allow_exact: Option<ExactDomainSet>,
    block_exact: Option<ExactDomainSet>,
    allow_bloom: Option<BloomFilter>,
    block_bloom: Option<BloomFilter>,
    /// Hosts with an operator override; checked before every list/suffix answer.
    override_exact: Option<ExactDomainSet>,
    suffix: Option<SuffixTable>,
    /// Domain → optional unix-ms expiry (W4-H timed allows; host clock).
    pub(crate) allow_expires: AllowExpiresMap,
    /// W11 s07a: tenant wildcard base (a ``CDN_CLASS_TENANT`` suffix) → optional unix-ms end time; host clock.
    pub(crate) suffix_allow_expires: AllowExpiresMap,
    /// W11-S05: hosts with a person or group rule; the edge never answers them itself (`scoped_hosts.rs`).
    pub(crate) scoped: ScopedHosts,
    version: u64,
    loaded: bool,
}

/// Inline policy payload for Wasm ``on_configure`` (Phase 1.5+); no disk I/O.
#[derive(Debug, Deserialize)]
pub struct PluginPolicyBundle {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub suffix_b64: Option<String>,
    /// Optional base64-encoded allow exact set (``swg-exact-v1``).
    #[serde(default)]
    pub allow_exact_b64: Option<String>,
    /// Optional base64-encoded block exact set (``swg-exact-v1``).
    #[serde(default)]
    pub block_exact_b64: Option<String>,
    /// Optional L1 exact allow list (ASCII hostnames, lowercase) — dev fallback only.
    #[serde(default)]
    pub allow_exact: Option<Vec<String>>,
    /// Optional L1 exact block list (ASCII hostnames, lowercase) — dev fallback only.
    #[serde(default)]
    pub block_exact: Option<Vec<String>>,
    /// Optional base64-encoded allow bloom bytes (wasm32 L1 parity).
    #[serde(default)]
    pub allow_bloom_b64: Option<String>,
    /// Optional base64-encoded block bloom bytes.
    #[serde(default)]
    pub block_bloom_b64: Option<String>,
    /// Optional base64-encoded override exact set (``swg-exact-v1``); W2-PF23.
    #[serde(default)]
    pub override_exact_b64: Option<String>,
    /// Optional L1 override host list (ASCII hostnames) — dev fallback only.
    #[serde(default)]
    pub override_exact: Option<Vec<String>>,
    #[serde(default)]
    pub bloom_bits: Option<u64>,
    #[serde(default)]
    pub bloom_hashes: Option<u64>,
    /// W4-H: domain → unix ms (or malformed JSON value). Honoured with the host clock
    /// even when the sidecar cannot rebuild the snapshot.
    #[serde(default)]
    pub allow_expires: Option<HashMap<String, serde_json::Value>>,
    /// W11 s07a: tenant wildcard base → unix ms end time, read as ``allow_expires`` is
    /// (``parse_suffix_allow_expires``). Absent: no base has an end time. Present and not an object (null too):
    /// the bundle is refused, as a malformed ``allow_expires`` is.
    #[serde(default, deserialize_with = "present_json_value")]
    pub suffix_allow_expires: Option<serde_json::Value>,
    /// W11-S05 scoped hosts (`scoped_hosts.rs`): base64 ``swg-exact-v1``. The four scoped fields are read as
    /// JSON values so a wrong type fails the scoped part closed instead of rejecting the bundle.
    #[serde(default)]
    pub scoped_exact_b64: Option<serde_json::Value>,
    /// Host suffixes (the name and its subdomains), at most ``MAX_SCOPED_SUFFIXES``.
    #[serde(default)]
    pub scoped_suffix: Option<serde_json::Value>,
    /// Revision of the scoped set (u64); part of the L2 key.
    #[serde(default)]
    pub scoped_rev: Option<serde_json::Value>,
    /// Host → ``allow`` / ``block``: the everyone verdict when the sidecar cannot answer.
    #[serde(default)]
    pub scoped_fallback: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CurrentManifest {
    version: u64,
    #[serde(default)]
    bloom_bits: Option<u64>,
    #[serde(default)]
    bloom_hashes: Option<u64>,
    files: ManifestFiles,
}

#[derive(Deserialize)]
struct ManifestFiles {
    exact: String,
    #[serde(default)]
    allow_exact_bin: Option<String>,
    #[serde(default)]
    block_exact_bin: Option<String>,
    #[serde(default)]
    allow_bloom: Option<String>,
    #[serde(default)]
    block_bloom: Option<String>,
    #[serde(default)]
    suffix: Option<String>,
    /// Optional ``swg-exact-v1`` override set (W2-PF23-r2; matches plugin ``override_exact_b64``).
    #[serde(default)]
    override_exact_bin: Option<String>,
}

#[derive(Deserialize)]
struct ExactFile {
    allow: Vec<String>,
    block: Vec<String>,
    /// W4-H: domain → unix ms; missing key = permanent; malformed = fail closed.
    #[serde(default)]
    allow_expires: Option<HashMap<String, serde_json::Value>>,
    /// W11 s07a: as ``PluginPolicyBundle::suffix_allow_expires``.
    #[serde(default, deserialize_with = "present_json_value")]
    suffix_allow_expires: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub struct PluginConfig {
    #[serde(default = "default_policy_dir")]
    pub policy_dir: String,
    #[serde(default = "default_true")]
    pub shadow: bool,
    #[serde(default)]
    pub enforce: bool,
    /// When true, sidecar timeout/parse errors allow the request; when false, return 503.
    #[serde(default)]
    pub fail_open: bool,
    /// JSON ``PluginPolicyBundle`` or base64-wrapped bundle (Phase 1.5).
    #[serde(default)]
    pub policy_bundle: Option<String>,
    /// Normalized hostname allowed for POST ``/appeal`` L0 bypass (empty disables bypass).
    #[serde(default)]
    pub appeal_bypass_host: String,
    /// Appliance data IPv4 for CONNECT ``:8443`` only (``SWG_DATA_IP``). Never from
    /// ``APPEAL_BYPASS_HOST``. Empty disables the CONNECT hole (W3-R1 r8).
    #[serde(default)]
    pub appeal_tls_connect_ip: String,
    /// Absolute appeal base URL for local-page links (F-166). Empty disables the link.
    #[serde(default)]
    pub appeal_base_url: String,
    /// Per-appliance path-hash key (F-159). Empty → legacy unsalted hash.
    #[serde(default)]
    pub path_hash_key: String,
    /// RS256 service JWT (``aud=swg-classify``) for Wasm → sidecar ``/classify`` calls.
    #[serde(default)]
    pub classify_jwt: String,
    /// Async tap of first upload body chunk to ``/dlp/tap/chunk``.
    #[serde(default = "default_true")]
    pub upload_body_tap: bool,
    /// Reset downstream upload when async classify/DLP returns block.
    #[serde(default = "default_true")]
    pub upload_verify_kill: bool,
    /// Tap 1-in-N uploads (1 = every upload, 2 = half, 4 = quarter).
    #[serde(default = "default_tap_one_in_n")]
    pub upload_tap_one_in_n: u32,
    /// Enqueue body tap to Redis stream via ``/dlp/tap/enqueue`` (no inline scan).
    #[serde(default)]
    pub dlp_tap_redis_stream: bool,
    /// L2 SharedData verdict cache TTL in milliseconds (default 10 minutes).
    #[serde(default = "default_cache_ttl_ms")]
    pub verdict_cache_ttl_ms: u64,
    /// Comma-separated SaaS RBI hosts (exact or suffix). L1/L2 allow must not skip classify.
    #[serde(default)]
    pub saas_rbi_hosts: String,

    /// HTTPS inspection (R1): CONNECT tunnels the sidecar marks `inspect` go to the
    /// TLS bump service (route on `x-amastan-bump: 1`) instead of the site.
    #[serde(default)]
    pub tls_inspect: bool,
}

fn default_cache_ttl_ms() -> u64 {
    600_000
}

fn default_tap_one_in_n() -> u32 {
    1
}

fn default_policy_dir() -> String {
    "/etc/envoy/policy".to_string()
}

fn default_true() -> bool {
    true
}

fn load_bloom_file(base: &Path, rel: &str, bits: usize, hashes: usize) -> Option<BloomFilter> {
    let path = base.join(rel);
    match fs::read(&path) {
        Ok(raw) => BloomFilter::from_bytes(&raw, bits, hashes).or_else(|| {
            warn!("edge policy bloom invalid or truncated: {}", path.display());
            None
        }),
        Err(e) => {
            warn!("edge policy bloom missing ({}): {}", path.display(), e);
            None
        }
    }
}

/// Parse one ``allow_expires`` JSON value: number/numeric-string → ms; else malformed.
fn parse_allow_expire_value(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| if i >= 0 { Some(i as u64) } else { None }))
            .or_else(|| n.as_f64().and_then(|f| if f.is_finite() && f >= 0.0 { Some(f as u64) } else { None })),
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            t.parse::<u64>()
                .ok()
                .or_else(|| t.parse::<i64>().ok().and_then(|i| if i >= 0 { Some(i as u64) } else { None }))
        }
        _ => None,
    }
}

/// Build the allow-expires map. Values that do not parse are stored as ``None`` (fail closed).
pub fn parse_allow_expires_map(
    raw: Option<&HashMap<String, serde_json::Value>>,
) -> AllowExpiresMap {
    let mut out = AllowExpiresMap::new();
    let Some(map) = raw else {
        return out;
    };
    for (domain, value) in map {
        let key = domain.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
        if key.is_empty() {
            continue;
        }
        match parse_allow_expire_value(value) {
            Some(ms) => {
                out.insert(key, Some(ms));
            }
            None => {
                out.insert(key, None);
            }
        }
    }
    out
}

fn allow_expires_entry<'a>(
    domain: &str,
    allow_expires: &'a AllowExpiresMap,
) -> Option<&'a Option<u64>> {
    if allow_expires.is_empty() {
        return None;
    }
    let key = domain.trim().to_ascii_lowercase();
    let key = key.trim_end_matches('.');
    if key.is_empty() {
        return None;
    }
    allow_expires.get(key).or_else(|| {
        if let Some(rest) = key.strip_prefix("www.") {
            allow_expires.get(rest)
        } else {
            allow_expires.get(&format!("www.{key}"))
        }
    })
}

/// End time (unix ms) for a timed allow on ``domain``, when the snapshot carries one.
///
/// Missing → ``None`` (permanent / no timed allow). Malformed → ``Some(0)`` (fail closed: treat
/// as already expired so a verdict-cache Allow cannot outlive it).
pub fn timed_allow_expires_ms(domain: &str, allow_expires: &AllowExpiresMap) -> Option<u64> {
    match allow_expires_entry(domain, allow_expires) {
        None => None,
        Some(None) => Some(0),
        Some(Some(exp)) => Some(*exp),
    }
}

/// Whether an L1 allow for ``domain`` is still active at ``now_ms``.
///
/// Missing from ``allow_expires`` → permanent (active). Malformed → expired (fail closed).
/// Past or equal expiry → inactive.
pub fn is_allow_active(domain: &str, allow_expires: &AllowExpiresMap, now_ms: u64) -> bool {
    match timed_allow_expires_ms(domain, allow_expires) {
        None => true,
        Some(exp) => exp > now_ms,
    }
}

/// Serde ``deserialize_with`` for a field that must be told apart from an absent one: present (``null`` included) is
/// ``Some``; absent stays the ``#[serde(default)]`` ``None``.
fn present_json_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

/// W11 s07a: the ``suffix_allow_expires`` map (tenant wildcard base → end time). Keys and values are read as in
/// ``parse_allow_expires_map``: the key trimmed, ASCII lowercase and without a trailing dot; a value
/// ``parse_allow_expire_value`` cannot read is ``None`` (ended, fail closed). Two keys that read the same keep the
/// earlier end, a malformed one first. Absent: empty, so every suffix allow is as before. Present and not an object:
/// an error, and the bundle is refused.
pub fn parse_suffix_allow_expires(raw: Option<&serde_json::Value>) -> Result<AllowExpiresMap, String> {
    let map = match raw {
        None => return Ok(AllowExpiresMap::new()),
        Some(serde_json::Value::Object(map)) => map,
        Some(_) => return Err("suffix_allow_expires is not an object".to_string()),
    };
    let mut out = AllowExpiresMap::new();
    for (base, value) in map {
        let key = base.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
        if key.is_empty() {
            continue;
        }
        let end = parse_allow_expire_value(value);
        let kept = match (out.get(&key), end) {
            (Some(None), _) | (_, None) => None,
            (Some(Some(prev)), Some(end)) => Some((*prev).min(end)),
            (None, end) => end,
        };
        out.insert(key, kept);
    }
    Ok(out)
}

/// W11 s07a: whether a suffix allow on ``base`` (the suffix that matched: a slice of the normalised, lowercase host)
/// is still on at ``now_ms``. Only a tenant base (an operator's wildcard) has an end time; a dedicated suffix never
/// reads the map. No entry: permanent. A malformed entry, or an end at or before ``now_ms``: off.
fn suffix_base_active(cdn_class: u8, base: &str, suffix_allow_expires: &AllowExpiresMap, now_ms: u64) -> bool {
    if cdn_class != CDN_CLASS_TENANT || suffix_allow_expires.is_empty() {
        return true;
    }
    match suffix_allow_expires.get(base) {
        None => true,
        Some(None) => false,
        Some(Some(end)) => *end > now_ms,
    }
}

/// An L2 / CONNECT-deferred cached Allow must not outlive a timed ``allow_expires`` for the host.
///
/// Blocks always pass through. Allows for hosts without a timed allow are unchanged. After expiry
/// (or a malformed timed entry) a cached Allow is treated as a miss so the edge re-evaluates.
pub fn honour_cached_verdict(
    cached: LocalVerdict,
    domain: &str,
    allow_expires: &AllowExpiresMap,
    now_ms: u64,
) -> Option<LocalVerdict> {
    match cached {
        LocalVerdict::Allow if !is_allow_active(domain, allow_expires, now_ms) => None,
        LocalVerdict::Miss => None,
        other => Some(other),
    }
}

fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl PolicySnapshot {
    pub fn empty() -> Self {
        Self {
            allow_exact: None,
            block_exact: None,
            allow_bloom: None,
            block_bloom: None,
            override_exact: None,
            suffix: None,
            allow_expires: AllowExpiresMap::new(),
            suffix_allow_expires: AllowExpiresMap::new(),
            scoped: ScopedHosts::default(),
            version: 0,
            loaded: false,
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// Load policy from Envoy plugin configuration bytes (Wasm-safe; Phase 1.5).
    pub fn load_from_plugin_config(bytes: &[u8]) -> Self {
        match Self::try_parse_plugin_policy(bytes) {
            Ok(snap) => snap,
            Err(e) => {
                warn!("plugin policy load failed, using empty L1 (L2 only): {}", e);
                let empty = Self::empty();
                // W11-S05: a rejected bundle that carried a scoped set is not "no scoped hosts".
                match serde_json::from_slice::<serde_json::Value>(bytes) {
                    Ok(v) if bundle_carries_scoped_fields(&v) => {
                        empty.with_scoped_unreadable(ScopedUnreadable::BundleRejected)
                    }
                    _ => empty,
                }
            }
        }
    }

    /// Parse inline policy bundle JSON (``suffix_b64`` → ``SuffixTable``; Wasm-safe).
    pub fn try_parse_plugin_policy(bytes: &[u8]) -> Result<Self, String> {
        let bundle: PluginPolicyBundle =
            serde_json::from_slice(bytes).map_err(|e| format!("plugin policy JSON: {e}"))?;
        let b64 = bundle
            .suffix_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "plugin policy bundle missing suffix_b64".to_string())?;

        let raw = BASE64_STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| format!("suffix_b64 decode: {e}"))?;

        let suffix = SuffixTable::from_bytes(raw)
            .ok_or_else(|| "suffix_b64 payload is not valid swg-suffix-v1".to_string())?;

        let version = if bundle.version > 0 {
            bundle.version
        } else {
            0
        };

        let bloom_bits = bundle.bloom_bits.unwrap_or(2_000_000) as usize;
        let bloom_hashes = bundle.bloom_hashes.unwrap_or(7) as usize;
        let allow_bloom = bundle
            .allow_bloom_b64
            .as_deref()
            .and_then(|b64| decode_bloom_b64(b64, bloom_bits, bloom_hashes));
        let block_bloom = bundle
            .block_bloom_b64
            .as_deref()
            .and_then(|b64| decode_bloom_b64(b64, bloom_bits, bloom_hashes));
        let allow_exact = decode_exact_b64(bundle.allow_exact_b64.as_deref()).or_else(|| {
            bundle
                .allow_exact
                .as_ref()
                .and_then(|domains| ExactDomainSet::compile_from_domains(domains))
        });
        let block_exact = decode_exact_b64(bundle.block_exact_b64.as_deref()).or_else(|| {
            bundle
                .block_exact
                .as_ref()
                .and_then(|domains| ExactDomainSet::compile_from_domains(domains))
        });
        let override_exact = decode_exact_b64(bundle.override_exact_b64.as_deref()).or_else(|| {
            bundle
                .override_exact
                .as_ref()
                .and_then(|domains| ExactDomainSet::compile_from_domains(domains))
        });
        let allow_expires = parse_allow_expires_map(bundle.allow_expires.as_ref());
        let suffix_allow_expires = parse_suffix_allow_expires(bundle.suffix_allow_expires.as_ref())?;
        let scoped = ScopedHosts::parse(ScopedFields {
            exact_b64: bundle.scoped_exact_b64.as_ref(),
            suffix: bundle.scoped_suffix.as_ref(),
            rev: bundle.scoped_rev.as_ref(),
            fallback: bundle.scoped_fallback.as_ref(),
        });
        let (scoped_exact, scoped_suffix, scoped_fallback) = scoped.counts();

        info!(
            "Loaded plugin policy bundle v{} suffix_rules={} allow_exact={} block_exact={} override_exact={} allow_bloom={} block_bloom={} allow_expires={} suffix_allow_expires={} scoped_rev={} scoped_exact={} scoped_suffix={} scoped_fallback={} scoped_unreadable={}",
            version,
            suffix.entry_count(),
            allow_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            block_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            override_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            allow_bloom.is_some(),
            block_bloom.is_some(),
            allow_expires.len(),
            suffix_allow_expires.len(),
            scoped.rev(),
            scoped_exact,
            scoped_suffix,
            scoped_fallback,
            scoped.unreadable().map(ScopedUnreadable::label).unwrap_or("no"),
        );

        Ok(PolicySnapshot {
            allow_exact,
            block_exact,
            allow_bloom,
            block_bloom,
            override_exact,
            suffix: Some(suffix),
            allow_expires,
            suffix_allow_expires,
            scoped,
            version,
            loaded: true,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_dir(dir: &str) -> Self {
        match Self::try_load_from_dir(dir) {
            Ok(snap) => snap,
            Err(e) => {
                warn!("edge policy load failed, using empty L1 (L2 only): {}", e);
                Self::empty()
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub fn load_from_dir(_dir: &str) -> Self {
        warn!("wasm32: skipping disk policy load; L1 Miss -> L2 sidecar");
        Self::empty()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn try_load_from_dir(dir: &str) -> Result<Self, String> {
        let base = Path::new(dir);
        let current_path = base.join("current.json");
        let manifest: CurrentManifest = match fs::read_to_string(&current_path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("current.json parse: {e}"))?,
            Err(e) => {
                return Err(format!(
                    "edge policy snapshot not loaded ({}): {e}",
                    current_path.display()
                ));
            }
        };

        let exact_path = base.join(&manifest.files.exact);
        let exact: ExactFile = match fs::read_to_string(&exact_path) {
            Ok(raw) => serde_json::from_str(&raw).map_err(|e| format!("exact file parse: {e}"))?,
            Err(e) => {
                return Err(format!(
                    "edge policy exact file missing ({}): {e}",
                    exact_path.display()
                ));
            }
        };

        let bloom_bits = manifest.bloom_bits.unwrap_or(2_000_000) as usize;
        let bloom_hashes = manifest.bloom_hashes.unwrap_or(7) as usize;
        let allow_bloom = manifest
            .files
            .allow_bloom
            .as_deref()
            .and_then(|rel| load_bloom_file(base, rel, bloom_bits, bloom_hashes));
        let block_bloom = manifest
            .files
            .block_bloom
            .as_deref()
            .and_then(|rel| load_bloom_file(base, rel, bloom_bits, bloom_hashes));

        let allow_exact = manifest
            .files
            .allow_exact_bin
            .as_deref()
            .and_then(|rel| {
                let path = base.join(rel);
                match fs::read(&path) {
                    Ok(bytes) => ExactDomainSet::from_bytes(bytes).or_else(|| {
                        warn!("edge policy allow exact bin invalid: {}", path.display());
                        None
                    }),
                    Err(e) => {
                        warn!("edge policy allow exact bin missing ({}): {}", path.display(), e);
                        None
                    }
                }
            })
            .or_else(|| ExactDomainSet::compile_from_domains(&exact.allow));
        let block_exact = manifest
            .files
            .block_exact_bin
            .as_deref()
            .and_then(|rel| {
                let path = base.join(rel);
                match fs::read(&path) {
                    Ok(bytes) => ExactDomainSet::from_bytes(bytes).or_else(|| {
                        warn!("edge policy block exact bin invalid: {}", path.display());
                        None
                    }),
                    Err(e) => {
                        warn!("edge policy block exact bin missing ({}): {}", path.display(), e);
                        None
                    }
                }
            })
            .or_else(|| ExactDomainSet::compile_from_domains(&exact.block));

        let suffix = manifest.files.suffix.as_deref().and_then(|rel| {
            let path = base.join(rel);
            match fs::read(&path) {
                Ok(bytes) => SuffixTable::from_bytes(bytes).or_else(|| {
                    warn!("edge policy suffix invalid: {}", path.display());
                    None
                }),
                Err(e) => {
                    warn!("edge policy suffix missing ({}): {}", path.display(), e);
                    None
                }
            }
        });

        let override_exact = manifest.files.override_exact_bin.as_deref().and_then(|rel| {
            let path = base.join(rel);
            match fs::read(&path) {
                Ok(bytes) => ExactDomainSet::from_bytes(bytes).or_else(|| {
                    warn!("edge policy override exact bin invalid: {}", path.display());
                    None
                }),
                Err(e) => {
                    warn!(
                        "edge policy override exact bin missing ({}): {}",
                        path.display(),
                        e
                    );
                    None
                }
            }
        });

        let allow_expires = parse_allow_expires_map(exact.allow_expires.as_ref());
        let suffix_allow_expires = parse_suffix_allow_expires(exact.suffix_allow_expires.as_ref())
            .map_err(|e| format!("exact file {e}"))?;
        let snap = PolicySnapshot {
            allow_exact,
            block_exact,
            allow_bloom,
            block_bloom,
            override_exact,
            suffix,
            allow_expires,
            suffix_allow_expires,
            // The disk snapshot carries no scoped set (the plugin bundle does): empty, as today.
            scoped: ScopedHosts::default(),
            version: manifest.version,
            loaded: true,
        };
        info!(
            "Loaded edge policy v{} allow_exact={} block_exact={} override_exact={} allow_bloom={} block_bloom={} suffix_rules={} allow_expires={} suffix_allow_expires={}",
            snap.version,
            snap.allow_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            snap.block_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            snap.override_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            snap.allow_bloom.is_some(),
            snap.block_bloom.is_some(),
            snap.suffix.as_ref().map(SuffixTable::entry_count).unwrap_or(0),
            snap.allow_expires.len(),
            snap.suffix_allow_expires.len(),
        );
        Ok(snap)
    }

    /// L1 lookup using the wall clock (tests / callers without an injected host time).
    pub fn lookup_l1(&self, authority: &str) -> (LocalVerdict, L1HitKind) {
        self.lookup_l1_at(authority, wall_clock_ms())
    }

    /// L1 lookup at ``now_ms`` (proxy-wasm host clock in production).
    ///
    /// Timed allows in ``allow_expires`` stop matching at their end time even if the
    /// sidecar is down and no new snapshot arrives (W4-H). So do tenant wildcard bases in
    /// ``suffix_allow_expires`` (W11 s07a).
    pub fn lookup_l1_at(&self, authority: &str, now_ms: u64) -> (LocalVerdict, L1HitKind) {
        let domain = normalize_host(authority);
        if domain.is_empty() {
            return (LocalVerdict::Miss, L1HitKind::Miss);
        }

        // W2-PF23 / CTO: an operator override always wins over lists and every
        // suffix/wildcard rule. Miss so the sidecar applies the override verdict.
        // Bloom false positives still never hard-block (BlockBloom → Miss below).
        if self
            .override_exact
            .as_ref()
            .is_some_and(|s| s.contains(&domain))
        {
            return (LocalVerdict::Miss, L1HitKind::Override);
        }

        let suffix_hit = self.suffix.as_ref().and_then(|t| t.lookup_with_base(&domain));

        if matches!(suffix_hit, Some((VERDICT_BLOCK, _, _))) {
            return (LocalVerdict::Block, L1HitKind::SuffixBlock);
        }
        if self
            .block_exact
            .as_ref()
            .is_some_and(|s| s.contains(&domain))
        {
            return (LocalVerdict::Block, L1HitKind::BlockExact);
        }
        if self
            .block_bloom
            .as_ref()
            .is_some_and(|b| b.might_contain(&domain))
        {
            // Bloom FP must not hard-block at edge; sidecar confirms before block.
            return (LocalVerdict::Miss, L1HitKind::BlockBloom);
        }
        if let Some((VERDICT_ALLOW, class, base)) = suffix_hit {
            if class == CDN_CLASS_DEDICATED || class == CDN_CLASS_TENANT {
                // W4-H P3: SuffixAllow honours allow_expires (same gate as AllowExact/Bloom).
                // W11 s07a: and the matched tenant base's own end time; a shorter base never stands in for it.
                if is_allow_active(&domain, &self.allow_expires, now_ms)
                    && suffix_base_active(class, base, &self.suffix_allow_expires, now_ms)
                {
                    return (LocalVerdict::Allow, L1HitKind::SuffixAllow);
                }
                // Expired / malformed timed allow: do not honour; fall through.
            }
        }
        if self
            .allow_exact
            .as_ref()
            .is_some_and(|s| s.contains(&domain))
        {
            if is_allow_active(&domain, &self.allow_expires, now_ms) {
                return (LocalVerdict::Allow, L1HitKind::AllowExact);
            }
            // Expired / malformed timed allow: do not honour; fall through (Miss unless bloom).
        }
        if self
            .allow_bloom
            .as_ref()
            .is_some_and(|b| b.might_contain(&domain))
        {
            if is_allow_active(&domain, &self.allow_expires, now_ms) {
                return (LocalVerdict::Allow, L1HitKind::AllowBloom);
            }
        }
        (LocalVerdict::Miss, L1HitKind::Miss)
    }

    pub fn lookup(&self, host: &str) -> LocalVerdict {
        self.lookup_l1(host).0
    }

    pub fn lookup_at(&self, host: &str, now_ms: u64) -> LocalVerdict {
        self.lookup_l1_at(host, now_ms).0
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    /// W11-S05: is this request's host scoped? `domain` is `normalize_host(authority)` (the same host as the L1
    /// lookup and the L2 key, round 2 F2).
    pub fn scoped_match(&self, domain: &str) -> ScopedMatch {
        self.scoped.matches(domain)
    }

    /// The bundle's fallback for this exact scoped host (E-29), when the scoped set is readable.
    pub fn scoped_fallback(&self, authority: &str) -> Option<ScopedFallback> {
        self.scoped.fallback(authority)
    }

    /// The scoped set's revision (0: none, or unreadable). Part of every L2 key.
    pub fn scoped_rev(&self) -> u64 {
        self.scoped.rev()
    }

    pub fn scoped_unreadable(&self) -> Option<ScopedUnreadable> {
        self.scoped.unreadable()
    }

    /// The same snapshot with its scoped part unreadable: every host goes to the sidecar (fail closed).
    pub fn with_scoped_unreadable(&self, reason: ScopedUnreadable) -> Self {
        warn!(
            "swg_wasm_scoped_unreadable reason={}: every host goes to the sidecar (no L1 allow, no L2, no static \
             shortcut, no fallback) until a readable bundle",
            reason.label()
        );
        let mut snap = self.clone();
        snap.scoped = ScopedHosts::Unreadable(reason);
        snap
    }
}

fn decode_bloom_b64(b64: &str, bits: usize, hashes: usize) -> Option<BloomFilter> {
    let trimmed = b64.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw = match BASE64_STANDARD.decode(trimmed.as_bytes()) {
        Ok(v) => v,
        Err(e) => {
            warn!("plugin policy bloom_b64 decode failed: {e}");
            return None;
        }
    };
    let raw_len = raw.len();
    BloomFilter::from_bytes(&raw, bits, hashes).or_else(|| {
        warn!(
            "plugin policy bloom invalid (bits={bits} hashes={hashes} raw_len={raw_len})"
        );
        None
    })
}

fn decode_exact_b64(b64: Option<&str>) -> Option<ExactDomainSet> {
    let text = b64?.trim();
    if text.is_empty() {
        return None;
    }
    let raw = match BASE64_STANDARD.decode(text.as_bytes()) {
        Ok(v) => v,
        Err(e) => {
            warn!("plugin policy exact_b64 decode failed: {e}");
            return None;
        }
    };
    let raw_len = raw.len();
    ExactDomainSet::from_bytes(raw).or_else(|| {
        warn!("plugin policy exact_b64 payload invalid (raw_len={raw_len})");
        None
    })
}

pub(crate) fn normalize_label(label: &str) -> String {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("xn--") {
        return lower;
    }
    if trimmed.is_ascii() {
        return lower;
    }
    punycode::encode(trimmed)
        .map(|enc| format!("xn--{}", enc))
        .unwrap_or(lower)
}

pub fn parse_plugin_config(raw: &[u8]) -> PluginConfig {
    serde_json::from_slice(raw).unwrap_or(PluginConfig {
        policy_dir: default_policy_dir(),
        shadow: true,
        enforce: false,
        fail_open: false,
        policy_bundle: None,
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
    })
}

/// Match DLP_SAAS_RBI_HOSTS semantics (exact or DNS suffix).
pub fn host_matches_saas_rbi(domain: &str, saas_rbi_hosts: &str) -> bool {
    let d = normalize_host(domain);
    if d.is_empty() || saas_rbi_hosts.trim().is_empty() {
        return false;
    }
    for part in saas_rbi_hosts.split(',') {
        let h = normalize_host(part.trim());
        if h.is_empty() {
            continue;
        }
        if d == h || d.ends_with(&format!(".{}", h)) {
            return true;
        }
    }
    false
}

/// Map R10b L1 hit kind to Prometheus ``kind`` label value.
pub fn l1_hit_kind_metric_label(kind: L1HitKind) -> &'static str {
    match kind {
        L1HitKind::Miss | L1HitKind::Override => "miss",
        L1HitKind::SuffixBlock | L1HitKind::SuffixAllow => "suffix",
        L1HitKind::BlockExact | L1HitKind::AllowExact => "exact",
        L1HitKind::BlockBloom | L1HitKind::AllowBloom => "bloom",
    }
}

/// Appeal / remote-browser paths on the configured gateway vhost (plain ``:80`` through the proxy).
/// Exact methods and paths only: ``POST /appeal``, ``POST /appeal/rbi/sessions``,
/// ``GET /appeal/rbi/launch/{id}``, ``GET /appeal/rbi/launch/{id}/status`` (``{id}`` = 32 hex chars).
pub fn appeal_path_bypass(method: &str, path: &str, host: &str, appeal_bypass_host: &str) -> bool {
    let expected = normalize_host(appeal_bypass_host);
    if expected.is_empty() || normalize_host(host) != expected {
        return false;
    }
    let path_only = path.split('?').next().unwrap_or("");
    let method = method.trim().to_ascii_uppercase();
    match method.as_str() {
        "POST" if path_only == "/appeal" || path_only == "/appeal/rbi/sessions" => true,
        "GET" if is_appeal_rbi_launch_path(path_only) => true,
        _ => false,
    }
}

/// ``/appeal/rbi/launch/{id}`` or ``/appeal/rbi/launch/{id}/status`` with ``{id}`` = 32 hex chars.
fn is_appeal_rbi_launch_path(path: &str) -> bool {
    const PREFIX: &str = "/appeal/rbi/launch/";
    let Some(rest) = path.strip_prefix(PREFIX) else {
        return false;
    };
    let (id, tail) = match rest.split_once('/') {
        None => (rest, ""),
        Some((id, "status")) => (id, "status"),
        Some(_) => return false,
    };
    id.len() == 32
        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && (tail.is_empty() || tail == "status")
}

/// The TLS bump's CRL path (W5F-REV, B10): ``/amastan/pki/`` + 16 or more lowercase hex (the CA key id) + ``.crl``.
/// No upper bound: Envoy 1.30 refuses a bounded ``{16,128}`` at its default RE2 program-size limit, and a longer id
/// only reaches the bump's fixed cluster, which 404s any id but the current CA's. Same values as Go
/// ``tlsbump.CRLPathPrefix`` / ``CRLPathSuffix`` / ``CRLKeyIDHexMin`` and
/// the renderer's ``INSPECTION_CRL_PATH_REGEX`` (``^/amastan/pki/[0-9a-f]{16,}\.crl$``).
pub const INSPECTION_CRL_PATH_PREFIX: &str = "/amastan/pki/";
pub const INSPECTION_CRL_PATH_SUFFIX: &str = ".crl";
pub const INSPECTION_CRL_HEX_MIN: usize = 16;

/// GET/HEAD of the bump's CRL on the appliance data address, the CDP of every bump leaf (W5F-REV, B10).
/// Envoy's route sends exactly this to the fixed ``tls_bump_crl_cluster``, never the forward proxy. The
/// authority is a string match on the literal set Envoy's route accepts (``<data ip>`` or ``<data ip>:80``):
/// no trailing dot, no IPv4-mapped IPv6, no ``:080`` or empty port. The whole ``:path`` must match, so a
/// query string is refused. An empty, non-IPv4, loopback or unspecified ``appeal_tls_connect_ip`` disables it.
pub fn inspection_crl_bypass(method: &str, path: &str, authority: &str, appeal_tls_connect_ip: &str) -> bool {
    if !matches!(method, "GET" | "HEAD") || !is_inspection_crl_path(path) {
        return false;
    }
    let host = match authority.split_once(':') {
        None => authority,
        Some((host, "80")) => host,
        Some(_) => return false,
    };
    if host != appeal_tls_connect_ip {
        return false;
    }
    appeal_tls_connect_ip
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|v4| !v4.is_loopback() && !v4.is_unspecified())
}

/// ``/amastan/pki/<16 or more lowercase hex>.crl`` and nothing else.
fn is_inspection_crl_path(path: &str) -> bool {
    let Some(id) = path
        .strip_prefix(INSPECTION_CRL_PATH_PREFIX)
        .and_then(|rest| rest.strip_suffix(INSPECTION_CRL_PATH_SUFFIX))
    else {
        return false;
    };
    id.len() >= INSPECTION_CRL_HEX_MIN
        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// CONNECT to the appliance data TLS listener (``appeal_tls_connect_ip`` / ``SWG_DATA_IP``, port 8443).
/// Rejects empty, non-IPv4, loopback (``127.0.0.0/8``), and unspecified (``0.0.0.0``). Host names and
/// every other port stay refused. ``appeal_bypass_host`` is for path bypass only (W3-R1 r5/r8).
pub fn appeal_tls_connect_bypass(authority: &str, appeal_tls_connect_ip: &str) -> bool {
    let want = canonical_ip_host(appeal_tls_connect_ip);
    if want.is_empty() {
        return false;
    }
    let Ok(v4) = want.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    if v4.is_loopback() || v4.is_unspecified() {
        return false;
    }
    let port = crate::request_plan::connect_port(authority).unwrap_or(0);
    if port != 8443 {
        return false;
    }
    let got = canonical_ip_host(authority_host(authority));
    !got.is_empty() && got == want
}

fn authority_host(authority: &str) -> &str {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[') {
        return rest.split_once(']').map(|(h, _)| h).unwrap_or("");
    }
    // host:port or bare host (IPv4 / name); take the host only.
    match a.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => a,
    }
}

/// IPv4 / IPv4-mapped IPv6 → dotted IPv4; other IPv6 → canonical string; names → empty.
fn canonical_ip_host(host: &str) -> String {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if h.is_empty() {
        return String::new();
    }
    if let Ok(v4) = h.parse::<std::net::Ipv4Addr>() {
        return v4.to_string();
    }
    if let Ok(v6) = h.parse::<std::net::Ipv6Addr>() {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return v4.to_string();
        }
        return v6.to_string();
    }
    String::new()
}

/// Normalize :authority to lowercase ASCII hostname with punycode labels (IDN parity with Python `classifier_utils.normalize_hostname_idna`). FA-037
/// True for a DNS name the TLS bump can mint a certificate for (not an IP literal).
pub fn is_bump_host(host: &str) -> bool {
    let h = normalize_host(host);
    if h.is_empty() || !h.contains('.') || h.starts_with('[') || h.contains(':') {
        return false;
    }
    if h.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

pub fn normalize_host(authority: &str) -> String {
    // W11-S05 round 2 (CTO ruling W11 S5, F2): the host is what follows the last `@`; userinfo is never the host
    // (`alice:pw@host` was `alice`, so two hosts shared one L1 answer and one L2 key).
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = authority
        .split(':')
        .next()
        .unwrap_or(authority)
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() {
        return String::new();
    }
    host.split('.')
        .map(normalize_label)
        .collect::<Vec<_>>()
        .join(".")
}

/// CDN / asset CONNECT hosts (e.g. p16-*.tiktokcdn.com). Keep apex and www only.
pub fn is_subdomain_connect_noise(host: &str) -> bool {
    let h = normalize_host(host);
    if h.is_empty() {
        return false;
    }
    let labels: Vec<&str> = h.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return false;
    }
    if labels.len() == 3 && labels[0] == "www" {
        return false;
    }
    true
}

pub fn map_hit_type_to_verdict(hit_type: &str) -> LocalVerdict {
    match hit_type.trim().to_lowercase().as_str() {
        "whitelist" => LocalVerdict::Allow,
        "blocklist" | "override_block" => LocalVerdict::Block,
        _ => LocalVerdict::Miss,
    }
}

pub fn classify_verdict_to_local(verdict: &str) -> LocalVerdict {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "block" => LocalVerdict::Block,
        "allow" => LocalVerdict::Allow,
        "rbi" => LocalVerdict::Miss, // four-week: do not cache-map rbi to allow
        "warn" => LocalVerdict::Miss, // D14: per-user warning page, never a shared block
        _ => LocalVerdict::Miss,
    }
}

/// Verdict to store in the shared L2 cache. D14: the sidecar marks per-user answers
/// (`warn`, `allow` after "Continue") with `cacheable: false` — never store those, or one
/// user's choice becomes everybody's.
pub fn l2_cache_verdict(verdict: &str, cacheable: Option<bool>) -> LocalVerdict {
    if cacheable == Some(false) {
        return LocalVerdict::Miss;
    }
    classify_verdict_to_local(verdict)
}

/// W11-S05 (T-W-04): the verdict to store for this request's host. An answer for a scoped host (or with the
/// scoped set unreadable) never enters L2, whatever `cacheable` says; otherwise `l2_cache_verdict`.
pub fn l2_cache_verdict_for(verdict: &str, cacheable: Option<bool>, scoped: ScopedMatch) -> LocalVerdict {
    if scoped.asks_sidecar() {
        return LocalVerdict::Miss;
    }
    l2_cache_verdict(verdict, cacheable)
}

pub fn local_verdict_header(v: LocalVerdict) -> &'static str {
    match v {
        LocalVerdict::Allow => "allow",
        LocalVerdict::Block => "block",
        LocalVerdict::Miss => "miss",
    }
}

/// Maximum bytes read from the sidecar `/classify` response body.
pub const MAX_CLASSIFY_BODY: usize = 65536;
/// Full edge-policy bundle JSON can be several MB (inline exacts + blooms).
pub const MAX_BUNDLE_FETCH_BODY: usize = 10 * 1024 * 1024;

pub fn clamp_classify_body_size(body_size: usize) -> usize {
    body_size.min(MAX_CLASSIFY_BODY)
}

/// W11-S05 round 2 (F5): a bundle answer this long cannot be read whole (`clamp_bundle_fetch_body_size`).
pub fn bundle_body_over_limit(body_size: usize) -> bool {
    body_size > MAX_BUNDLE_FETCH_BODY
}

pub fn clamp_bundle_fetch_body_size(body_size: usize) -> usize {
    body_size.min(MAX_BUNDLE_FETCH_BODY)
}

/// Build the URL sent to sidecar `/classify`, honoring `:scheme` for non-CONNECT requests.
pub fn build_classify_url(scheme: Option<&str>, method: &str, host: &str, path: &str) -> String {
    let scheme = scheme.unwrap_or("https");
    if method == "CONNECT" {
        format!("https://{}", host)
    } else {
        format!("{}://{}{}", scheme, host, path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassifyVerdictAction {
    Block,
    Rbi,
    Allow,
    /// D14: AI-only suspicion — serve the sidecar's warning page (HTTP) or allow + audit (CONNECT).
    Warn,
    /// Unrecognized sidecar verdict — fail closed (503).
    Unknown,
}

pub fn classify_verdict_action(verdict: &str) -> ClassifyVerdictAction {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "block" => ClassifyVerdictAction::Block,
        "rbi" => ClassifyVerdictAction::Rbi,
        "allow" => ClassifyVerdictAction::Allow,
        "warn" => ClassifyVerdictAction::Warn,
        _ => ClassifyVerdictAction::Unknown,
    }
}

/// Parse FastAPI license fault JSON (HTTP 402/403) from sidecar classify.
pub fn parse_license_fault_html(body: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct LicenseDetail {
        code: String,
        #[serde(default)]
        license_html: Option<String>,
        #[serde(default)]
        fault_type: Option<String>,
    }
    #[derive(Deserialize)]
    struct ErrorBody {
        detail: LicenseDetail,
    }
    let parsed: ErrorBody = serde_json::from_slice(body).ok()?;
    let code = parsed.detail.code.to_ascii_uppercase();
    let is_license = parsed.detail.fault_type.as_deref() == Some("license")
        || matches!(code.as_str(), "MISSING" | "EXPIRED" | "INVALID");
    if !is_license {
        return None;
    }
    parsed
        .detail
        .license_html
        .filter(|h| !h.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn make_bloom_with(domains: &[&str], bits: usize, hashes: usize) -> BloomFilter {
        let mut bytes = vec![0u8; (bits + 7) / 8];
        for d in domains {
            for idx in bit_indexes(d, bits, hashes) {
                bytes[idx / 8] |= 1 << (idx % 8);
            }
        }
        BloomFilter::from_bytes(&bytes, bits, hashes).unwrap()
    }

    fn write_snapshot_dir(
        dir: &Path,
        allow_exact: &[&str],
        block_exact: &[&str],
        allow_bloom_domains: &[&str],
        block_bloom_domains: &[&str],
    ) {
        std::fs::create_dir_all(dir).unwrap();
        let bits = 4096usize;
        let hashes = 5usize;
        let allow_bloom = make_bloom_with(allow_bloom_domains, bits, hashes);
        let block_bloom = make_bloom_with(block_bloom_domains, bits, hashes);
        let version = 42u64;
        let prefix = format!("global-v{version}");
        let exact = serde_json::json!({
            "tenant_id": "global",
            "version": version,
            "allow": allow_exact,
            "block": block_exact,
        });
        std::fs::write(
            dir.join(format!("{prefix}.exact.json")),
            serde_json::to_string(&exact).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join(format!("{prefix}.allow.bloom")), allow_bloom.as_bytes()).unwrap();
        std::fs::write(dir.join(format!("{prefix}.block.bloom")), block_bloom.as_bytes()).unwrap();
        let manifest = serde_json::json!({
            "tenant_id": "global",
            "version": version,
            "built_at": "2026-01-01T00:00:00+00:00",
            "bloom_bits": bits,
            "bloom_hashes": hashes,
            "files": {
                "exact": format!("{prefix}.exact.json"),
                "allow_bloom": format!("{prefix}.allow.bloom"),
                "block_bloom": format!("{prefix}.block.bloom"),
            }
        });
        std::fs::write(dir.join("current.json"), serde_json::to_string(&manifest).unwrap()).unwrap();
    }

    fn temp_test_dir(name: &str) -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("swg-{name}-{stamp}"))
    }

    #[test]
    fn bump_host_only_dns_names() {
        assert!(is_bump_host("example.com:443"));
        assert!(is_bump_host("Mail.Example.org"));
        assert!(!is_bump_host("10.0.0.5:443"));
        assert!(!is_bump_host("[2001:db8::1]:443"));
        assert!(!is_bump_host("localhost:443"));
        assert!(!is_bump_host(""));
    }

    #[test]
    fn plugin_config_tls_inspect_defaults_off() {
        let c = parse_plugin_config(br#"{"enforce":true}"#);
        assert!(!c.tls_inspect);
        let c = parse_plugin_config(br#"{"tls_inspect":true}"#);
        assert!(c.tls_inspect);
    }

    #[test]
    fn normalize_host_strips_port() {
        assert_eq!(normalize_host("Example.COM:443"), "example.com");
    }

    #[test]
    fn host_normalization_matches_shared_fixture() {
        let raw = include_str!("../../sidecar/tests/fixtures/host_normalization_vectors.json");
        let cases: Vec<serde_json::Value> = serde_json::from_str(raw).expect("fixture json");
        for case in cases {
            let input = case["input"].as_str().expect("input");
            let expected = case["expected"].as_str().expect("expected");
            assert_eq!(normalize_host(input), expected, "input={input}");
        }
    }

    #[test]
    fn bloom_might_contain_roundtrip() {
        let bits = 4096usize;
        let hashes = 5usize;
        let mut bytes = vec![0u8; (bits + 7) / 8];
        for idx in bit_indexes("bloom-only.example", bits, hashes) {
            bytes[idx / 8] |= 1 << (idx % 8);
        }
        let bloom = BloomFilter::from_bytes(&bytes, bits, hashes).unwrap();
        assert!(bloom.might_contain("bloom-only.example"));
        assert!(!bloom.might_contain("absent.example"));
    }

    #[test]
    fn load_snapshot_uses_bloom_when_not_in_exact() {
        let dir = temp_test_dir("bloom-load");
        write_snapshot_dir(
            &dir,
            &[],
            &[],
            &["allowed-bloom.example"],
            &["blocked-bloom.example"],
        );
        let snap = PolicySnapshot::load_from_dir(dir.to_str().unwrap());
        assert_eq!(snap.lookup("allowed-bloom.example"), LocalVerdict::Allow);
        let (bb_verdict, bb_kind) = snap.lookup_l1("blocked-bloom.example");
        assert_eq!(bb_verdict, LocalVerdict::Miss);
        assert_eq!(bb_kind, L1HitKind::BlockBloom);
        assert_eq!(snap.lookup("unknown.example"), LocalVerdict::Miss);
    }

    #[test]
    fn load_snapshot_graceful_when_bloom_missing() {
        let dir = temp_test_dir("bloom-missing");
        write_snapshot_dir(
            &dir,
            &["good.example"],
            &["bad.example"],
            &[],
            &[],
        );
        std::fs::remove_file(dir.join("global-v42.allow.bloom")).ok();
        let snap = PolicySnapshot::load_from_dir(dir.to_str().unwrap());
        assert_eq!(snap.lookup("good.example"), LocalVerdict::Allow);
        assert_eq!(snap.lookup("bad.example"), LocalVerdict::Block);
    }

    #[test]
    fn build_classify_url_uses_https_scheme() {
        assert_eq!(
            build_classify_url(Some("https"), "GET", "example.com", "/path"),
            "https://example.com/path"
        );
    }

    #[test]
    fn build_classify_url_defaults_to_https() {
        assert_eq!(
            build_classify_url(None, "GET", "example.com", "/"),
            "https://example.com/"
        );
    }

    #[test]
    fn build_classify_url_connect_ignores_scheme() {
        assert_eq!(
            build_classify_url(Some("http"), "CONNECT", "example.com:443", ""),
            "https://example.com:443"
        );
    }

    #[test]
    fn clamp_classify_body_size_caps_large_responses() {
        assert_eq!(clamp_classify_body_size(100), 100);
        assert_eq!(clamp_classify_body_size(MAX_CLASSIFY_BODY + 1), MAX_CLASSIFY_BODY);
    }

    #[test]
    fn classify_verdict_action_is_case_insensitive() {
        assert_eq!(classify_verdict_action("BLOCK"), ClassifyVerdictAction::Block);
        assert_eq!(classify_verdict_action("Rbi"), ClassifyVerdictAction::Rbi);
        assert_eq!(classify_verdict_action("allow"), ClassifyVerdictAction::Allow);
        assert_eq!(classify_verdict_action("Warn"), ClassifyVerdictAction::Warn);
        assert_eq!(classify_verdict_action("unknown"), ClassifyVerdictAction::Unknown);
    }

    #[test]
    fn warn_is_never_cached_in_l2() {
        assert_eq!(classify_verdict_to_local("warn"), LocalVerdict::Miss);
        assert_eq!(l2_cache_verdict("warn", None), LocalVerdict::Miss);
        assert_eq!(l2_cache_verdict("warn", Some(false)), LocalVerdict::Miss);
    }

    #[test]
    fn non_cacheable_allow_is_not_cached_in_l2() {
        // "Continue" on a warning: allow for this user only.
        assert_eq!(l2_cache_verdict("allow", Some(false)), LocalVerdict::Miss);
        assert_eq!(l2_cache_verdict("block", Some(false)), LocalVerdict::Miss);
        assert_eq!(l2_cache_verdict("allow", None), LocalVerdict::Allow);
        assert_eq!(l2_cache_verdict("allow", Some(true)), LocalVerdict::Allow);
        assert_eq!(l2_cache_verdict("block", None), LocalVerdict::Block);
    }

    #[test]
    fn fast_path_static_allows_are_never_cached_blocks_are() {
        assert_eq!(l2_cache_verdict("allow", Some(false)), LocalVerdict::Miss);
        assert_eq!(l2_cache_verdict("block", None), LocalVerdict::Block);
    }

    #[test]
    fn appeal_path_bypass_requires_post_and_vhost() {
        assert!(appeal_path_bypass(
            "POST",
            "/appeal",
            "gw.example.com",
            "gw.example.com"
        ));
        assert!(!appeal_path_bypass(
            "GET",
            "/appeal",
            "gw.example.com",
            "gw.example.com"
        ));
        assert!(!appeal_path_bypass(
            "POST",
            "/appeal",
            "evil.example.com",
            "gw.example.com"
        ));
        assert!(!appeal_path_bypass("POST", "/appeal", "gw.example.com", ""));
    }

    #[test]
    fn appeal_path_bypass_covers_rbi_session_and_launch_exact_paths() {
        let host = "192.0.2.10";
        let id = "0123456789abcdef0123456789abcdef";
        assert!(appeal_path_bypass(
            "POST",
            "/appeal/rbi/sessions",
            host,
            host
        ));
        assert!(appeal_path_bypass(
            "GET",
            &format!("/appeal/rbi/launch/{id}"),
            host,
            host
        ));
        assert!(appeal_path_bypass(
            "GET",
            &format!("/appeal/rbi/launch/{id}/status"),
            host,
            host
        ));
        // Query string ignored; method and path must stay exact.
        assert!(appeal_path_bypass(
            "GET",
            &format!("/appeal/rbi/launch/{id}/status?x=1"),
            host,
            host
        ));
        assert!(!appeal_path_bypass(
            "POST",
            &format!("/appeal/rbi/launch/{id}"),
            host,
            host
        ));
        assert!(!appeal_path_bypass(
            "GET",
            "/appeal/rbi/sessions",
            host,
            host
        ));
        assert!(!appeal_path_bypass(
            "GET",
            "/appeal/rbi/launch/not-a-hex-id",
            host,
            host
        ));
        assert!(!appeal_path_bypass(
            "GET",
            &format!("/appeal/rbi/launch/{id}/extra"),
            host,
            host
        ));
        assert!(!appeal_path_bypass(
            "POST",
            "/appeal/rbi/sessions/extra",
            host,
            host
        ));
        assert!(!appeal_path_bypass(
            "POST",
            "/appeal/rbi/sessions",
            "evil.example.com",
            host
        ));
    }

    #[test]
    fn appeal_tls_connect_bypass_only_data_ip_on_8443() {
        let data = "192.0.2.10";
        assert!(appeal_tls_connect_bypass(&format!("{data}:8443"), data));
        // No port → CONNECT default 443, not the TLS listener hole.
        assert!(!appeal_tls_connect_bypass(data, data));
        assert!(!appeal_tls_connect_bypass(&format!("{data}:8444"), data));
        assert!(!appeal_tls_connect_bypass(&format!("{data}:443"), data));
        assert!(!appeal_tls_connect_bypass(&format!("{data}:80"), data));
        assert!(!appeal_tls_connect_bypass(&format!("{data}:22"), data));
        assert!(!appeal_tls_connect_bypass("192.0.2.11:8443", data));
        assert!(!appeal_tls_connect_bypass("198.51.100.20:8443", data));
        assert!(!appeal_tls_connect_bypass("swg-data.example.com:8443", data));
        assert!(!appeal_tls_connect_bypass(
            "swg-data.example.com:8443",
            "swg-data.example.com"
        ));
        assert!(!appeal_tls_connect_bypass(&format!("{data}:8443"), ""));
        assert!(appeal_tls_connect_bypass(&format!("[::ffff:{data}]:8443"), data));
    }

    /// W3-R1 r8: the CONNECT hole rejects loopback / unspecified even if a bad config wrote them.
    #[test]
    fn appeal_tls_connect_bypass_rejects_loopback_unspecified_and_empty() {
        assert!(!appeal_tls_connect_bypass("127.0.0.1:8443", "127.0.0.1"));
        assert!(!appeal_tls_connect_bypass("127.1.2.3:8443", "127.1.2.3"));
        assert!(!appeal_tls_connect_bypass("0.0.0.0:8443", "0.0.0.0"));
        assert!(!appeal_tls_connect_bypass("10.0.3.15:8443", ""));
        assert!(!appeal_tls_connect_bypass(
            "[::ffff:127.0.0.1]:8443",
            "::ffff:127.0.0.1"
        ));
    }

    /// W3-R1 r8: plugin config carries a dedicated appeal_tls_connect_ip (SWG_DATA_IP), separate from
    /// appeal_bypass_host (path bypass only).
    #[test]
    fn plugin_config_parses_appeal_tls_connect_ip_apart_from_bypass_host() {
        let cfg = parse_plugin_config(
            br#"{"appeal_bypass_host":"198.51.100.20","appeal_tls_connect_ip":"10.0.3.15"}"#,
        );
        assert_eq!(cfg.appeal_bypass_host, "198.51.100.20");
        assert_eq!(cfg.appeal_tls_connect_ip, "10.0.3.15");
        assert!(appeal_tls_connect_bypass("10.0.3.15:8443", &cfg.appeal_tls_connect_ip));
        assert!(!appeal_tls_connect_bypass(
            "198.51.100.20:8443",
            &cfg.appeal_tls_connect_ip
        ));
        let empty = parse_plugin_config(br#"{"appeal_bypass_host":"10.0.3.15"}"#);
        assert_eq!(empty.appeal_tls_connect_ip, "");
        assert!(!appeal_tls_connect_bypass(
            "10.0.3.15:8443",
            &empty.appeal_tls_connect_ip
        ));
    }

    #[test]
    fn parse_license_fault_html_extracts_page() {
        let body = br#"{"detail":{"code":"MISSING","message":"No license","fault_type":"license","license_html":"<html>license</html>"}}"#;
        assert_eq!(
            parse_license_fault_html(body).as_deref(),
            Some("<html>license</html>")
        );
    }

    #[test]
    fn parse_license_fault_html_rejects_policy_shape() {
        let body = br#"{"detail":{"code":"FORBIDDEN","message":"nope"}}"#;
        assert!(parse_license_fault_html(body).is_none());
    }

    #[test]
    fn parse_license_fault_html_accepts_code_without_fault_type() {
        let body = br#"{"detail":{"code":"EXPIRED","license_html":"<p>expired</p>"}}"#;
        assert_eq!(
            parse_license_fault_html(body).as_deref(),
            Some("<p>expired</p>")
        );
    }

    #[test]
    fn l1_hit_kind_metric_label_covers_funnel() {
        assert_eq!(l1_hit_kind_metric_label(L1HitKind::Miss), "miss");
        assert_eq!(l1_hit_kind_metric_label(L1HitKind::SuffixAllow), "suffix");
        assert_eq!(l1_hit_kind_metric_label(L1HitKind::AllowExact), "exact");
        assert_eq!(l1_hit_kind_metric_label(L1HitKind::BlockBloom), "bloom");
    }

    #[test]
    fn classify_verdict_to_local_maps_json_verdict() {
        assert_eq!(classify_verdict_to_local("BLOCK"), LocalVerdict::Block);
        assert_eq!(classify_verdict_to_local("allow"), LocalVerdict::Allow);
        assert_eq!(classify_verdict_to_local("rbi"), LocalVerdict::Miss);
    }

    fn encode_suffix_bin(rules: &[(&str, u8, u8)]) -> Vec<u8> {
        let mut sorted: Vec<(&str, u8, u8)> = rules.to_vec();
        sorted.sort_by_key(|(s, _, _)| *s);
        let mut payload = Vec::new();
        let mut index_bytes = Vec::new();
        for (suffix, verdict, class) in &sorted {
            let offset = payload.len() as u32;
            payload.extend_from_slice(suffix.as_bytes());
            index_bytes.extend_from_slice(&offset.to_le_bytes());
            index_bytes.push(suffix.len() as u8);
            index_bytes.push(*verdict);
            index_bytes.push(*class);
            index_bytes.push(0u8);
        }
        let mut out = Vec::with_capacity(SUFFIX_HEADER_SIZE + index_bytes.len() + payload.len());
        out.extend_from_slice(SUFFIX_MAGIC);
        out.extend_from_slice(&SUFFIX_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&(rules.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(std::iter::repeat_n(0u8, 14));
        out.extend(index_bytes);
        out.extend(payload);
        out
    }

    #[test]
    fn suffix_table_matches_googlevideo_shard() {
        let blob = encode_suffix_bin(&[("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]);
        let table = SuffixTable::from_bytes(blob).unwrap();
        let hit = table.lookup("rr6---sn-test.googlevideo.com");
        assert_eq!(hit, Some((VERDICT_ALLOW, CDN_CLASS_DEDICATED)));
    }

    #[test]
    fn suffix_table_rejects_embedded_label() {
        let blob = encode_suffix_bin(&[("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]);
        let table = SuffixTable::from_bytes(blob).unwrap();
        assert!(table.lookup("evilgooglevideo.com").is_none());
    }

    #[test]
    fn lookup_l1_shared_suffix_is_miss() {
        let blob = encode_suffix_bin(&[("cloudfront.net", VERDICT_ALLOW, CDN_CLASS_SHARED)]);
        let mut snap = PolicySnapshot::empty();
        snap.loaded = true;
        snap.suffix = SuffixTable::from_bytes(blob);
        let (verdict, kind) = snap.lookup_l1("d111.cloudfront.net");
        assert_eq!(verdict, LocalVerdict::Miss);
        assert_eq!(kind, L1HitKind::Miss);
    }

    #[test]
    fn empty_snapshot_is_not_loaded() {
        assert!(!PolicySnapshot::empty().is_loaded());
    }

    #[test]
    fn plugin_policy_bundle_skeleton_requires_suffix_b64() {
        match PolicySnapshot::try_parse_plugin_policy(br#"{"version":1}"#) {
            Err(e) => assert!(e.contains("suffix_b64")),
            Ok(_) => panic!("expected missing suffix_b64 error"),
        }
    }

    #[test]
    fn plugin_policy_bundle_loads_suffix_from_base64() {
        let blob = encode_suffix_bin(&[("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]);
        let b64 = BASE64_STANDARD.encode(&blob);
        let inner = format!(r#"{{"version":42,"suffix_b64":"{b64}"}}"#);
        let snap = PolicySnapshot::try_parse_plugin_policy(inner.as_bytes()).expect("parse bundle");
        assert!(snap.is_loaded());
        assert_eq!(snap.version(), 42);
        let (verdict, kind) = snap.lookup_l1("rr6---sn-test.googlevideo.com");
        assert_eq!(verdict, LocalVerdict::Allow);
        assert_eq!(kind, L1HitKind::SuffixAllow);
    }

    fn encode_exact_bin(domains: &[&str]) -> Vec<u8> {
        let mut sorted: Vec<&str> = domains.to_vec();
        sorted.sort_unstable();
        let mut payload = Vec::new();
        let mut index_bytes = Vec::new();
        for domain in &sorted {
            let offset = payload.len() as u32;
            payload.extend_from_slice(domain.as_bytes());
            index_bytes.extend_from_slice(&offset.to_le_bytes());
            index_bytes.push(domain.len() as u8);
            index_bytes.extend(std::iter::repeat_n(0u8, 3));
        }
        let mut out = Vec::new();
        out.extend_from_slice(EXACT_MAGIC);
        out.extend_from_slice(&EXACT_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&(domains.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(std::iter::repeat_n(0u8, 14));
        out.extend(index_bytes);
        out.extend(payload);
        out
    }

    #[test]
    fn plugin_policy_bundle_loads_exact_and_bloom_from_base64() {
        let suffix_blob = encode_suffix_bin(&[]);
        let allow_exact_blob = encode_exact_bin(&["trusted.example"]);
        let block_exact_blob = encode_exact_bin(&["evil.example"]);
        let bits = 4096usize;
        let hashes = 5usize;
        let allow_bloom = make_bloom_with(&["bloom-allow.example"], bits, hashes);
        let block_bloom = make_bloom_with(&["bloom-block.example"], bits, hashes);
        let inner = format!(
            r#"{{"version":7,"suffix_b64":"{}","allow_exact_b64":"{}","block_exact_b64":"{}","allow_bloom_b64":"{}","block_bloom_b64":"{}","bloom_bits":{},"bloom_hashes":{}}}"#,
            BASE64_STANDARD.encode(&suffix_blob),
            BASE64_STANDARD.encode(&allow_exact_blob),
            BASE64_STANDARD.encode(&block_exact_blob),
            BASE64_STANDARD.encode(allow_bloom.as_bytes()),
            BASE64_STANDARD.encode(block_bloom.as_bytes()),
            bits,
            hashes,
        );
        let snap = PolicySnapshot::try_parse_plugin_policy(inner.as_bytes()).expect("parse bundle");
        assert_eq!(snap.lookup("trusted.example"), LocalVerdict::Allow);
        assert_eq!(snap.lookup("evil.example"), LocalVerdict::Block);
        assert_eq!(snap.lookup("bloom-allow.example"), LocalVerdict::Allow);
        let (bb_verdict, bb_kind) = snap.lookup_l1("bloom-block.example");
        assert_eq!(bb_verdict, LocalVerdict::Miss);
        assert_eq!(bb_kind, L1HitKind::BlockBloom);
        assert_eq!(snap.lookup("unknown.example"), LocalVerdict::Miss);
    }

    #[test]
    fn exact_domain_set_binary_search() {
        let blob = encode_exact_bin(&["alpha.example", "beta.example", "gamma.example"]);
        let set = ExactDomainSet::from_bytes(blob).expect("parse exact set");
        assert!(set.contains("alpha.example"), "first element must match");
        assert!(set.contains("beta.example"), "middle element must match");
        assert!(set.contains("gamma.example"), "last element must match");
        assert!(!set.contains("missing.example"));
        assert!(!set.contains("alfa.example"));
    }

    #[test]
    fn exact_domain_set_binary_search_single_element() {
        let blob = encode_exact_bin(&["only.example"]);
        let set = ExactDomainSet::from_bytes(blob).expect("parse exact set");
        assert!(set.contains("only.example"));
        assert!(!set.contains("other.example"));
    }

    #[test]
    fn lookup_l1_suffix_allow_before_bloom() {
        let blob = encode_suffix_bin(&[("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]);
        let mut snap = PolicySnapshot::empty();
        snap.loaded = true;
        snap.suffix = SuffixTable::from_bytes(blob);
        let (verdict, kind) = snap.lookup_l1("rr1---sn-x.googlevideo.com");
        assert_eq!(verdict, LocalVerdict::Allow);
        assert_eq!(kind, L1HitKind::SuffixAllow);
    }

    #[test]
    fn lookup_l1_override_beats_suffix_allow() {
        // W2-PF23 / N11: fonts.gstatic.com under dedicated gstatic.com + override → Miss.
        let suffix = encode_suffix_bin(&[("gstatic.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]);
        let override_blob = encode_exact_bin(&["fonts.gstatic.com"]);
        let mut snap = PolicySnapshot::empty();
        snap.loaded = true;
        snap.suffix = SuffixTable::from_bytes(suffix);
        snap.override_exact = ExactDomainSet::from_bytes(override_blob);
        let (verdict, kind) = snap.lookup_l1("fonts.gstatic.com");
        assert_eq!(verdict, LocalVerdict::Miss);
        assert_eq!(kind, L1HitKind::Override);
        // Sibling still suffix-allowed.
        assert_eq!(
            snap.lookup_l1("ssl.gstatic.com"),
            (LocalVerdict::Allow, L1HitKind::SuffixAllow)
        );
    }

    #[test]
    fn lookup_l1_override_beats_suffix_block() {
        // W2-PF23 / F-315: allow override under a covering suffix BLOCK → Miss.
        let suffix = encode_suffix_bin(&[("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED)]);
        let override_blob = encode_exact_bin(&["safe.evil.com"]);
        let mut snap = PolicySnapshot::empty();
        snap.loaded = true;
        snap.suffix = SuffixTable::from_bytes(suffix);
        snap.override_exact = ExactDomainSet::from_bytes(override_blob);
        assert_eq!(
            snap.lookup_l1("safe.evil.com"),
            (LocalVerdict::Miss, L1HitKind::Override)
        );
        assert_eq!(
            snap.lookup_l1("other.evil.com"),
            (LocalVerdict::Block, L1HitKind::SuffixBlock)
        );
    }

    #[test]
    fn plugin_bundle_override_exact_b64_roundtrip() {
        let suffix_blob = encode_suffix_bin(&[("gstatic.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]);
        let override_blob = encode_exact_bin(&["fonts.gstatic.com"]);
        let inner = format!(
            r#"{{"version":48,"suffix_b64":"{}","override_exact_b64":"{}"}}"#,
            BASE64_STANDARD.encode(&suffix_blob),
            BASE64_STANDARD.encode(&override_blob),
        );
        let snap = PolicySnapshot::try_parse_plugin_policy(inner.as_bytes()).expect("parse");
        assert_eq!(
            snap.lookup_l1("fonts.gstatic.com"),
            (LocalVerdict::Miss, L1HitKind::Override)
        );
    }

    #[test]
    fn load_from_dir_loads_override_exact() {
        // W2-PF23-r2 / P3: disk path must answer the same as the plugin bundle for overrides.
        let dir = temp_test_dir("override-disk");
        std::fs::create_dir_all(&dir).unwrap();
        let version = 49u64;
        let prefix = format!("global-v{version}");
        let bits = 4096usize;
        let hashes = 5usize;
        let suffix_blob = encode_suffix_bin(&[("evil.com", VERDICT_BLOCK, CDN_CLASS_DEDICATED)]);
        let override_blob = encode_exact_bin(&["safe.evil.com"]);
        let exact = serde_json::json!({
            "tenant_id": "global",
            "version": version,
            "allow": [],
            "block": [],
        });
        std::fs::write(
            dir.join(format!("{prefix}.exact.json")),
            serde_json::to_string(&exact).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join(format!("{prefix}.suffix.bin")), &suffix_blob).unwrap();
        std::fs::write(dir.join(format!("{prefix}.override.exact.bin")), &override_blob).unwrap();
        std::fs::write(
            dir.join(format!("{prefix}.allow.bloom")),
            make_bloom_with(&[], bits, hashes).as_bytes(),
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("{prefix}.block.bloom")),
            make_bloom_with(&[], bits, hashes).as_bytes(),
        )
        .unwrap();
        let manifest = serde_json::json!({
            "tenant_id": "global",
            "version": version,
            "built_at": "2026-01-01T00:00:00+00:00",
            "bloom_bits": bits,
            "bloom_hashes": hashes,
            "files": {
                "exact": format!("{prefix}.exact.json"),
                "allow_bloom": format!("{prefix}.allow.bloom"),
                "block_bloom": format!("{prefix}.block.bloom"),
                "suffix": format!("{prefix}.suffix.bin"),
                "override_exact_bin": format!("{prefix}.override.exact.bin"),
            }
        });
        std::fs::write(dir.join("current.json"), serde_json::to_string(&manifest).unwrap()).unwrap();

        let snap = PolicySnapshot::load_from_dir(dir.to_str().unwrap());
        assert!(snap.is_loaded());
        assert_eq!(
            snap.lookup_l1("safe.evil.com"),
            (LocalVerdict::Miss, L1HitKind::Override)
        );
        assert_eq!(
            snap.lookup_l1("other.evil.com"),
            (LocalVerdict::Block, L1HitKind::SuffixBlock)
        );
    }

    // ---- Backend audit 2026-11: production edge cases (see backend-audit.md).
    // Tests marked #[ignore] pin a known bug (finding ID in the reason); remove the
    // ignore together with the fix. `cargo test -- --ignored` shows them failing.
    mod edge_cases_2026_11 {
        use super::*;

        fn block_suffix(domain: &str) -> PolicySnapshot {
            let blob = encode_suffix_bin(&[(domain, VERDICT_BLOCK, CDN_CLASS_DEDICATED)]);
            let mut snap = PolicySnapshot::empty();
            snap.loaded = true;
            snap.suffix = SuffixTable::from_bytes(blob);
            snap
        }

        #[test]
        fn uppercase_and_port_still_hit_block_suffix() {
            let snap = block_suffix("blocked.example");
            assert_eq!(snap.lookup_l1("WWW.BLOCKED.Example:443").0, LocalVerdict::Block);
            assert_eq!(snap.lookup_l1("cdn.blocked.example").0, LocalVerdict::Block);
        }

        #[test]
        fn lookalike_suffix_is_not_blocked() {
            let snap = block_suffix("blocked.example");
            assert_eq!(snap.lookup_l1("notblocked.example").0, LocalVerdict::Miss);
        }

        #[test]
        fn unicode_idn_normalizes_to_punycode() {
            assert_eq!(normalize_host("B\u{fc}cher.example"), "xn--bcher-kva.example");
            assert_eq!(normalize_host("XN--BCHER-KVA.example:443"), "xn--bcher-kva.example");
        }

        #[test]
        #[ignore = "BE-W01: suffix table validator rejects '-' so any xn--/hyphenated rule drops the table"]
        fn unicode_idn_hits_punycode_block_rule() {
            let snap = block_suffix("xn--bcher-kva.example");
            assert_eq!(snap.lookup_l1("www.b\u{fc}cher.example").0, LocalVerdict::Block);
        }

        #[test]
        #[ignore = "BE-W01: sidecar suffix_compiler accepts hyphens; Wasm rejects the whole blob"]
        fn hyphenated_suffix_rule_loads() {
            let blob = encode_suffix_bin(&[
                ("bad-site.example", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
                ("blocked.example", VERDICT_BLOCK, CDN_CLASS_DEDICATED),
            ]);
            assert!(SuffixTable::from_bytes(blob).is_some());
        }

        #[test]
        fn suffix_table_without_hyphen_loads() {
            let blob = encode_suffix_bin(&[("blocked.example", VERDICT_BLOCK, CDN_CLASS_DEDICATED)]);
            assert!(SuffixTable::from_bytes(blob).is_some());
        }

        #[test]
        fn ipv4_literals_are_not_bump_hosts() {
            assert!(!is_bump_host("10.0.0.1:443"));
            assert!(!is_bump_host("localhost"));
            assert!(!is_bump_host("sidecar-a"));
        }

        #[test]
        fn saas_rbi_match_is_label_bounded() {
            assert!(host_matches_saas_rbi("chat.openai.com:443", "openai.com"));
            assert!(!host_matches_saas_rbi("evilopenai.com", "openai.com"));
            assert!(host_matches_saas_rbi("OPENAI.COM", " , openai.com ,"));
        }

        #[test]
        #[ignore = "BE-W07: trailing dot not stripped, FQDN form bypasses L1 block"]
        fn trailing_dot_hits_block_suffix() {
            assert_eq!(normalize_host("blocked.example."), "blocked.example");
            let snap = block_suffix("blocked.example");
            assert_eq!(snap.lookup_l1("www.blocked.example.:443").0, LocalVerdict::Block);
        }

        #[test]
        #[ignore = "BE-W06: IPv6 literal split on ':' becomes '['"]
        fn ipv6_literal_keeps_address() {
            assert_eq!(normalize_host("[2001:db8::1]:443"), "[2001:db8::1]");
            assert_eq!(normalize_host("[::1]"), "[::1]");
        }

        #[test]
        #[ignore = "BE-W07: saas-rbi list misses FQDN form"]
        fn saas_rbi_trailing_dot() {
            assert!(host_matches_saas_rbi("chatgpt.com.", "chatgpt.com"));
        }

        #[test]
        #[ignore = "BE-W02: numeric shorthand IPv4 treated as a DNS name"]
        fn numeric_shorthand_ip_not_bump_host() {
            assert!(!is_bump_host("0x7f.1"));
            assert!(!is_bump_host("127.1"));
        }
    }

    // ---- W4-H: allow_expires honoured on the edge clock (sidecar-down case).
    mod allow_expires_w4h {
        use super::*;

        fn snap_with_allow(domain: &str, expires: Option<&HashMap<String, serde_json::Value>>) -> PolicySnapshot {
            let mut snap = PolicySnapshot::empty();
            snap.loaded = true;
            snap.allow_exact = ExactDomainSet::compile_from_domains(&[domain.to_string()]);
            snap.allow_expires = parse_allow_expires_map(expires);
            snap
        }

        #[test]
        fn before_expiry_allow_exact_still_allows() {
            let now = 1_700_000_000_000u64;
            let mut raw = HashMap::new();
            raw.insert("timed.example".into(), serde_json::json!(now + 60_000));
            let snap = snap_with_allow("timed.example", Some(&raw));
            assert_eq!(
                snap.lookup_l1_at("timed.example", now),
                (LocalVerdict::Allow, L1HitKind::AllowExact)
            );
        }

        #[test]
        fn after_expiry_allow_exact_becomes_miss() {
            let now = 1_700_000_000_000u64;
            let mut raw = HashMap::new();
            raw.insert("timed.example".into(), serde_json::json!(now - 1));
            let snap = snap_with_allow("timed.example", Some(&raw));
            assert_eq!(
                snap.lookup_l1_at("timed.example", now),
                (LocalVerdict::Miss, L1HitKind::Miss)
            );
        }

        #[test]
        fn missing_allow_expires_field_means_no_expiry() {
            let snap = snap_with_allow("permanent.example", None);
            assert_eq!(
                snap.lookup_l1_at("permanent.example", 9_999_999_999_999),
                (LocalVerdict::Allow, L1HitKind::AllowExact)
            );
            assert!(is_allow_active(
                "permanent.example",
                &AllowExpiresMap::new(),
                9_999_999_999_999
            ));
        }

        #[test]
        fn malformed_allow_expires_fail_closed_for_that_entry() {
            let now = 1_700_000_000_000u64;
            let mut raw = HashMap::new();
            raw.insert("timed.example".into(), serde_json::json!("not-a-timestamp"));
            raw.insert("other.example".into(), serde_json::json!(true));
            let snap = snap_with_allow("timed.example", Some(&raw));
            assert_eq!(
                snap.lookup_l1_at("timed.example", now),
                (LocalVerdict::Miss, L1HitKind::Miss)
            );
            // Sibling with no allow_expires entry stays permanent when compiled in.
            let mut snap2 = snap_with_allow("kept.example", Some(&raw));
            snap2.allow_exact = ExactDomainSet::compile_from_domains(&[
                "timed.example".into(),
                "kept.example".into(),
            ]);
            assert_eq!(
                snap2.lookup_l1_at("kept.example", now),
                (LocalVerdict::Allow, L1HitKind::AllowExact)
            );
            assert!(!is_allow_active(
                "other.example",
                &parse_allow_expires_map(Some(&raw)),
                now
            ));
        }

        #[test]
        fn plugin_bundle_loads_allow_expires() {
            let suffix_blob = encode_suffix_bin(&[]);
            let allow_exact_blob = encode_exact_bin(&["timed.example"]);
            let now = 1_700_000_000_000u64;
            let inner = format!(
                r#"{{"version":9,"suffix_b64":"{}","allow_exact_b64":"{}","allow_expires":{{"timed.example":{}}}}}"#,
                BASE64_STANDARD.encode(&suffix_blob),
                BASE64_STANDARD.encode(&allow_exact_blob),
                now + 1,
            );
            let snap = PolicySnapshot::try_parse_plugin_policy(inner.as_bytes()).expect("parse");
            assert_eq!(
                snap.lookup_l1_at("timed.example", now),
                (LocalVerdict::Allow, L1HitKind::AllowExact)
            );
            assert_eq!(
                snap.lookup_l1_at("timed.example", now + 2),
                (LocalVerdict::Miss, L1HitKind::Miss)
            );
        }

        #[test]
        fn l2_cached_allow_after_expiry_is_not_allow() {
            use crate::request_plan::{plan_plain_request, Decision, EdgePolicy, PlainRequest, DEFAULT_HTTP_PORTS};

            let now = 1_700_000_000_000u64;
            let mut raw = HashMap::new();
            raw.insert("timed.example".into(), serde_json::json!(now - 1));
            let snap = snap_with_allow("timed.example", Some(&raw));
            // L1 Miss after expiry, but L2 still holds Allow from before — must re-evaluate.
            assert_eq!(
                snap.lookup_l1_at("timed.example", now),
                (LocalVerdict::Miss, L1HitKind::Miss)
            );
            let edge = EdgePolicy {
                snapshot: &snap,
                http_ports: &DEFAULT_HTTP_PORTS,
                enforce: true,
                appeal_bypass_host: "",
                appeal_tls_connect_ip: "",
                saas_rbi_hosts: "",
                now_ms: now,
            };
            let req = PlainRequest {
                method: "GET",
                path: "/",
                authority: "timed.example",
                scheme: Some("https"),
                upgrade: false,
                content_length: None,
                chunked: false,
            };
            let plan = plan_plain_request(
                &req,
                &edge,
                || Some(LocalVerdict::Allow),
                || None,
            );
            assert_ne!(plan.decision, Decision::L2Allow);
            assert_ne!(
                honour_cached_verdict(LocalVerdict::Allow, "timed.example", &snap.allow_expires, now),
                Some(LocalVerdict::Allow)
            );
        }

        #[test]
        fn connect_deferred_allow_after_expiry_is_not_allow() {
            let now = 1_700_000_000_000u64;
            let mut raw = HashMap::new();
            raw.insert("timed.example".into(), serde_json::json!(now - 1));
            let snap = snap_with_allow("timed.example", Some(&raw));
            // CONNECT defers L1 Allow to sidecar then caches Allow; past expiry that cache is a miss.
            assert_eq!(
                honour_cached_verdict(
                    LocalVerdict::Allow,
                    "timed.example",
                    &snap.allow_expires,
                    now
                ),
                None
            );
            assert_eq!(
                honour_cached_verdict(
                    LocalVerdict::Block,
                    "timed.example",
                    &snap.allow_expires,
                    now
                ),
                Some(LocalVerdict::Block)
            );
        }

        #[test]
        fn l2_allow_unchanged_without_allow_expires() {
            let snap = snap_with_allow("permanent.example", None);
            let now = 9_999_999_999_999u64;
            assert_eq!(
                honour_cached_verdict(
                    LocalVerdict::Allow,
                    "permanent.example",
                    &snap.allow_expires,
                    now
                ),
                Some(LocalVerdict::Allow)
            );
            assert!(timed_allow_expires_ms("permanent.example", &snap.allow_expires).is_none());
        }

        #[test]
        fn suffix_allow_honours_is_allow_active() {
            // P3: SuffixAllow must not skip allow_expires (same gate as AllowExact/Bloom).
            let now = 1_700_000_000_000u64;
            let blob = encode_suffix_bin(&[("googlevideo.com", VERDICT_ALLOW, CDN_CLASS_DEDICATED)]);
            let mut snap = PolicySnapshot::empty();
            snap.loaded = true;
            snap.suffix = SuffixTable::from_bytes(blob);
            let host = "rr1---sn-x.googlevideo.com";
            // No allow_expires → SuffixAllow unchanged.
            assert_eq!(
                snap.lookup_l1_at(host, now),
                (LocalVerdict::Allow, L1HitKind::SuffixAllow)
            );
            let mut raw = HashMap::new();
            raw.insert(host.to_string(), serde_json::json!(now + 60_000));
            snap.allow_expires = parse_allow_expires_map(Some(&raw));
            assert_eq!(
                snap.lookup_l1_at(host, now),
                (LocalVerdict::Allow, L1HitKind::SuffixAllow)
            );
            raw.insert(host.to_string(), serde_json::json!(now - 1));
            snap.allow_expires = parse_allow_expires_map(Some(&raw));
            assert_eq!(
                snap.lookup_l1_at(host, now),
                (LocalVerdict::Miss, L1HitKind::Miss)
            );
        }
    }
}
