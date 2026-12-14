//! Load edge-policy snapshot files (exact domain sets + bloom filters + suffix table) for local allow/block lookup.

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use log::{info, warn};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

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
        let mut best_len = 0usize;
        let mut best: Option<(u8, u8)> = None;
        for candidate in dot_boundary_suffixes(host) {
            if let Some((verdict, cdn_class)) = self.find_exact(candidate) {
                let len = candidate.len();
                if len > best_len {
                    best_len = len;
                    best = Some((verdict, cdn_class));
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
        let h1 = u64::from_le_bytes(digest[0..8].try_into().expect("8 bytes"));
        let h2 = u64::from_le_bytes(digest[8..16].try_into().expect("8 bytes"));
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
    let h1 = u64::from_le_bytes(digest[0..8].try_into().expect("8 bytes"));
    let h2 = u64::from_le_bytes(digest[8..16].try_into().expect("8 bytes"));
    (0..num_hashes)
        .map(|i| {
            let combined = h1.wrapping_add((i as u64).wrapping_mul(h2));
            (combined % size_bits as u64) as usize
        })
        .collect()
}

#[derive(Clone)]
pub struct PolicySnapshot {
    allow_exact: Option<ExactDomainSet>,
    block_exact: Option<ExactDomainSet>,
    allow_bloom: Option<BloomFilter>,
    block_bloom: Option<BloomFilter>,
    suffix: Option<SuffixTable>,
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
    #[serde(default)]
    pub bloom_bits: Option<u64>,
    #[serde(default)]
    pub bloom_hashes: Option<u64>,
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
}

#[derive(Deserialize)]
struct ExactFile {
    allow: Vec<String>,
    block: Vec<String>,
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
    /// RS256 service JWT (``aud=swg-classify``) for Wasm → sidecar ``/classify`` calls.
    #[serde(default)]
    pub classify_jwt: String,
    /// Async tap of first upload body chunk to ``/dlp/tap/chunk``.
    #[serde(default = "default_true")]
    pub upload_body_tap: bool,
    /// Reset downstream upload when async classify/DLP returns block.
    #[serde(default = "default_true")]
    pub upload_verify_kill: bool,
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

impl PolicySnapshot {
    pub fn empty() -> Self {
        Self {
            allow_exact: None,
            block_exact: None,
            allow_bloom: None,
            block_bloom: None,
            suffix: None,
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
                Self::empty()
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

        info!(
            "Loaded plugin policy bundle v{} suffix_rules={} allow_exact={} block_exact={} allow_bloom={} block_bloom={}",
            version,
            suffix.entry_count(),
            allow_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            block_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            allow_bloom.is_some(),
            block_bloom.is_some(),
        );

        Ok(PolicySnapshot {
            allow_exact,
            block_exact,
            allow_bloom,
            block_bloom,
            suffix: Some(suffix),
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

        let snap = PolicySnapshot {
            allow_exact,
            block_exact,
            allow_bloom,
            block_bloom,
            suffix,
            version: manifest.version,
            loaded: true,
        };
        info!(
            "Loaded edge policy v{} allow_exact={} block_exact={} allow_bloom={} block_bloom={} suffix_rules={}",
            snap.version,
            snap.allow_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            snap.block_exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0),
            snap.allow_bloom.is_some(),
            snap.block_bloom.is_some(),
            snap.suffix.as_ref().map(SuffixTable::entry_count).unwrap_or(0)
        );
        Ok(snap)
    }

    pub fn lookup_l1(&self, authority: &str) -> (LocalVerdict, L1HitKind) {
        let domain = normalize_host(authority);
        if domain.is_empty() {
            return (LocalVerdict::Miss, L1HitKind::Miss);
        }

        let suffix_hit = self.suffix.as_ref().and_then(|t| t.lookup(&domain));

        if matches!(suffix_hit, Some((VERDICT_BLOCK, _))) {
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
            return (LocalVerdict::Block, L1HitKind::BlockBloom);
        }
        if let Some((VERDICT_ALLOW, class)) = suffix_hit {
            if class == CDN_CLASS_DEDICATED || class == CDN_CLASS_TENANT {
                return (LocalVerdict::Allow, L1HitKind::SuffixAllow);
            }
        }
        if self
            .allow_exact
            .as_ref()
            .is_some_and(|s| s.contains(&domain))
        {
            return (LocalVerdict::Allow, L1HitKind::AllowExact);
        }
        if self
            .allow_bloom
            .as_ref()
            .is_some_and(|b| b.might_contain(&domain))
        {
            return (LocalVerdict::Allow, L1HitKind::AllowBloom);
        }
        (LocalVerdict::Miss, L1HitKind::Miss)
    }

    pub fn lookup(&self, host: &str) -> LocalVerdict {
        self.lookup_l1(host).0
    }

    pub fn version(&self) -> u64 {
        self.version
    }
}

fn decode_bloom_b64(b64: &str, bits: usize, hashes: usize) -> Option<BloomFilter> {
    let raw = BASE64_STANDARD.decode(b64.trim().as_bytes()).ok()?;
    BloomFilter::from_bytes(&raw, bits, hashes)
}

fn decode_exact_b64(b64: Option<&str>) -> Option<ExactDomainSet> {
    let text = b64?.trim();
    if text.is_empty() {
        return None;
    }
    let raw = BASE64_STANDARD.decode(text.as_bytes()).ok()?;
    ExactDomainSet::from_bytes(raw)
}

fn normalize_label(label: &str) -> String {
    let lower = label.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("xn--") {
        return punycode::decode(rest).unwrap_or_else(|_| lower);
    }
    lower
}

pub fn parse_plugin_config(raw: &[u8]) -> PluginConfig {
    serde_json::from_slice(raw).unwrap_or(PluginConfig {
        policy_dir: default_policy_dir(),
        shadow: true,
        enforce: false,
        fail_open: false,
        policy_bundle: None,
        appeal_bypass_host: String::new(),
        classify_jwt: String::new(),
        upload_body_tap: true,
        upload_verify_kill: true,
    })
}

/// Map R10b L1 hit kind to Prometheus ``kind`` label value.
pub fn l1_hit_kind_metric_label(kind: L1HitKind) -> &'static str {
    match kind {
        L1HitKind::Miss => "miss",
        L1HitKind::SuffixBlock | L1HitKind::SuffixAllow => "suffix",
        L1HitKind::BlockExact | L1HitKind::AllowExact => "exact",
        L1HitKind::BlockBloom | L1HitKind::AllowBloom => "bloom",
    }
}

/// POST ``/appeal`` bypass only on an explicitly configured gateway vhost.
pub fn appeal_path_bypass(method: &str, path: &str, host: &str, appeal_bypass_host: &str) -> bool {
    let path_only = path.split('?').next().unwrap_or("");
    if path_only != "/appeal" {
        return false;
    }
    if method.trim().to_ascii_uppercase() != "POST" {
        return false;
    }
    let expected = normalize_host(appeal_bypass_host);
    if expected.is_empty() {
        return false;
    }
    normalize_host(host) == expected
}

/// Normalize :authority to lowercase ASCII hostname with punycode labels (IDN parity with Python).
pub fn normalize_host(authority: &str) -> String {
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
        "allow" | "rbi" => LocalVerdict::Allow,
        _ => LocalVerdict::Miss,
    }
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

pub fn clamp_classify_body_size(body_size: usize) -> usize {
    body_size.min(MAX_CLASSIFY_BODY)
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
    /// Unrecognized sidecar verdict — fail closed (503).
    Unknown,
}

pub fn classify_verdict_action(verdict: &str) -> ClassifyVerdictAction {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "block" => ClassifyVerdictAction::Block,
        "rbi" => ClassifyVerdictAction::Rbi,
        "allow" => ClassifyVerdictAction::Allow,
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
    fn normalize_host_strips_port() {
        assert_eq!(normalize_host("Example.COM:443"), "example.com");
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
        assert_eq!(snap.lookup("blocked-bloom.example"), LocalVerdict::Block);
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
        assert_eq!(classify_verdict_action("unknown"), ClassifyVerdictAction::Unknown);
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
        assert_eq!(classify_verdict_to_local("rbi"), LocalVerdict::Allow);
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
        assert_eq!(snap.lookup("bloom-block.example"), LocalVerdict::Block);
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
}
