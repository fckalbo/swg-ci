//! W11 slice 5: the scoped-host set from the policy bundle (hosts with a person or group rule).
//!
//! The filter stays identity-blind (F-160): no user, group or header is trusted here. For a scoped host it never
//! answers itself: it skips the L1 allow, the L2 verdict cache and every static shortcut and asks the sidecar,
//! which knows the person. A scoped answer never enters L2. L1 block is unchanged.
//!
//! Bundle fields (all optional; an older filter ignores them, `PluginPolicyBundle` has no `deny_unknown_fields`):
//!
//! | Field              | Wire type                                     | Meaning                                    |
//! |--------------------|-----------------------------------------------|--------------------------------------------|
//! | `scoped_exact_b64` | base64 `swg-exact-v1`, entries sorted          | exact hosts                                |
//! | `scoped_suffix`    | list of at most 10 000 lowercase ASCII names   | the name and every subdomain of it         |
//! | `scoped_rev`       | integer >= 0, >= 1 when anything is scoped     | version of the set, part of the L2 key     |
//! | `scoped_fallback`  | object host -> `"allow"` or `"block"`          | the everyone verdict if the sidecar fails  |
//!
//! Absent or null fields: an empty set, so every plan is today's. A present field that cannot be read never means
//! "no scoped hosts": the whole scoped part is [`ScopedHosts::Unreadable`] and every host is treated as scoped
//! (fail closed) until a readable bundle arrives; the `swg_wasm_scoped_unreadable` gauge and a log line say why.
//!
//! Matching: the authority through `normalize_host` (host after the last `@`, lowercase, IDN to punycode, port cut),
//! with trailing dots trimmed. Exact: a member of the exact set. Suffix `S`: the host is `S` or ends with `.S` (label
//! boundary: `evilexample.com` is not under `example.com`). The fallback is looked up on the exact host only.

use crate::policy_snapshot::{normalize_host, ExactDomainSet};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use log::warn;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// At most this many `scoped_suffix` entries; more is unreadable (fail closed), never truncated.
pub const MAX_SCOPED_SUFFIXES: usize = 10_000;
const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// The bundle keys of the scoped part (also how a rejected bundle is recognised as carrying one).
pub const SCOPED_BUNDLE_KEYS: [&str; 4] = ["scoped_exact_b64", "scoped_suffix", "scoped_rev", "scoped_fallback"];

/// The everyone-layer verdict for a scoped host when the sidecar cannot answer (E-29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedFallback {
    Allow,
    Block,
}

/// Why the scoped part of a bundle could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedUnreadable {
    Rev,
    ExactB64,
    Suffix,
    Fallback,
    /// The bundle carried scoped fields but was rejected as a whole (the last good L1 is kept).
    BundleRejected,
}

impl ScopedUnreadable {
    pub fn label(self) -> &'static str {
        match self {
            ScopedUnreadable::Rev => "scoped_rev",
            ScopedUnreadable::ExactB64 => "scoped_exact_b64",
            ScopedUnreadable::Suffix => "scoped_suffix",
            ScopedUnreadable::Fallback => "scoped_fallback",
            ScopedUnreadable::BundleRejected => "bundle_rejected",
        }
    }

    /// The value of the `swg_wasm_scoped_unreadable` gauge (0 while the set is readable).
    pub fn code(self) -> u64 {
        match self {
            ScopedUnreadable::Rev => 1,
            ScopedUnreadable::ExactB64 => 2,
            ScopedUnreadable::Suffix => 3,
            ScopedUnreadable::Fallback => 4,
            ScopedUnreadable::BundleRejected => 5,
        }
    }
}

/// The scoped lookup for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedMatch {
    NotScoped,
    Scoped,
    /// The scoped set cannot be read: every host is treated as scoped (no fallback applies).
    Unreadable,
}

impl ScopedMatch {
    /// True when the filter must not answer from L1 allow, L2 or a static shortcut, nor store the answer in L2.
    pub fn asks_sidecar(self) -> bool {
        self != ScopedMatch::NotScoped
    }
}

#[derive(Clone, Default)]
pub struct ScopedSet {
    exact: Option<ExactDomainSet>,
    suffixes: HashSet<String>,
    fallback: HashMap<String, ScopedFallback>,
    rev: u64,
}

impl ScopedSet {
    fn has_hosts(&self) -> bool {
        self.exact_count() > 0 || !self.suffixes.is_empty()
    }

    fn exact_count(&self) -> u32 {
        self.exact.as_ref().map(ExactDomainSet::entry_count).unwrap_or(0)
    }

    fn contains(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        if self.exact.as_ref().is_some_and(|s| s.contains(host)) {
            return true;
        }
        if self.suffixes.is_empty() {
            return false;
        }
        let mut rest = host;
        loop {
            if self.suffixes.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, tail)) if !tail.is_empty() => rest = tail,
                _ => return false,
            }
        }
    }
}

#[derive(Clone)]
pub enum ScopedHosts {
    Ready(ScopedSet),
    Unreadable(ScopedUnreadable),
}

impl Default for ScopedHosts {
    fn default() -> Self {
        ScopedHosts::Ready(ScopedSet::default())
    }
}

/// The four scoped values of a bundle, as JSON (a wrong type is unreadable, never a rejected bundle).
#[derive(Default, Clone, Copy)]
pub struct ScopedFields<'a> {
    pub exact_b64: Option<&'a Value>,
    pub suffix: Option<&'a Value>,
    pub rev: Option<&'a Value>,
    pub fallback: Option<&'a Value>,
}

impl ScopedHosts {
    /// Parse the scoped part of a bundle; anything unreadable fails the whole part closed (logged).
    pub fn parse(fields: ScopedFields) -> Self {
        match parse_set(fields) {
            Ok(set) => ScopedHosts::Ready(set),
            Err(reason) => {
                warn!(
                    "swg_wasm_scoped_unreadable reason={}: every host goes to the sidecar (no L1 allow, no L2, no \
                     static shortcut, no fallback) until a readable bundle",
                    reason.label()
                );
                ScopedHosts::Unreadable(reason)
            }
        }
    }

    /// `domain` is `normalize_host(authority)` (already computed on the request path; no userinfo).
    pub fn matches(&self, domain: &str) -> ScopedMatch {
        let set = match self {
            ScopedHosts::Unreadable(_) => return ScopedMatch::Unreadable,
            ScopedHosts::Ready(set) => set,
        };
        if !set.has_hosts() {
            return ScopedMatch::NotScoped;
        }
        if set.contains(scoped_lookup_host(domain)) {
            ScopedMatch::Scoped
        } else {
            ScopedMatch::NotScoped
        }
    }

    /// The fallback for this exact host, when the set is readable and has one.
    pub fn fallback(&self, authority: &str) -> Option<ScopedFallback> {
        let ScopedHosts::Ready(set) = self else {
            return None;
        };
        if set.fallback.is_empty() {
            return None;
        }
        let domain = normalize_host(authority);
        set.fallback.get(scoped_lookup_host(&domain)).copied()
    }

    /// The readable set's revision (0 when empty, absent or unreadable).
    pub fn rev(&self) -> u64 {
        match self {
            ScopedHosts::Ready(set) => set.rev,
            ScopedHosts::Unreadable(_) => 0,
        }
    }

    pub fn unreadable(&self) -> Option<ScopedUnreadable> {
        match self {
            ScopedHosts::Ready(_) => None,
            ScopedHosts::Unreadable(reason) => Some(*reason),
        }
    }

    /// (exact hosts, suffixes, fallbacks) for the load log line.
    pub fn counts(&self) -> (u32, usize, usize) {
        match self {
            ScopedHosts::Ready(set) => (set.exact_count(), set.suffixes.len(), set.fallback.len()),
            ScopedHosts::Unreadable(_) => (0, 0, 0),
        }
    }
}

/// True when a bundle (as JSON) carries any non-null scoped field.
pub fn bundle_carries_scoped_fields(bundle: &Value) -> bool {
    SCOPED_BUNDLE_KEYS
        .iter()
        .any(|k| bundle.get(k).is_some_and(|v| !v.is_null()))
}

/// The host the set is matched on: `normalize_host` (which drops userinfo since round 2, F2: the same host as the
/// L1 lookup and the L2 key), trailing dots trimmed.
pub fn scoped_lookup_host(domain: &str) -> &str {
    domain.trim_end_matches('.')
}

/// Lowercase ASCII DNS name: labels of 1 to 63 of `a-z 0-9 -`, 253 bytes at most, no empty label.
pub fn valid_scoped_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL_LEN
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn parse_set(fields: ScopedFields) -> Result<ScopedSet, ScopedUnreadable> {
    let rev = match fields.rev {
        None => 0,
        Some(v) => v.as_u64().ok_or(ScopedUnreadable::Rev)?,
    };
    let exact = match fields.exact_b64 {
        None => None,
        Some(v) => Some(parse_exact(v).ok_or(ScopedUnreadable::ExactB64)?),
    };
    let suffixes = match fields.suffix {
        None => HashSet::new(),
        Some(v) => parse_suffixes(v).ok_or(ScopedUnreadable::Suffix)?,
    };
    let fallback = match fields.fallback {
        None => HashMap::new(),
        Some(v) => parse_fallback(v).ok_or(ScopedUnreadable::Fallback)?,
    };
    let set = ScopedSet {
        exact,
        suffixes,
        fallback,
        rev,
    };
    // Revision 0 is "no scoped set" (the L2 key of today): a scoped host under it would share today's cache.
    if rev == 0 && (set.has_hosts() || !set.fallback.is_empty()) {
        return Err(ScopedUnreadable::Rev);
    }
    Ok(set)
}

/// A non-empty base64 string of a valid `swg-exact-v1` set with strictly ascending entries (binary search).
fn parse_exact(v: &Value) -> Option<ExactDomainSet> {
    let text = v.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    let raw = BASE64_STANDARD.decode(text.as_bytes()).ok()?;
    let set = ExactDomainSet::from_bytes(raw)?;
    set.entries_strictly_ascending().then_some(set)
}

fn parse_suffixes(v: &Value) -> Option<HashSet<String>> {
    let list = v.as_array()?;
    if list.len() > MAX_SCOPED_SUFFIXES {
        return None;
    }
    let mut out = HashSet::with_capacity(list.len());
    for item in list {
        let name = item.as_str()?;
        if !valid_scoped_name(name) {
            return None;
        }
        out.insert(name.to_string());
    }
    Some(out)
}

fn parse_fallback(v: &Value) -> Option<HashMap<String, ScopedFallback>> {
    let map = v.as_object()?;
    let mut out = HashMap::with_capacity(map.len());
    for (host, verdict) in map {
        if !valid_scoped_name(host) {
            return None;
        }
        let fallback = match verdict.as_str()? {
            "allow" => ScopedFallback::Allow,
            "block" => ScopedFallback::Block,
            _ => return None,
        };
        out.insert(host.clone(), fallback);
    }
    Some(out)
}

/// What a sidecar failure on this request falls back to (E-29). `None`: today's degraded path. Only a readable
/// scoped host with a fallback has one; an L1 block keeps today's block path (a fallback never opens it).
pub fn scoped_failure_fallback(
    scoped: ScopedMatch,
    fallback: Option<ScopedFallback>,
    l1_block: bool,
) -> Option<ScopedFallback> {
    if scoped != ScopedMatch::Scoped || l1_block {
        return None;
    }
    fallback
}

/// W11-S05 round 2 (CTO ruling W11 S5, F1): what the edge answers when the sidecar cannot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureVerdict {
    /// The host is on the L1 block list: blocked whatever `fail_open` or a scoped fallback says (a fallback
    /// that contradicts the L1 block is inconsistent: block).
    L1Block,
    /// The scoped host's `scoped_fallback` (E-29).
    FallbackAllow,
    FallbackBlock,
    /// Today's fail mode.
    FailOpen,
    FailClosed,
}

/// The one failure rule for plain requests and CONNECT: L1 block, then the scoped fallback, then `fail_open`.
pub fn sidecar_failure_verdict(
    scoped: ScopedMatch,
    fallback: Option<ScopedFallback>,
    l1_block: bool,
    fail_open: bool,
) -> FailureVerdict {
    if l1_block {
        return FailureVerdict::L1Block;
    }
    match scoped_failure_fallback(scoped, fallback, l1_block) {
        Some(ScopedFallback::Allow) => FailureVerdict::FallbackAllow,
        Some(ScopedFallback::Block) => FailureVerdict::FallbackBlock,
        None if fail_open => FailureVerdict::FailOpen,
        None => FailureVerdict::FailClosed,
    }
}
