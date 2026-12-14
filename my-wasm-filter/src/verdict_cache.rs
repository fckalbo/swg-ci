//! L2 verdict cache in Envoy Proxy-Wasm SharedData (cross-worker, TTL).

use crate::policy_snapshot::LocalVerdict;
use log::info;
use proxy_wasm::hostcalls;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default TTL for cached allow/block verdicts (5 minutes).
pub const DEFAULT_CACHE_TTL_MS: u64 = 300_000;

const CACHE_PREFIX: &str = "swg:verdict:";
/// Soft cap on SharedData keys; expired entries are dropped on read (FA-072).
const MAX_CACHE_ENTRIES: usize = 4096;
static CACHE_INSERTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// `port`: always for CONNECT (a cached allow for `:443` must never open `:22`, W2-A review P3-2);
/// for plain HTTP only when it is not the scheme default (`request_plan::l2_key_port`).
pub fn cache_key(host: &str, port: Option<u16>, method: &str, ja3_hash: &str, policy_version: u64) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let authority = match port {
        Some(p) => format!("{}:{}", host, p),
        None => host,
    };
    let method = method.trim().to_ascii_uppercase();
    let ja3_prefix: String = ja3_hash.chars().take(8).collect();
    format!(
        "{}{}:{}:{}:v{}",
        CACHE_PREFIX, authority, method, ja3_prefix, policy_version
    )
}

pub fn now_ms() -> u64 {
    hostcalls::get_current_time()
        .unwrap_or_else(|_| SystemTime::now())
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Read a non-expired cached verdict, if present.
pub fn get(key: &str) -> Option<LocalVerdict> {
    get_entry(key).map(|(verdict, _)| verdict)
}

/// A non-expired cached verdict and, for a block, why the sidecar decided it (W2-PF4: the second view
/// of a blocked site gives the same reason as the first).
pub fn get_entry(key: &str) -> Option<(LocalVerdict, Option<String>)> {
    let (value, _cas) = hostcalls::get_shared_data(key).ok()?;
    let bytes = value?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let (verdict, expires_ms, reason) = parse_entry(text)?;
    if expires_ms <= now_ms() {
        let _ = hostcalls::set_shared_data(key, None, None);
        return None;
    }
    let verdict = match verdict {
        "allow" => LocalVerdict::Allow,
        "block" => LocalVerdict::Block,
        _ => return None,
    };
    Some((verdict, reason.map(str::to_string)))
}

/// `reason`: the sidecar's `decided_by` (already cleaned, `block_page::clean_decided_by`); never a page.
pub fn set(key: &str, verdict: LocalVerdict, ttl_ms: u64, reason: Option<&str>) {
    let expires = now_ms().saturating_add(ttl_ms);
    let Some(value) = format_entry(verdict, expires, reason) else {
        return;
    };
    let n = CACHE_INSERTS.fetch_add(1, Ordering::Relaxed);
    if n > MAX_CACHE_ENTRIES && (n % 64 == 0) {
        info!("L2 verdict cache soft cap {} reached; rely on TTL expiry on read", MAX_CACHE_ENTRIES);
    }
    if hostcalls::set_shared_data(key, Some(value.as_bytes()), None) == Ok(()) {
        info!("L2 shared cache set key={} entry={}", key, value);
    }
}

/// The reason to keep with a cached verdict: the sidecar's `decided_by`, cleaned, for a block or an allow
/// (W2-PF10: a cached allow says why too). Never a page.
pub fn reason_to_keep(verdict: LocalVerdict, decided_by: Option<&str>) -> Option<String> {
    match verdict {
        LocalVerdict::Block | LocalVerdict::Allow => decided_by.and_then(crate::block_page::clean_decided_by),
        LocalVerdict::Miss => None,
    }
}

/// `verdict|expires_ms[|reason]`. A reason with a `|` is dropped (the entry stays parseable).
pub fn format_entry(verdict: LocalVerdict, expires_ms: u64, reason: Option<&str>) -> Option<String> {
    let label = match verdict {
        LocalVerdict::Allow => "allow",
        LocalVerdict::Block => "block",
        LocalVerdict::Miss => return None,
    };
    Some(match reason.filter(|r| !r.is_empty() && !r.contains('|')) {
        Some(r) => format!("{}|{}|{}", label, expires_ms, r),
        None => format!("{}|{}", label, expires_ms),
    })
}

/// Reads entries with and without a reason (a reloaded plugin shares data written by the one before).
pub fn parse_entry(text: &str) -> Option<(&str, u64, Option<&str>)> {
    let mut parts = text.splitn(3, '|');
    let verdict = parts.next()?;
    let expires = parts.next()?.parse().ok()?;
    let reason = parts.next().filter(|r| !r.is_empty());
    Some((verdict, expires, reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_normalizes_host() {
        let k = cache_key("Example.COM.", None, "get", "abcd1234efgh", 7);
        assert!(k.contains("example.com"));
        assert!(k.contains(":GET:"));
        assert!(k.contains(":abcd1234:v7"));
    }

    #[test]
    fn parse_entry_roundtrip() {
        let (v, e, r) = parse_entry("allow|1234567890").unwrap();
        assert_eq!(v, "allow");
        assert_eq!(e, 1234567890);
        assert_eq!(r, None);
    }

    #[test]
    fn static_block_entries_do_not_survive_a_policy_version_bump() {
        use crate::request_plan::l2_static_method;

        let before = cache_key("sideblock.test", None, &l2_static_method("GET"), "abcd1234", 10);
        let after = cache_key("sideblock.test", None, &l2_static_method("GET"), "abcd1234", 11);
        assert_ne!(before, after, "unblock publishes a higher version; stale blocks miss");
    }
}
