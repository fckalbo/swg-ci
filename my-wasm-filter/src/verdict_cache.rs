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
    key_in(host, port, method, ja3_hash, &format!("v{}", policy_version))
}

fn key_in(host: &str, port: Option<u16>, method: &str, ja3_hash: &str, namespace: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let authority = match port {
        Some(p) => format!("{}:{}", host, p),
        None => host,
    };
    let method = method.trim().to_ascii_uppercase();
    let ja3_prefix: String = ja3_hash.chars().take(8).collect();
    format!("{}{}:{}:{}:{}", CACHE_PREFIX, authority, method, ja3_prefix, namespace)
}

/// `cache_key` plus the scoped set's revision (W11-S05, CTO ruling Q4): a bundle with another `scoped_rev` reads
/// and writes another key space, so a verdict cached before a person or group rule existed never answers after it.
/// Revision 0 (no scoped set) is exactly today's key.
pub fn cache_key_at(
    host: &str,
    port: Option<u16>,
    method: &str,
    ja3_hash: &str,
    policy_version: u64,
    scoped_rev: u64,
) -> String {
    let key = cache_key(host, port, method, ja3_hash, policy_version);
    with_scoped_rev(key, scoped_rev)
}

fn with_scoped_rev(key: String, scoped_rev: u64) -> String {
    if scoped_rev == 0 {
        key
    } else {
        format!("{}:s{}", key, scoped_rev)
    }
}

/// The L2 key the filter reads and writes (W11-S05 round 2, F3). A loaded bundle's version keeps exactly
/// `cache_key_at`'s key. Version 0 (no bundle yet, or after an LDS reload) uses `unloaded_ns`, which
/// `Root::on_configure` draws fresh each time: an entry cached in one unloaded window is never read in another
/// (the shared `v0` namespace is gone), and within a window the cache still works.
pub fn cache_key_for(
    host: &str,
    port: Option<u16>,
    method: &str,
    ja3_hash: &str,
    policy_version: u64,
    unloaded_ns: &str,
    scoped_rev: u64,
) -> String {
    if policy_version > 0 {
        return cache_key_at(host, port, method, ja3_hash, policy_version, scoped_rev);
    }
    with_scoped_rev(key_in(host, port, method, ja3_hash, unloaded_ns), scoped_rev)
}

static UNLOADED_WINDOWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A namespace no other unloaded window of this filter used: `u<host time ns, hex>.<counter>`. Never `v<n>`.
pub fn next_unloaded_namespace(now_ns: u128) -> String {
    let n = UNLOADED_WINDOWS.fetch_add(1, Ordering::Relaxed);
    format!("u{:x}.{}", now_ns, n)
}

pub fn now_ms() -> u64 {
    hostcalls::get_current_time()
        .unwrap_or_else(|_| SystemTime::now())
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Cap a cache entry's wall-clock expiry so a timed allow cannot outlive ``allow_expires``.
///
/// When ``allow_expires_ms`` is ``Some`` and already past ``now_ms``, returns ``None`` (do not
/// insert). Without a timed allow the full TTL applies (unchanged).
pub fn effective_cache_expires_ms(
    now_ms: u64,
    ttl_ms: u64,
    allow_expires_ms: Option<u64>,
) -> Option<u64> {
    let mut expires = now_ms.saturating_add(ttl_ms);
    if let Some(ae) = allow_expires_ms {
        if ae <= now_ms {
            return None;
        }
        expires = expires.min(ae);
    }
    Some(expires)
}

/// Whether a cached Allow that carried ``allow_expires_ms`` is still honourable at ``now_ms``.
///
/// ``None`` means the entry was not produced under a timed allow (permanent / sidecar allow).
pub fn allow_entry_still_valid(allow_expires_ms: Option<u64>, now_ms: u64) -> bool {
    match allow_expires_ms {
        None => true,
        Some(exp) => exp > now_ms,
    }
}

/// Read a non-expired cached verdict, if present.
pub fn get(key: &str) -> Option<LocalVerdict> {
    get_entry(key).map(|(verdict, _, _)| verdict)
}

/// A non-expired cached verdict, optional reason, and optional timed-allow end time (W4-H).
pub fn get_entry(key: &str) -> Option<(LocalVerdict, Option<String>, Option<u64>)> {
    let (value, _cas) = hostcalls::get_shared_data(key).ok()?;
    let bytes = value?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let (verdict, expires_ms, reason, allow_expires_ms) = parse_entry(text)?;
    let now = now_ms();
    if expires_ms <= now {
        let _ = hostcalls::set_shared_data(key, None, None);
        return None;
    }
    if !allow_entry_still_valid(allow_expires_ms, now) {
        let _ = hostcalls::set_shared_data(key, None, None);
        return None;
    }
    let verdict = match verdict {
        "allow" => LocalVerdict::Allow,
        "block" => LocalVerdict::Block,
        _ => return None,
    };
    Some((verdict, reason.map(str::to_string), allow_expires_ms))
}

/// `reason`: the sidecar's `decided_by` (already cleaned, `block_page::clean_decided_by`); never a page.
/// `allow_expires_ms`: when this Allow was produced under a timed allow, the allow's end time so a
/// cache hit past it is a miss even if the soft TTL has not elapsed (W4-H).
pub fn set(
    key: &str,
    verdict: LocalVerdict,
    ttl_ms: u64,
    reason: Option<&str>,
    allow_expires_ms: Option<u64>,
) {
    let now = now_ms();
    let ae = if matches!(verdict, LocalVerdict::Allow) {
        allow_expires_ms
    } else {
        None
    };
    let Some(expires) = effective_cache_expires_ms(now, ttl_ms, ae) else {
        return;
    };
    let Some(value) = format_entry(verdict, expires, reason, ae) else {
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

/// `verdict|expires_ms[|reason][|allow_expires_ms]`.
///
/// A reason with a `|` is dropped (the entry stays parseable). Older two-field and three-field
/// entries (no allow_expires) still parse; behaviour without allow_expires is unchanged.
pub fn format_entry(
    verdict: LocalVerdict,
    expires_ms: u64,
    reason: Option<&str>,
    allow_expires_ms: Option<u64>,
) -> Option<String> {
    let label = match verdict {
        LocalVerdict::Allow => "allow",
        LocalVerdict::Block => "block",
        LocalVerdict::Miss => return None,
    };
    let reason_part = reason
        .filter(|r| !r.is_empty() && !r.contains('|'))
        .unwrap_or("");
    Some(match allow_expires_ms {
        Some(ae) => format!("{}|{}|{}|{}", label, expires_ms, reason_part, ae),
        None if !reason_part.is_empty() => format!("{}|{}|{}", label, expires_ms, reason_part),
        None => format!("{}|{}", label, expires_ms),
    })
}

/// Reads entries with and without a reason / allow_expires (a reloaded plugin shares data written
/// by the one before).
pub fn parse_entry(text: &str) -> Option<(&str, u64, Option<&str>, Option<u64>)> {
    let mut parts = text.splitn(4, '|');
    let verdict = parts.next()?;
    let expires = parts.next()?.parse().ok()?;
    let reason_raw = parts.next();
    let allow_raw = parts.next();
    let reason = reason_raw.filter(|r| !r.is_empty());
    let allow_expires = match allow_raw {
        Some(s) if !s.is_empty() => Some(s.parse().ok()?),
        _ => None,
    };
    Some((verdict, expires, reason, allow_expires))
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
        let (v, e, r, ae) = parse_entry("allow|1234567890").unwrap();
        assert_eq!(v, "allow");
        assert_eq!(e, 1234567890);
        assert_eq!(r, None);
        assert_eq!(ae, None);
    }

    #[test]
    fn parse_entry_with_allow_expires() {
        let raw = format_entry(LocalVerdict::Allow, 2000, Some("sidecar"), Some(1500)).unwrap();
        let (v, e, r, ae) = parse_entry(&raw).unwrap();
        assert_eq!(v, "allow");
        assert_eq!(e, 2000);
        assert_eq!(r, Some("sidecar"));
        assert_eq!(ae, Some(1500));
    }

    #[test]
    fn timed_allow_caps_cache_ttl() {
        let now = 1_700_000_000_000u64;
        let capped = effective_cache_expires_ms(now, 600_000, Some(now + 30_000)).unwrap();
        assert_eq!(capped, now + 30_000);
        assert!(effective_cache_expires_ms(now, 600_000, Some(now)).is_none());
        assert_eq!(
            effective_cache_expires_ms(now, 600_000, None).unwrap(),
            now + 600_000
        );
    }

    #[test]
    fn allow_entry_past_expiry_is_miss() {
        let now = 1_700_000_000_000u64;
        assert!(!allow_entry_still_valid(Some(now - 1), now));
        assert!(allow_entry_still_valid(Some(now + 1), now));
        assert!(allow_entry_still_valid(None, now));
    }

    #[test]
    fn static_block_entries_do_not_survive_a_policy_version_bump() {
        use crate::request_plan::l2_static_method;

        let before = cache_key("sideblock.test", None, &l2_static_method("GET"), "abcd1234", 10);
        let after = cache_key("sideblock.test", None, &l2_static_method("GET"), "abcd1234", 11);
        assert_ne!(before, after, "unblock publishes a higher version; stale blocks miss");
    }
}
