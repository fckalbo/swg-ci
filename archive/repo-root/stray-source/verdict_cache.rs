//! L2 verdict cache in Envoy Proxy-Wasm SharedData (cross-worker, TTL).

use crate::policy_snapshot::LocalVerdict;
use log::info;
use proxy_wasm::hostcalls;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default TTL for cached allow/block verdicts (5 minutes).
pub const DEFAULT_CACHE_TTL_MS: u64 = 300_000;

const CACHE_PREFIX: &str = "swg:verdict:";

pub fn cache_key(host: &str, method: &str, ja3_hash: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let method = method.trim().to_ascii_uppercase();
    let ja3_prefix: String = ja3_hash.chars().take(8).collect();
    format!("{}{}:{}:{}", CACHE_PREFIX, host, method, ja3_prefix)
}

fn now_ms() -> u64 {
    hostcalls::get_current_time()
        .unwrap_or_else(|_| SystemTime::now())
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Read a non-expired cached verdict, if present.
pub fn get(key: &str) -> Option<LocalVerdict> {
    let (value, _cas) = hostcalls::get_shared_data(key).ok()?;
    let bytes = value?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let (verdict, expires_ms) = parse_entry(text)?;
    if expires_ms <= now_ms() {
        return None;
    }
    match verdict {
        "allow" => Some(LocalVerdict::Allow),
        "block" => Some(LocalVerdict::Block),
        _ => None,
    }
}

pub fn set(key: &str, verdict: LocalVerdict, ttl_ms: u64) {
    let label = match verdict {
        LocalVerdict::Allow => "allow",
        LocalVerdict::Block => "block",
        LocalVerdict::Miss => return,
    };
    let expires = now_ms().saturating_add(ttl_ms);
    let value = format!("{}|{}", label, expires);
    if hostcalls::set_shared_data(key, Some(value.as_bytes()), None) == Ok(()) {
        info!("L2 shared cache set key={} verdict={}", key, label);
    }
}

fn parse_entry(text: &str) -> Option<(&str, u64)> {
    let mut parts = text.splitn(2, '|');
    let verdict = parts.next()?;
    let expires = parts.next()?.parse().ok()?;
    Some((verdict, expires))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_normalizes_host() {
        let k = cache_key("Example.COM.", "get", "abcd1234efgh");
        assert!(k.contains("example.com"));
        assert!(k.contains(":GET:"));
        assert!(k.ends_with(":abcd1234"));
    }

    #[test]
    fn parse_entry_roundtrip() {
        let (v, e) = parse_entry("allow|1234567890").unwrap();
        assert_eq!(v, "allow");
        assert_eq!(e, 1234567890);
    }
}
