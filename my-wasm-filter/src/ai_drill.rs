//! Leak drill marker (Plan 5 Task 9): a signed test request that rides the real AI guard path.
//!
//! The drill sends `amastan-drill: v1.<ts>.<nonce>.<mac>`. On a tagged request only a marker that
//! verifies against the static `ai_guard.drill_key` goes on: the filter removes it and sets
//! `x-amastan-drill: ok`, which selects the drill twin routes to the loopback sink. Any other request
//! carrying the header is refused with a local 403 and never forwarded (spec 13.2): a tagged one
//! whose marker does not verify, and every untagged one, verified or not.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub const DRILL_MARKER_HEADER: &str = "amastan-drill";
pub const DRILL_OK_HEADER: &str = "x-amastan-drill";

/// How far the marker's timestamp may be from the host clock, either way.
const MAX_SKEW_S: u64 = 300;
const BLOCK: usize = 64;

/// RFC 2104 HMAC over SHA-256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    let outer = Sha256::new().chain_update(opad).chain_update(inner).finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer);
    out
}

fn hex_val(c: u8, upper_ok: bool) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' if upper_ok => Some(c - b'A' + 10),
        _ => None,
    }
}

fn decode_hex32(s: &str, upper_ok: bool) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks_exact(2).enumerate() {
        out[i] = (hex_val(pair[0], upper_ok)? << 4) | hex_val(pair[1], upper_ok)?;
    }
    Some(out)
}

/// `ai_guard.drill_key`: exactly 64 hex characters (32 bytes), else None.
pub fn parse_drill_key(v: Option<&Value>) -> Option<[u8; 32]> {
    decode_hex32(v?.get("drill_key")?.as_str()?, true)
}

/// The host the marker is signed for: lower case, the port and one trailing dot removed
/// (the same reading as `ai_tag::ai_app_for_host`).
fn marker_host(host: &str) -> String {
    let mut h = host.trim().to_ascii_lowercase();
    if let Some((before, _)) = h.rsplit_once(':') {
        h = before.to_string();
    }
    if let Some(stripped) = h.strip_suffix('.') {
        h = stripped.to_string();
    }
    h
}

/// All 32 bytes, no early exit.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// marker "v1.<ts>.<nonce: 16 lowercase hex>.<mac: 64 lowercase hex>", |now_s - ts| <= 300,
/// mac == HMAC(key, "v1.<ts>.<nonce>.<host>") compared in constant time.
pub fn verify_marker(key: &[u8; 32], host: &str, marker: &str, now_s: u64) -> bool {
    let mut parts = marker.split('.');
    let (Some("v1"), Some(ts), Some(nonce), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if ts.is_empty() || ts.len() > 19 || !ts.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Ok(ts_s) = ts.parse::<u64>() else {
        return false;
    };
    if now_s.abs_diff(ts_s) > MAX_SKEW_S {
        return false;
    }
    if nonce.len() != 16 || !nonce.bytes().all(|c| hex_val(c, false).is_some()) {
        return false;
    }
    let Some(got) = decode_hex32(mac, false) else {
        return false;
    };
    let host = marker_host(host);
    if host.is_empty() {
        return false;
    }
    let msg = format!("v1.{ts}.{nonce}.{host}");
    ct_eq(&hmac_sha256(key, msg.as_bytes()), &got)
}

/// What the filter asks: no key, no marker or no host clock -> false.
pub fn drill_ok(key: Option<&[u8; 32]>, host: &str, marker: Option<&str>, now_s: Option<u64>) -> bool {
    match (key, marker, now_s) {
        (Some(k), Some(m), Some(now)) => verify_marker(k, host, m, now),
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DrillDecision {
    Absent,
    Verified,
    Refused,
}

/// A marker that is present but does not verify is refused (never forwarded); no marker is untouched.
pub fn drill_decision(
    marker: Option<&str>,
    key: Option<&[u8; 32]>,
    host: &str,
    now_s: Option<u64>,
) -> DrillDecision {
    match marker {
        None => DrillDecision::Absent,
        Some(_) if drill_ok(key, host, marker, now_s) => DrillDecision::Verified,
        Some(_) => DrillDecision::Refused,
    }
}

/// An untagged request (a host that is not a catalogue AI app, or an AI GET upgrade left untagged)
/// never goes to the AI guard, and the drill twin routes exist only for tagged traffic: any marker on
/// it, verified or not, is refused. A verified one gets no route invented for it either.
pub fn untagged_drill_decision(marker: Option<&str>) -> DrillDecision {
    match marker {
        None => DrillDecision::Absent,
        Some(_) => DrillDecision::Refused,
    }
}

/// The local answer to a refused marker (Task 9b): 403, `x-amastan-drill: refused`, this body.
pub const DRILL_REFUSED_VALUE: &str = "refused";
pub const DRILL_REFUSED_BODY: &[u8] = b"amastan-drill-refused";

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Shared with Task 10: key 0f x 32, host chatgpt.com, ts 1795800000, nonce 0123456789abcdef.
    const VECTOR: &str =
        "v1.1795800000.0123456789abcdef.9cd35a494635cd186f8e2e0f67ac607578356debdff5b99f810a3debe611cbeb";
    const KEY_HEX: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // ---- the brief's tests

    #[test]
    fn hmac_rfc4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        )
    }

    #[test]
    fn the_shared_vector_verifies() {
        assert!(verify_marker(&[0x0f; 32], "ChatGPT.com:443", VECTOR, 1795800000 + 300))
    }

    #[test]
    fn expired_wrong_host_or_tampered_markers_fail() {
        assert!(!verify_marker(&[0x0f; 32], "chatgpt.com", VECTOR, 1795800000 + 301));
        assert!(!verify_marker(&[0x0f; 32], "claude.ai", VECTOR, 1795800000));
        assert!(!verify_marker(&[0x0f; 32], "chatgpt.com", &VECTOR.replace("cbeb", "cbec"), 1795800000));
        assert!(!verify_marker(&[0x0f; 32], "chatgpt.com", "v2.1795800000.0123456789abcdef.00", 1795800000))
    }

    #[test]
    fn drill_key_needs_64_hex() {
        assert!(parse_drill_key(Some(&json!({"drill_key": "ab"}))).is_none())
    }

    // ---- Task 9b: the refusal decision

    #[test]
    fn drill_decision_absent_verified_or_refused() {
        let k = [0x0f; 32];
        let t = Some(1795800000);
        assert_eq!(drill_decision(None, Some(&k), "chatgpt.com", t), DrillDecision::Absent);
        assert_eq!(drill_decision(None, None, "chatgpt.com", None), DrillDecision::Absent);
        assert_eq!(drill_decision(Some(VECTOR), Some(&k), "chatgpt.com", t), DrillDecision::Verified);
        let bad_mac = VECTOR.replace("cbeb", "cbec");
        for (m, key, host, now) in [
            (bad_mac.as_str(), Some(&k), "chatgpt.com", t),
            (VECTOR, Some(&k), "chatgpt.com", Some(1795800000 + 400)),
            (VECTOR, Some(&k), "chatgpt.com", Some(1795800000 - 400)),
            (VECTOR, Some(&k), "claude.ai", t),
            (VECTOR, None, "chatgpt.com", t),
            (VECTOR, Some(&k), "chatgpt.com", None),
            ("garbage", Some(&k), "chatgpt.com", t),
            ("", Some(&k), "chatgpt.com", t),
        ] {
            assert_eq!(drill_decision(Some(m), key, host, now), DrillDecision::Refused, "{m} {host}");
        }
    }

    // ---- final wave: untagged requests

    #[test]
    fn an_untagged_request_with_any_marker_is_refused() {
        assert_eq!(untagged_drill_decision(None), DrillDecision::Absent);
        let bad_mac = VECTOR.replace("cbeb", "cbec");
        // the shared vector verifies for chatgpt.com (above), and is still refused untagged
        for m in [VECTOR, bad_mac.as_str(), "garbage", ""] {
            assert_eq!(untagged_drill_decision(Some(m)), DrillDecision::Refused, "{m}");
        }
    }

    // ---- more

    #[test]
    fn hmac_rfc4231_case_6_hashes_a_long_key_first() {
        let key = [0xaa_u8; 131];
        assert_eq!(
            hex(&hmac_sha256(&key, b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        )
    }

    #[test]
    fn the_window_is_300_s_either_way() {
        let k = [0x0f; 32];
        for now in [1795800000 - 300, 1795800000, 1795800000 + 300] {
            assert!(verify_marker(&k, "chatgpt.com", VECTOR, now), "{now}");
        }
        assert!(!verify_marker(&k, "chatgpt.com", VECTOR, 1795800000 - 301));
        assert!(!verify_marker(&k, "chatgpt.com", VECTOR, 0));
        assert!(!verify_marker(&k, "chatgpt.com", VECTOR, u64::MAX));
    }

    #[test]
    fn host_spellings_are_one_host() {
        let k = [0x0f; 32];
        for h in ["chatgpt.com", "CHATGPT.COM", "chatgpt.com.", "chatgpt.com:443", "ChatGPT.com.:8443", " chatgpt.com "] {
            assert!(verify_marker(&k, h, VECTOR, 1795800000), "{h}");
        }
        for h in ["", "chatgpt.com..", "www.chatgpt.com", "chatgpt.co", "chatgpt.com.evil.test"] {
            assert!(!verify_marker(&k, h, VECTOR, 1795800000), "{h}");
        }
    }

    #[test]
    fn the_wrong_key_fails() {
        let mut k = [0x0f; 32];
        k[31] = 0x0e;
        assert!(!verify_marker(&k, "chatgpt.com", VECTOR, 1795800000));
    }

    #[test]
    fn malformed_markers_fail() {
        let k = [0x0f; 32];
        let mac = "9cd35a494635cd186f8e2e0f67ac607578356debdff5b99f810a3debe611cbeb";
        for m in [
            String::new(),
            "v1".to_string(),
            format!("V1.1795800000.0123456789abcdef.{mac}"),
            format!("v1.1795800000.0123456789ABCDEF.{mac}"),
            format!("v1.1795800000.0123456789abcdef.{}", mac.to_ascii_uppercase()),
            format!("v1.1795800000.0123456789abcde.{mac}"),
            format!("v1.1795800000.0123456789abcdef0.{mac}"),
            format!("v1.1795800000.0123456789abcdef.{}", &mac[..63]),
            format!("v1.1795800000.0123456789abcdef.{mac}0"),
            format!("v1.+1795800000.0123456789abcdef.{mac}"),
            format!("v1..0123456789abcdef.{mac}"),
            format!("v1.17958e0000.0123456789abcdef.{mac}"),
            format!("v1.99999999999999999999999.0123456789abcdef.{mac}"),
            format!("v1.1795800000.0123456789abcdef.{mac}.x"),
            format!(" {VECTOR}"),
            format!("{VECTOR} "),
            format!("v1.1795800000.0123456789abcdeg.{mac}"),
        ] {
            assert!(!verify_marker(&k, "chatgpt.com", &m, 1795800000), "{m}");
        }
    }

    #[test]
    fn a_good_key_is_parsed_and_anything_else_is_none() {
        let k = parse_drill_key(Some(&json!({"enabled": true, "drill_key": KEY_HEX}))).unwrap();
        assert_eq!(k, [0x0f; 32]);
        assert_eq!(parse_drill_key(Some(&json!({"drill_key": KEY_HEX.to_ascii_uppercase()}))), Some([0x0f; 32]));
        for bad in [
            json!({}),
            json!({"drill_key": null}),
            json!({"drill_key": 15}),
            json!({"drill_key": ""}),
            json!({"drill_key": &KEY_HEX[..63]}),
            json!({"drill_key": format!("{KEY_HEX}0")}),
            json!({"drill_key": format!("{}g", &KEY_HEX[..63])}),
            json!({"drill_key": format!(" {}", &KEY_HEX[..63])}),
            json!("nonsense"),
        ] {
            assert!(parse_drill_key(Some(&bad)).is_none(), "{bad}");
        }
        assert!(parse_drill_key(None).is_none());
    }

    #[test]
    fn drill_ok_needs_a_key_a_marker_and_a_clock() {
        let k = [0x0f; 32];
        assert!(drill_ok(Some(&k), "chatgpt.com", Some(VECTOR), Some(1795800000)));
        assert!(!drill_ok(None, "chatgpt.com", Some(VECTOR), Some(1795800000)));
        assert!(!drill_ok(Some(&k), "chatgpt.com", None, Some(1795800000)));
        assert!(!drill_ok(Some(&k), "chatgpt.com", Some(VECTOR), None));
        assert!(!drill_ok(Some(&k), "chatgpt.com", Some(""), Some(1795800000)));
    }
}
