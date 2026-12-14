//! AI guard request tagging: which requests the ext_proc AI guard sees.
//!
//! Host matching mirrors `sidecar/app/ai_pack/catalogue.py::app_for_host` exactly.

use serde_json::Value;

pub const AI_APP_HEADER: &str = "x-amastan-ai-app";
pub const AI_FAIL_HEADER: &str = "x-amastan-ai-fail";
pub const CLIENT_IP_HEADER: &str = "x-amastan-client-ip";

#[derive(Debug, Clone, PartialEq)]
pub struct AiApp {
    pub id: String,
    pub hosts: Vec<String>,
    pub fail_closed: bool,
}

/// Parse the `ai_guard` plugin-config value. Missing, malformed or disabled -> empty.
pub fn parse_ai_apps(v: Option<&Value>) -> Vec<AiApp> {
    let Some(obj) = v.and_then(Value::as_object) else {
        return Vec::new();
    };
    if obj.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Vec::new();
    }
    let Some(list) = obj.get("apps").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in list {
        let Some(id) = raw.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(hosts) = raw.get("hosts").and_then(Value::as_array) else {
            continue;
        };
        let hosts: Vec<String> = hosts
            .iter()
            .filter_map(Value::as_str)
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if id.is_empty() || hosts.is_empty() {
            continue;
        }
        // Anything but an explicit "open" fails closed (the safer reading of a bad value).
        let fail_closed = raw.get("fail_mode").and_then(Value::as_str) != Some("open");
        out.push(AiApp {
            id: id.to_string(),
            hosts,
            fail_closed,
        });
    }
    out
}

/// The bundle's `ai_guard` value. None (absent, null or not an object) keeps the current list;
/// an object replaces it, with the same reading as `parse_ai_apps` (disabled or bad apps -> empty).
pub fn bundle_ai_apps(v: Option<&Value>) -> Option<Vec<AiApp>> {
    let v = v?;
    if !v.is_object() {
        return None;
    }
    Some(parse_ai_apps(Some(v)))
}

pub fn ai_app_for_host<'a>(apps: &'a [AiApp], host: &str) -> Option<&'a AiApp> {
    let mut h = host.trim().to_ascii_lowercase();
    if let Some((before, _)) = h.rsplit_once(':') {
        h = before.to_string();
    }
    if let Some(stripped) = h.strip_suffix('.') {
        h = stripped.to_string();
    }
    if h.is_empty() {
        return None;
    }
    for app in apps {
        for pattern in &app.hosts {
            if *pattern == h {
                return Some(app);
            }
            if let Some(suffix) = pattern.strip_prefix('*') {
                if suffix.starts_with('.') && h.ends_with(suffix) {
                    return Some(app);
                }
            }
        }
    }
    None
}

/// What happens to a request to a catalogue AI host, given its method and upgrade headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeCheck {
    /// Tagged for the guard, like any request.
    Tag,
    /// A WebSocket handshake (a GET with `Upgrade: websocket` + `Connection: upgrade`): left
    /// untagged and counted in `swg_ai_ws_unchecked_total`; a tagged upgrade with a body mode
    /// hangs (spike Q9).
    Untagged,
    /// Any other method carrying an `Upgrade` header: not a valid WebSocket handshake (RFC 6455
    /// 4.1 requires GET), and Envoy would treat it as an upgrade whose body never ends. Answered
    /// locally with 400 [`INVALID_UPGRADE_BODY`] before anything is tagged or forwarded (R41).
    Refuse,
}

pub const INVALID_UPGRADE_BODY: &[u8] = b"Invalid upgrade request";

pub fn upgrade_check(
    method: &str,
    has_upgrade_header: bool,
    is_websocket_upgrade: bool,
) -> UpgradeCheck {
    if method != "GET" && has_upgrade_header {
        UpgradeCheck::Refuse
    } else if method == "GET" && is_websocket_upgrade {
        UpgradeCheck::Untagged
    } else {
        UpgradeCheck::Tag
    }
}

/// True for `x-amastan-*` (case-insensitive, `_` read as `-`).
pub fn is_amastan_header(name: &str) -> bool {
    name.to_ascii_lowercase().replace('_', "-").starts_with("x-amastan-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apps() -> Vec<AiApp> {
        parse_ai_apps(Some(&serde_json::json!({"enabled": true, "workers": 2, "apps": [
            {"id": "chatgpt", "hosts": ["chatgpt.com", "*.chatgpt.com"], "fail_mode": "open"},
            {"id": "bank_ai", "hosts": ["ai.bank.test"], "fail_mode": "closed"}]})))
    }

    #[test]
    fn host_spellings() {
        let a = apps();
        for h in ["chatgpt.com", "ChatGPT.com", "chatgpt.com.", "chatgpt.com:443", "cdn.chatgpt.com", "CDN.chatgpt.com.:443", "a.b.chatgpt.com"] {
            assert_eq!(ai_app_for_host(&a, h).map(|x| x.id.as_str()), Some("chatgpt"), "{h}");
        }
        assert!(ai_app_for_host(&a, "notchatgpt.com").is_none());
        assert!(ai_app_for_host(&a, "chatgpt.com.evil.test").is_none());
        assert!(ai_app_for_host(&a, "").is_none());
        assert!(ai_app_for_host(&a, "[::1]:443").is_none());
    }

    #[test]
    fn wildcard_never_matches_apex() {
        let a = parse_ai_apps(Some(&serde_json::json!({"enabled": true, "apps": [
            {"id": "w", "hosts": ["*.x.com"], "fail_mode": "open"}]})));
        assert!(ai_app_for_host(&a, "x.com").is_none());
        assert!(ai_app_for_host(&a, "a.x.com").is_some());
        assert!(ai_app_for_host(&a, "a.b.x.com").is_some());
        assert!(ai_app_for_host(&a, "ax.com").is_none());
    }

    #[test]
    fn fail_mode_is_read() {
        let a = apps();
        assert!(ai_app_for_host(&a, "ai.bank.test").unwrap().fail_closed);
        assert!(!ai_app_for_host(&a, "chatgpt.com").unwrap().fail_closed);
    }

    #[test]
    fn disabled_or_broken_config_is_empty() {
        assert!(parse_ai_apps(None).is_empty());
        assert!(parse_ai_apps(Some(&serde_json::json!({"enabled": false, "apps": [{"id": "x", "hosts": ["x.test"]}]}))).is_empty());
        assert!(parse_ai_apps(Some(&serde_json::json!("nonsense"))).is_empty());
        assert!(parse_ai_apps(Some(&serde_json::json!({"enabled": true, "apps": 5}))).is_empty());
    }

    #[test]
    fn upgrade_requests_to_ai_hosts() {
        use UpgradeCheck::*;
        // A real WebSocket handshake is a GET (RFC 6455 4.1): untagged and counted (spike Q9).
        assert_eq!(upgrade_check("GET", true, true), Untagged);
        // Any other method carrying an Upgrade header is not a valid handshake: refused locally.
        for m in [
            "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "get", "Get", "",
        ] {
            assert_eq!(upgrade_check(m, true, true), Refuse, "{m} websocket");
            assert_eq!(upgrade_check(m, true, false), Refuse, "{m} other upgrade");
        }
        // No upgrade: checked as usual; a GET with an Upgrade header that is not a WebSocket
        // handshake is not an upgrade Envoy acts on, so it is checked too.
        for m in ["GET", "POST", "HEAD"] {
            assert_eq!(upgrade_check(m, false, false), Tag, "{m}");
        }
        assert_eq!(upgrade_check("GET", true, false), Tag);
        assert_eq!(INVALID_UPGRADE_BODY, b"Invalid upgrade request");
    }

    #[test]
    fn bundle_ai_guard_replaces_the_list() {
        let v: Value = serde_json::from_str(r#"{"enabled":true,"apps":[{"id":"x","hosts":["x.test"],"fail_mode":"closed"}]}"#).unwrap();
        let apps = bundle_ai_apps(Some(&v)).unwrap();
        assert!(apps[0].fail_closed && apps[0].hosts == vec!["x.test"]);
    }

    #[test]
    fn bundle_without_ai_guard_keeps_the_list() {
        assert!(bundle_ai_apps(None).is_none());
        assert!(bundle_ai_apps(Some(&Value::Null)).is_none());
        assert!(bundle_ai_apps(Some(&serde_json::json!("nonsense"))).is_none());
    }

    #[test]
    fn bundle_with_ai_guard_off_empties_the_list() {
        assert_eq!(bundle_ai_apps(Some(&serde_json::json!({"enabled": false}))).unwrap().len(), 0);
    }

    #[test]
    fn bundle_with_bad_apps_empties_and_unknown_fail_mode_is_closed() {
        assert_eq!(bundle_ai_apps(Some(&serde_json::json!({"enabled": true, "apps": 5}))).unwrap().len(), 0);
        let v = serde_json::json!({"enabled": true, "apps": [{"id": "x", "hosts": ["x.test"], "fail_mode": "weird"}]});
        assert!(bundle_ai_apps(Some(&v)).unwrap()[0].fail_closed);
    }

    #[test]
    fn amastan_header_names() {
        for n in ["x-amastan-ai-app", "X-Amastan-Client-IP", "X_Amastan_AI_Fail", "x-amastan-anything"] {
            assert!(is_amastan_header(n));
        }
        assert!(!is_amastan_header("x-amastanx"));
        assert!(!is_amastan_header("x-forwarded-for"));
    }
}
