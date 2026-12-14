//! Content-Type heuristics for DLP body tap (Phase 7 — skip bulk/media uploads).

/// Return true when the first upload chunk should be sent to `/dlp/tap/chunk`.
pub fn is_high_risk_tap_content_type(content_type: &str) -> bool {
    let base = content_type
        .trim()
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    if base.starts_with("text/")
        || matches!(
            base.as_str(),
            "application/json"
                | "application/x-www-form-urlencoded"
                | "application/xml"
                | "text/xml"
                | "application/javascript"
                | "application/graphql"
        )
    {
        return true;
    }
    if base == "application/octet-stream"
        || base.starts_with("image/")
        || base.starts_with("video/")
        || base.starts_with("audio/")
        || base == "multipart/form-data"
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taps_json_and_form() {
        assert!(is_high_risk_tap_content_type("application/json"));
        assert!(is_high_risk_tap_content_type(
            "application/x-www-form-urlencoded; charset=UTF-8"
        ));
        assert!(is_high_risk_tap_content_type("text/plain"));
    }

    #[test]
    fn skips_octet_stream_and_media() {
        assert!(!is_high_risk_tap_content_type("application/octet-stream"));
        assert!(!is_high_risk_tap_content_type("video/mp4"));
        assert!(!is_high_risk_tap_content_type("image/png"));
        assert!(!is_high_risk_tap_content_type("multipart/form-data"));
    }

    #[test]
    fn empty_content_type_is_conservative() {
        assert!(is_high_risk_tap_content_type(""));
    }
}
