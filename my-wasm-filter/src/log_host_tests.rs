//! W11 (grok P3 on W11-S05, CTO ruling W11 S5): the log text for an authority or a URL is a small pure function.
//! A parseable authority logs its normalised host (after the last `@`); one the edge cannot parse logs its byte
//! length and a parse-error class from a closed set, never its bytes. `authority_shape` is unchanged on the grid
//! below; W11 round 2 adds `bad_utf8` (U+FFFD, what a header byte that is not UTF-8 reads as).

use crate::policy_snapshot::normalize_host;
use crate::request_plan::{
    authority_check, authority_shape, log_host, log_url_host, unparseable_authority_text, AuthorityError,
    AuthorityShape,
};

#[test]
fn a_userinfo_authority_logs_the_host_after_the_last_at_only() {
    for (authority, host) in [
        ("alice:s3cret@Host.Example:8443", "host.example"),
        ("alice:s3cret@host.example", "host.example"),
        ("a@b:s3cret@evil.example", "evil.example"),
        ("plain.example:443", "plain.example"),
        ("Bücher.Example", "xn--bcher-kva.example"),
    ] {
        let text = log_host(authority);
        assert_eq!(text, host, "{authority:?}");
        assert!(!text.contains("alice") && !text.contains("s3cret"), "{authority:?}: {text}");
    }
}

#[test]
fn a_percent_encoded_authority_logs_its_length_and_class_only() {
    // No `@`: the whole authority is the host, and a `%` in a host is unparseable (never decoded).
    let encoded = "x%3As3cret%40evil.example";
    assert_eq!(log_host(encoded), format!("unparseable(len={} class=percent)", encoded.len()));
    // Percent-encoded userinfo before a real `@`: the host after it.
    assert_eq!(log_host("x%3As3cret@evil.example"), "evil.example");
    // A `%` in the host after userinfo.
    let both = "alice:s3cret@ev%69l.example:443";
    assert_eq!(log_host(both), format!("unparseable(len={} class=percent)", both.len()));
    for a in [encoded, both] {
        assert!(!log_host(a).contains("s3cret") && !log_host(a).contains("evil"), "{a:?}");
    }
}

#[test]
fn a_url_with_userinfo_logs_the_host_only() {
    for (url, host) in [
        ("http://alice:s3cret@Host.Example:8080/p?token=t0k#frag", "host.example"),
        ("https://alice:s3cret@evil.example", "evil.example"),
        ("https://evil.example:443", "evil.example"),
        ("http://unlisted.test/path/with@sign?x=s3cret", "unlisted.test"),
        ("unlisted.test/no-scheme?x=s3cret", "unlisted.test"),
    ] {
        let text = log_url_host(url);
        assert_eq!(text, host, "{url:?}");
        for secret in ["alice", "s3cret", "t0k", "token", "/"] {
            assert!(!text.contains(secret), "{url:?}: {text}");
        }
    }
    let bad = "https://x%3As3cret%40evil.example/p";
    assert_eq!(log_url_host(bad), format!("unparseable(len={} class=percent)", "x%3As3cret%40evil.example".len()));
}

/// The 2615 path: a userinfo authority the edge cannot parse never reaches the log text.
#[test]
fn an_unparseable_authority_gives_its_length_and_class_never_its_bytes() {
    let cases = [
        ("alice:s3cret@[::1", AuthorityError::BadIpv6),
        ("alice:s3cret@[zz]:443", AuthorityError::BadIpv6),
        ("alice:s3cret@[::1]x", AuthorityError::BadIpv6),
        ("alice:s3cret@host.test:99999", AuthorityError::BadPort),
        ("alice:s3cret@host.test:0", AuthorityError::BadPort),
        ("alice:s3cret@host.test:8a", AuthorityError::BadPort),
        ("alice:s3cret@", AuthorityError::EmptyHost),
        ("alice:s3cret@:443", AuthorityError::EmptyHost),
        ("@s3cret.test", AuthorityError::EmptyUserinfo),
        ("alice:s3cret@ho%73t.test", AuthorityError::Percent),
        ("alice%3As3cret%40host.test", AuthorityError::Percent),
        ("alice:s3cret@host\u{7}.test", AuthorityError::ControlChar),
        ("alice:s3cret\n@host.test", AuthorityError::ControlChar),
        ("alice:s3cret@ho\u{FFFD}st.test", AuthorityError::BadUtf8),
        ("\u{FFFD}", AuthorityError::BadUtf8),
    ];
    for (authority, class) in cases {
        assert_eq!(authority_check(authority), Err(class), "{authority:?}");
        assert_eq!(authority_shape(authority), AuthorityShape::Unparseable, "{authority:?}");
        let text = unparseable_authority_text(authority, class);
        assert_eq!(text, format!("len={} class={}", authority.len(), class.label()), "{authority:?}");
        let logged = log_host(authority);
        assert_eq!(logged, format!("unparseable({text})"));
        for t in [&text, &logged] {
            for secret in ["alice", "s3cret", ".test", "@", "%"] {
                assert!(!t.contains(secret), "{authority:?}: {t}");
            }
        }
    }
}

#[test]
fn the_parse_error_classes_are_a_closed_set_with_distinct_labels() {
    let labels: Vec<&str> = AuthorityError::ALL.iter().map(|e| e.label()).collect();
    assert_eq!(
        labels,
        ["control_char", "empty_userinfo", "empty_host", "percent", "bad_ipv6", "bad_port", "bad_utf8"]
    );
    for e in AuthorityError::ALL {
        // Exhaustive: a new class must be added to ALL (and so to this list) to compile.
        match e {
            AuthorityError::ControlChar
            | AuthorityError::EmptyUserinfo
            | AuthorityError::EmptyHost
            | AuthorityError::Percent
            | AuthorityError::BadIpv6
            | AuthorityError::BadPort
            | AuthorityError::BadUtf8 => {}
        }
    }
}

/// `authority_shape` at 4aa445dc9, frozen: the parse-error classes must not move a single authority.
fn shape_at_4aa445dc9(authority: &str) -> AuthorityShape {
    if authority.chars().any(char::is_control) {
        return AuthorityShape::Unparseable;
    }
    let authority = authority.trim();
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    if userinfo.is_some_and(|u| u.is_empty()) || (userinfo.is_some() && hostport.is_empty()) {
        return AuthorityShape::Unparseable;
    }
    if hostport.contains('%') {
        return AuthorityShape::Unparseable;
    }
    let port = if let Some(rest) = hostport.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return AuthorityShape::Unparseable;
        };
        if inside.parse::<std::net::Ipv6Addr>().is_err() {
            return AuthorityShape::Unparseable;
        }
        match after {
            "" => None,
            _ => match after.strip_prefix(':') {
                Some(p) => Some(p),
                None => return AuthorityShape::Unparseable,
            },
        }
    } else {
        match hostport.split_once(':') {
            None => None,
            Some((host, p)) => {
                if host.is_empty() && userinfo.is_some() {
                    return AuthorityShape::Unparseable;
                }
                Some(p)
            }
        }
    };
    if let Some(p) = port {
        let valid = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0);
        if !valid {
            return AuthorityShape::Unparseable;
        }
    }
    if userinfo.is_some() {
        AuthorityShape::Userinfo
    } else {
        AuthorityShape::Plain
    }
}

fn authority_grid() -> Vec<String> {
    let userinfo = ["", "u@", "u:p@", "@", "a@b@", "x%3Ay@", " u@", "u\t@"];
    let hosts = [
        "", "host.test", "HOST.Test", "[::1]", "[::1", "[zz]", "[::1]x", "ho%73t", "h\u{7}t", " host.test ",
        "xn--bcher-kva.example", "bücher.example", "::1", "1.2.3.4", "a b", "x%3Ay%40evil.example",
    ];
    let ports = ["", ":", ":80", ":0", ":65535", ":65536", ":99999", ":8a", ":1:2", ": 80"];
    let mut out = Vec::new();
    for u in userinfo {
        for h in hosts {
            for p in ports {
                out.push(format!("{u}{h}{p}"));
            }
        }
    }
    out
}

#[test]
fn authority_shape_is_unchanged_from_4aa445dc9_and_the_log_text_follows_it() {
    let grid = authority_grid();
    assert_eq!(grid.len(), 8 * 16 * 10);
    for a in &grid {
        assert_eq!(authority_shape(a), shape_at_4aa445dc9(a), "{a:?}");
        match authority_check(a) {
            Ok(shape) => {
                assert_ne!(shape, AuthorityShape::Unparseable, "{a:?}");
                assert_eq!(shape, shape_at_4aa445dc9(a), "{a:?}");
                // A parseable authority logs exactly what `normalize_host` gives (the lines that printed it).
                assert_eq!(log_host(a), normalize_host(a), "{a:?}");
            }
            Err(e) => {
                assert_eq!(shape_at_4aa445dc9(a), AuthorityShape::Unparseable, "{a:?}");
                assert_eq!(log_host(a), format!("unparseable(len={} class={})", a.len(), e.label()), "{a:?}");
            }
        }
    }
}
