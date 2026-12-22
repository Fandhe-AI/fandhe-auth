use super::{SameSite, SessionCookieAttributes, SessionCookieError};

const NAME: &str = "__Host-sid";

/// 期待の属性。実装の定数を参照せず、ここに独立に書く（`SESS-1`）。
const EXPECTED: [&str; 4] = ["HttpOnly", "Path=/", "SameSite=Lax", "Secure"];

/// 属性の並びが期待の 4 項目と過不足・重複なく一致するか。
fn matches_expected(attributes: &str) -> bool {
    let mut parts: Vec<&str> = attributes.split(';').map(str::trim).collect();
    parts.sort_unstable();
    parts == EXPECTED
}

fn build() -> SessionCookieAttributes {
    SessionCookieAttributes::new(NAME, SameSite::Lax).expect("valid name and Lax")
}

// SESS-1
#[test]
fn accepts_host_prefixed_name_with_lax() {
    assert_eq!(build().name(), NAME);
}

// SESS-1: `HttpOnly` は SESS-3 にも掛かる。
#[test]
fn attributes_are_exactly_the_required_four() {
    assert!(matches_expected(build().attributes()));
}

// SESS-1
#[test]
fn attributes_have_no_domain_or_lifetime() {
    let lower = build().attributes().to_ascii_lowercase();
    for absent in ["domain", "max-age", "expires"] {
        assert!(!lower.contains(absent), "{absent}");
    }
}

// SESS-1
#[test]
fn rejects_same_site_other_than_lax() {
    for same_site in [SameSite::None, SameSite::Strict] {
        assert_eq!(
            SessionCookieAttributes::new(NAME, same_site),
            Err(SessionCookieError::SameSiteNotLax),
            "{same_site:?}"
        );
    }
}

// SESS-1
#[test]
fn rejects_name_without_exact_host_prefix() {
    for name in [
        "",
        "sid",
        "__Secure-sid",
        "__host-sid",
        "__HOST-sid",
        " __Host-sid",
    ] {
        assert_eq!(
            SessionCookieAttributes::new(name, SameSite::Lax),
            Err(SessionCookieError::NamePrefix),
            "{name:?}"
        );
    }
}

// SESS-1
#[test]
fn rejects_empty_suffix_and_injection_characters() {
    assert_eq!(
        SessionCookieAttributes::new("__Host-", SameSite::Lax),
        Err(SessionCookieError::NameSyntax)
    );
    for bad in [
        "\r", "\n", ";", "=", ",", " ", "\t", "\0", "\x7f", "\"", "é",
    ] {
        for name in [format!("__Host-a{bad}b"), format!("__Host-sid{bad}")] {
            assert_eq!(
                SessionCookieAttributes::new(&name, SameSite::Lax),
                Err(SessionCookieError::NameSyntax),
                "{name:?}"
            );
        }
    }
}

// SESS-1: 誤りに入力の名前を載せない。
#[test]
fn error_debug_does_not_carry_the_name() {
    let error = SessionCookieAttributes::new("__Host-marker;x", SameSite::Lax)
        .expect_err("separator in name");
    assert!(!format!("{error:?}").contains("marker"));
}

// SESS-1: 対照。検査関数が欠け・緩め・追加・重複を不合格にする。
#[test]
fn checker_rejects_weakened_attribute_lists() {
    assert!(matches_expected("Secure; HttpOnly; SameSite=Lax; Path=/"));
    for bad in [
        "Secure; HttpOnly; SameSite=Lax",
        "Path=/; HttpOnly; SameSite=Lax",
        "Path=/; Secure; SameSite=Lax",
        "Path=/; Secure; HttpOnly",
        "Path=/; Secure; HttpOnly; SameSite=None",
        "Path=/; Secure; HttpOnly; SameSite=Lax; Domain=example.com",
        "Path=/; Secure; Secure; HttpOnly; SameSite=Lax",
    ] {
        assert!(!matches_expected(bad), "{bad}");
    }
}
