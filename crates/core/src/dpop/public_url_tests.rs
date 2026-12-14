//! 信頼する公開 URL の解決の口の試験（AGCR-56・AGCR-19・AGCR-27）。代替の口は形の確認用で、契約テストの本体ではない。

use super::DpopError;
use super::htu::check_htu;
use super::public_url::{PublicUrlError, PublicUrlResolver, RequestPath, TrustedPublicUrl};
use super::test_support::{base, signed};

struct Configured(String);

impl PublicUrlResolver for Configured {
    fn resolve(&self, path: &RequestPath) -> Result<TrustedPublicUrl, PublicUrlError> {
        if path.as_str() == "/unknown" {
            return Err(PublicUrlError::Unresolvable);
        }
        TrustedPublicUrl::new(&format!("{}{}", self.0, path.as_str()))
    }
}

#[test]
fn agcr_19_request_path_rejects_non_path() {
    let bad = [
        "",
        "t",
        "//evil.test/t",
        "/t?x",
        "/t#f",
        "https://h.test/t",
        "/a b",
        "/a\\b",
        "/\u{3042}",
    ];
    for b in bad {
        assert!(RequestPath::new(b).is_none(), "{b}");
    }
    for g in ["/token", "/r/1"] {
        assert_eq!(RequestPath::new(g).unwrap().as_str(), g);
    }
}

#[test]
fn agcr_19_trusted_url_rejects_untrusted_forms() {
    let userinfo = format!("https://{}@example.test/t", "u");
    let bad = [
        userinfo.as_str(),
        "ftp://example.test/t",
        "https:///t",
        "https://example.test:x/t",
        "https://example.test/t?x=1",
        "https://example.test/t#f",
        "",
    ];
    for b in bad {
        assert!(
            matches!(TrustedPublicUrl::new(b), Err(PublicUrlError::Invalid)),
            "{b}"
        );
    }
    for g in ["https://example.test/t", "https://[2001:db8::1]:8443/t"] {
        assert!(TrustedPublicUrl::new(g).is_ok(), "{g}");
    }
}

#[test]
fn agcr_19_resolver_output_feeds_check_htu() {
    let r = Configured("https://example.test".to_string());
    let s = signed(&base(0));
    let url = r.resolve(&RequestPath::new("/t").unwrap()).unwrap();
    assert!(check_htu(&s, url.as_str()).is_ok());
    let other = r.resolve(&RequestPath::new("/other").unwrap()).unwrap();
    assert_eq!(check_htu(&s, other.as_str()), Err(DpopError::Htu));
    let host = Configured("https://other.test".to_string());
    let url = host.resolve(&RequestPath::new("/t").unwrap()).unwrap();
    assert_eq!(check_htu(&s, url.as_str()), Err(DpopError::Htu));
    assert!(matches!(
        r.resolve(&RequestPath::new("/unknown").unwrap()),
        Err(PublicUrlError::Unresolvable)
    ));
}

#[test]
fn agcr_27_public_url_debug_is_fixed() {
    let p = RequestPath::new("/secret-path").unwrap();
    let u = TrustedPublicUrl::new("https://secret.test/t").unwrap();
    for text in [format!("{p:?}"), format!("{u:?}"), format!("{p:#?}")] {
        assert!(!text.contains("secret"), "{text}");
    }
    assert_eq!(format!("{p:?}"), "RequestPath(..)");
    assert_eq!(format!("{u:?}"), "TrustedPublicUrl(..)");
    for e in [PublicUrlError::Unresolvable, PublicUrlError::Invalid] {
        assert_eq!(format!("{e:?}"), "PublicUrlError(..)");
    }
}

#[test]
fn agcr_19_no_forwarded_header_reading_in_public_url() {
    let src = include_str!("public_url.rs").to_ascii_lowercase();
    for word in [
        "forwarded",
        "x-real-ip",
        "x-original",
        "\"host\"",
        "header_value",
    ] {
        assert!(!src.contains(word), "{word}");
    }
}
