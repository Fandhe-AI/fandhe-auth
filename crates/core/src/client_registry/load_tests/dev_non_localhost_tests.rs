//! 開発プロファイルを明示しても拒否する URL の試験（`OPRV-73`・`OPRV-8`・`OCL-13`。TASK-779 4/8）。
//! 期待は実装から導かず、試験側のリテラルで持つ。拒否の理由（`NotHttps` など）は固定せず、位置・項目名・公開の種類（`RejectedValue`）までを見る。
//! localhost の http の `redirect_uris` を開発で受け入れるかは、ここでは固定しない（#3571）。

use super::{
    RegistrationLoadErrorKind as Kind, V, dev_profile, entry, l, load_with_profile, required, t,
    with,
};

/// `redirect_uris` と `backchannel_logout_uri` のそれぞれに同じ URL を書き、開発の区分で全体の拒否を見る。
fn assert_rejected_in_development(uri: &str) {
    let cases: [(&str, V); 2] = [
        ("redirect_uris", l(&[uri])),
        ("backchannel_logout_uri", t(uri)),
    ];
    for (item, value) in cases {
        let e = load_with_profile(vec![entry(with(item, value))], dev_profile()).expect_err(uri);
        assert_eq!(
            (e.index(), e.item(), e.kind()),
            (Some(0), Some(item), Kind::RejectedValue),
            "{uri}"
        );
    }
}

/// 対照: 開発の区分が効いていることと、https の `redirect_uris` が通ること。
fn assert_development_accepts_the_controls() {
    let bcl = with("backchannel_logout_uri", t("http://localhost/bcl"));
    assert!(load_with_profile(vec![entry(bcl)], dev_profile()).is_ok());
    assert!(load_with_profile(vec![entry(required("a"))], dev_profile()).is_ok());
}

#[test]
fn oprv73_dev_profile_rejects_http_to_a_non_localhost_host() {
    assert_development_accepts_the_controls();
    for uri in [
        "http://app.example.com/cb",
        "http://192.168.1.10/cb",
        "http://0.0.0.0/cb",
        "http://127.0.0.1/cb",
        "http://[::1]/cb",
        "http://localhost.example.com/cb",
        "http://examplelocalhost/cb",
        "http://localhost./cb",
        "http://a.localhost./cb",
        "http://localhost@evil.example/cb",
    ] {
        assert_rejected_in_development(uri);
    }
}

#[test]
fn oprv73_dev_profile_rejects_urls_that_are_neither_http_nor_https() {
    assert_development_accepts_the_controls();
    for uri in [
        "com.example.app:/cb",
        "app.example/cb",
        "localhost/cb",
        "ftp://localhost/cb",
    ] {
        assert_rejected_in_development(uri);
    }
}
