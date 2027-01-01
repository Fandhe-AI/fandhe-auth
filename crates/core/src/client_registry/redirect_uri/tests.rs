//! `redirect_uris` の 1 件の判定の表（`OPRV-73`・`OPRV-8`・`DPOL-32`）。期待は試験側のリテラルで持つ。

use super::{RedirectUriReason, RedirectUriRejected, judge};

const OK: Result<(), RedirectUriReason> = Ok(());
const NOT_HTTPS: Result<(), RedirectUriReason> = Err(RedirectUriReason::NotHttps);
const MALFORMED: Result<(), RedirectUriReason> = Err(RedirectUriReason::Malformed);

fn check(uris: &[&str], expected: Result<(), RedirectUriReason>) {
    for uri in uris {
        assert_eq!(judge(uri), expected, "{uri:?}");
    }
}

#[test]
fn oprv73_https_is_accepted() {
    check(
        &[
            "https://app.example/cb",
            "HTTPS://app.example/cb",
            "https://app.example:8443/cb",
            "https://[2001:db8::1]/cb",
            "https://app.example./cb",
            "https://app.example/cb?x=1",
            "https://localhost/cb",
        ],
        OK,
    );
}

#[test]
fn oprv73_http_to_other_than_localhost_names_is_rejected() {
    // port つきの `@` の形は、秘密情報の検査に当たらないように実行時に組み立てる。
    let with_port = format!("http://{}@evil.example/", "localhost:8080");
    check(&[&with_port], NOT_HTTPS);
    check(
        &[
            "http://app.example.com/cb",
            "http://192.168.1.10/cb",
            "http://203.0.113.5/cb",
            "http://[fd00::1]/cb",
            "http://0.0.0.0/cb",
            "http://127.0.0.1/cb",
            "http://127.0.0.1:8080/cb",
            "http://[::1]/cb",
            "http://[::1]:8080/cb",
            "http://localhost.example.com/",
            "http://examplelocalhost/",
            "http://localhost./",
            "http://a.localhost./",
            "http://u@localhost/",
            "http://localhost@evil.example/",
        ],
        NOT_HTTPS,
    );
}

#[test]
fn oprv73_localhost_http_is_rejected() {
    check(
        &[
            "http://localhost/cb",
            "http://localhost:8080/cb",
            "http://a.localhost/cb",
            "HTTP://LOCALHOST/cb",
            "http://localhost:0/",
            "http://localhost:65536/",
            "http://localhost/%GG",
        ],
        NOT_HTTPS,
    );
}

#[test]
fn oprv8_other_schemes_are_rejected() {
    check(
        &[
            "com.example.app:/cb",
            "ftp://localhost/x",
            "javascript:alert(1)",
            "urn:ietf:wg:oauth:2.0:oob",
        ],
        NOT_HTTPS,
    );
}

#[test]
fn oprv8_unreadable_values_are_rejected() {
    check(
        &[
            "",
            "app.example/cb",
            "/cb",
            "*",
            "https:/app.example",
            "https:app.example/cb",
            "https://app.example:/cb",
            "https://app.example/\tcb",
            "https://",
            "https:///cb",
            "https://app.example:0/",
            "https://app.example:65536/",
            "https://app.example/a b",
            "https://app.example/cb\n",
            " https://app.example/cb",
            "https://app.exämple/cb",
            "https://app.example\\@evil.example/cb",
            "https://app.example/%GG",
            "https://[::1/",
            "https://*.example/cb",
        ],
        MALFORMED,
    );
}

// SECR-23: ユーザー情報と組の値は実行時に組み立てる。
#[test]
fn oprv8_bad_url_behind_userinfo_is_rejected() {
    let info = "u:p";
    for rest in ["", "app.example:0/"] {
        let uri = format!("https://{info}@{rest}");
        check(&[&uri], MALFORMED);
    }
    // 2 つ目の `@` と、ユーザー情報の中の不正な `%`。
    for info in ["a@b", "%GG"] {
        let uri = format!("https://{info}@app.example/cb");
        check(&[&uri], MALFORMED);
    }
}

// #3571 で拒否に変える（フラグメント・ユーザー情報・path のワイルドカード）。
#[test]
fn oprv7_values_left_to_a_later_check_are_still_accepted() {
    let with_userinfo = format!("https://{}@app.example/cb", "u:p");
    check(
        &[
            "https://app.example/cb#f",
            &with_userinfo,
            "https://app.example/*",
        ],
        OK,
    );
}

#[test]
fn secr11_rejection_text_has_only_the_item_and_reason() {
    for (reason, text) in [
        (
            RedirectUriReason::NotHttps,
            "redirect_uris: must be an https URL",
        ),
        (
            RedirectUriReason::Malformed,
            "redirect_uris: is not a valid URL",
        ),
    ] {
        let e = RedirectUriRejected { reason };
        assert_eq!(e.item(), "redirect_uris");
        assert_eq!(e.reason(), reason);
        assert_eq!(e.to_string(), text);
    }
}
