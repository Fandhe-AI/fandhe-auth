//! 個別失効の経路の形の検査と照合の試験（`SESS-29`・`CSRF-4`）。経路の文字列は試験の代わりの名前。

use super::*;
use crate::csrf_gate::CsrfGatePolicy;

const ACCEPTED: [&str; 4] = [
    "/stand-in",
    "/stand-in/one/two",
    "/stand-in/",
    "/stand-in-with-hyphen/.hidden",
];

const REJECTED: [&str; 27] = [
    "",
    "stand-in",
    "https://other.example/stand-in",
    "/",
    "//other.example",
    "/\\other.example",
    "/a//b",
    "/a/../b",
    "/a/./b",
    "/a/.",
    "/a/..",
    "/a?x=1",
    "/a#f",
    "/a%2Fb",
    "/a b",
    "/a\n",
    "/a\r\nb",
    "/a\tb",
    "/a\0b",
    "/a\"b",
    "/a'b",
    "/a<b",
    "/a>b",
    "/a`b",
    "/a{b}",
    "/a|b",
    "/経路",
];

#[test]
fn sess29_a_well_formed_route_is_kept_as_given() {
    for raw in ACCEPTED {
        let route = OwnRevokeRoute::new(raw).expect(raw);
        assert_eq!(route.as_str(), raw);
    }
}

#[test]
fn sess29_a_malformed_route_is_rejected() {
    for raw in REJECTED {
        assert_eq!(
            OwnRevokeRoute::new(raw),
            Err(InvalidOwnRevokeRoute),
            "{raw:?}"
        );
    }
}

// CSRF-4: POST と完全一致だけが真。
#[test]
fn csrf4_only_an_exact_post_matches() {
    let route = OwnRevokeRoute::new("/stand-in/one").expect("well formed");
    assert!(route.matches("POST", "/stand-in/one"));
    for method in ["GET", "HEAD", "OPTIONS", "PUT", "DELETE", "post", ""] {
        assert!(!route.matches(method, "/stand-in/one"), "{method}");
    }
    for path in [
        "/stand-in/one/",
        "/stand-in",
        "/Stand-in/one",
        "/stand-in/one?x=1",
        "/stand-in/one/two",
        "",
    ] {
        assert!(!route.matches("POST", path), "{path}");
    }
}

// 受ける値は Gate の除外パスの形の検査も通る（除外に入れてよいという意味ではない）。
#[test]
fn every_accepted_route_is_a_path_the_gate_can_compare() {
    for raw in ACCEPTED {
        assert!(CsrfGatePolicy::new(Vec::new(), vec![raw.to_owned()]).is_ok());
    }
}

#[test]
fn the_error_does_not_echo_the_value() {
    let err = OwnRevokeRoute::new("//marker-value").expect_err("rejected");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("marker-value"));
}
