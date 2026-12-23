//! 接続ごとの宛先の許可リスト（`HOST-8`・`TASK-723`）の公開 API からの試験。

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    OutboundAllowlist, OutboundAllowlistError, OutboundError, OutboundMethod, OutboundRequest,
};
use url::{Host, Url};

const TOKEN: &str = "https://idp.example/oauth/token";
const JWKS: &str = "https://idp.example/oauth/jwks";
const USERINFO: &str = "https://api.idp.example:8443/userinfo";
const DISCOVERY: &str = "https://idp.example/.well-known/openid-configuration";

fn conn(id: &str) -> ConnectionId {
    ConnectionId::new(id).expect("connection id")
}

fn list() -> OutboundAllowlist {
    OutboundAllowlist::new(conn("a"), [TOKEN, JWKS, USERINFO, DISCOVERY]).expect("allowlist")
}

fn check(list: &OutboundAllowlist, url: &str) -> Result<(), OutboundError> {
    list.check(&OutboundRequest::new(OutboundMethod::Get, url))
}

fn denied(list: &OutboundAllowlist, urls: &[&str]) {
    for url in urls {
        assert_eq!(check(list, url), Err(OutboundError::Denied), "{url:?}");
    }
}

#[test]
fn host8_registered_destinations_are_allowed() {
    let list = list();
    assert_eq!(list.connection_id(), &conn("a"));
    for url in [
        TOKEN,
        JWKS,
        USERINFO,
        DISCOVERY,
        "HTTPS://IDP.Example/oauth/token",
        "https://idp.example:443/oauth/token",
        "https://idp.example:0443/oauth/token",
        "https://api.idp.example:08443/userinfo",
    ] {
        assert_eq!(check(&list, url), Ok(()), "{url}");
    }
}

#[test]
fn host8_other_destinations_are_denied() {
    denied(
        &list(),
        &[
            "https://other.example/oauth/token",
            "https://sub.idp.example/oauth/token",
            "https://evilidp.example/oauth/token",
            "https://idp.example.evil.example/oauth/token",
            "https://idp.example:8443/oauth/token",
            "https://api.idp.example/userinfo",
            "https://idp.example/oauth/other",
            "https://idp.example/oauth",
            "https://idp.example/oauth/token/x",
            "https://idp.example/oauth/token/",
            "https://idp.example/oauth/Token",
            "https://idp.example/oauth/x/../token",
            "https://idp.example/oauth/%2e%2e/oauth/token",
            "https://idp.example",
            "https://idp.example/",
            "http://idp.example/oauth/token",
            "https://idp.example/oauth/token?a=1",
            "https://idp.example/oauth/token?",
            "https://idp.example/oauth/token#f",
        ],
    );
}

#[test]
fn host8_unparsable_requests_are_denied() {
    let userinfo = concat!("https://user", "@idp.example/oauth/token");
    denied(
        &list(),
        &[
            userinfo,
            "https://idp.example\\@evil.example/oauth/token",
            "https://idp.example/oauth\\token",
            "https://idp.example/oauth/token ",
            " https://idp.example/oauth/token",
            "https://idp.example/oauth/token\n",
            "https://idp.example/oauth/tokén",
            "https://idp%2eexample/oauth/token",
            "https://idp.example./oauth/token",
            "https://idp.example:0/oauth/token",
            "https://idp.example:/oauth/token",
            "https://idp.example:65536/oauth/token",
            "https:/idp.example/oauth/token",
            "https:idp.example/oauth/token",
            "//idp.example/oauth/token",
            "/oauth/token",
            "https://",
            "https:/",
            "",
        ],
    );
}

#[test]
fn host8_empty_path_and_slash_differ() {
    let list = OutboundAllowlist::new(conn("a"), ["https://idp.example"]).expect("allowlist");
    assert_eq!(check(&list, "https://idp.example"), Ok(()));
    denied(&list, &["https://idp.example/"]);
}

#[test]
fn host8_registration_rejects_empty_and_invalid() {
    let none: [&str; 0] = [];
    assert_eq!(
        OutboundAllowlist::new(conn("a"), none).err(),
        Some(OutboundAllowlistError::Empty)
    );
    let userinfo = concat!("https://user", "@idp.example/t");
    for bad in [
        "http://idp.example/t",
        userinfo,
        "https://idp.example/t?a=1",
        "https://idp.example/t#f",
        "https://idp.example/%zz",
        "idp.example",
        "",
    ] {
        for urls in [vec![bad], vec![TOKEN, bad], vec![bad, TOKEN]] {
            assert_eq!(
                OutboundAllowlist::new(conn("a"), urls).err(),
                Some(OutboundAllowlistError::InvalidDestination),
                "{bad:?}"
            );
        }
    }
}

#[test]
fn host8_registration_rejects_ip_literals_and_localhost() {
    for host in [
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0X7F.1",
        "0x",
        "1.2.3.4.5",
        "169.254.169.254",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "localhost",
        "LOCALHOST",
        "a.localhost",
    ] {
        let url = format!("https://{host}/t");
        assert_eq!(
            OutboundAllowlist::new(conn("a"), [url.as_str()]).err(),
            Some(OutboundAllowlistError::InvalidDestination),
            "{host}"
        );
        denied(&list(), &[url.as_str()]);
    }
    for host in [
        "1.idp.example",
        "idp2.example",
        "idp.0xyz",
        "xn--r8jz45g.example",
    ] {
        let url = format!("https://{host}/t");
        assert!(OutboundAllowlist::new(conn("a"), [url]).is_ok(), "{host}");
    }
}

#[test]
fn host8_allowlist_does_not_grow_from_responses() {
    let list = list();
    let discovered = String::from("https://evil.example/oauth/token");
    for _ in 0..2 {
        denied(&list, &[discovered.as_str()]);
        assert_eq!(check(&list, TOKEN), Ok(()));
    }
}

#[test]
fn host8_allowlist_is_per_connection() {
    let other = OutboundAllowlist::new(conn("b"), ["https://b.example/token"]).expect("allowlist");
    assert_eq!(other.connection_id(), &conn("b"));
    denied(&other, &[TOKEN]);
    denied(&list(), &["https://b.example/token"]);
}

#[test]
fn host8_debug_and_errors_hide_urls() {
    let url = "https://marker-host.example/marker-path";
    let list = OutboundAllowlist::new(conn("a"), [url]).expect("allowlist");
    let bad = OutboundAllowlist::new(conn("a"), ["http://marker-host.example/marker-path"])
        .expect_err("rejected");
    let denied = check(&list, "https://marker-host.example/marker-other").expect_err("denied");
    for text in [
        format!("{list:?}"),
        format!("{list:#?}"),
        format!("{bad:?}"),
        bad.to_string(),
        format!("{denied:?}"),
        denied.to_string(),
    ] {
        assert!(!text.contains("marker"), "{text}");
    }
}

#[test]
fn host8_registration_rejects_dot_segments() {
    for path in [
        "/a/.",
        "/a/..",
        "/./b",
        "/a/./b",
        "/a/../b",
        "/a/%2e/b",
        "/a/%2E/b",
        "/a/%2e%2e/b",
        "/a/%2E%2e/b",
        "/a/.%2e/b",
        "/a/%2E./b",
    ] {
        let url = format!("https://idp.example{path}");
        assert_eq!(
            OutboundAllowlist::new(conn("a"), [url.as_str()]).err(),
            Some(OutboundAllowlistError::InvalidDestination),
            "{path}"
        );
        denied(&list(), &[url.as_str()]);
    }
}

// 受け付けた path を、外部の URL の実装が畳んだり書き換えたりしないことの対照。
#[test]
fn host8_accepted_paths_agree_with_url_crate() {
    for path in [
        "/",
        "/a/b",
        "/a/b/",
        "/a//b",
        "/.well-known/openid-configuration",
        "/a/...",
        "/a/.b",
        "/a/b..",
        "/a/%2e%2e%2e",
        "/a/%2fb",
        "/a/%41",
        "/a;b=c/d@e:f",
    ] {
        let raw = format!("https://idp.example{path}");
        assert!(
            OutboundAllowlist::new(conn("a"), [raw.as_str()]).is_ok(),
            "{path}"
        );
        assert_eq!(Url::parse(&raw).expect("url").path(), path, "{path}");
    }
}

// 受け付けた宛先を、外部の URL の実装が別の宛先と読まないことの対照。
#[test]
fn host8_accepted_hosts_agree_with_url_crate() {
    let hosts = [
        "idp.example",
        "IDP.Example",
        "1.idp.example",
        "idp.example:8443",
        "idp.example:0443",
        "a-b.example",
        "xn--r8jz45g.example",
        "idp.0xyz",
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0X7F.1",
        "017700000001",
        "1.2.3.4.5",
        "0x",
        "[::1]",
        "idp.example.",
        "idp%2eexample",
    ];
    for authority in hosts {
        let raw = format!("https://{authority}/t");
        let accepted = OutboundAllowlist::new(conn("a"), [raw.as_str()]).is_ok();
        match Url::parse(&raw) {
            Ok(parsed) if accepted => {
                let expected = authority.split(':').next().expect("host");
                assert_eq!(
                    parsed.host(),
                    Some(Host::Domain(expected.to_ascii_lowercase().as_str())),
                    "{authority}"
                );
                let port = authority
                    .split_once(':')
                    .map_or(443, |(_, p)| p.parse::<u16>().expect("port"));
                assert_eq!(parsed.port_or_known_default(), Some(port), "{authority}");
            }
            Ok(parsed) => {
                if matches!(parsed.host(), Some(Host::Ipv4(_) | Host::Ipv6(_))) {
                    assert!(!accepted, "{authority}");
                }
            }
            Err(_) => assert!(!accepted, "{authority}"),
        }
    }
}
