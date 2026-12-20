//! `backchannel_logout_uri` の検査の試験（`OCL-13`。TASK-302 1/4）。期待は実装から導かず、リテラルで持つ。

use super::{
    BackchannelLogoutReason as R, BackchannelLogoutRejected, ITEM, check_backchannel_logout_uri,
};
use crate::client_registry::ClientType;
use crate::client_registry::tests::base;

fn verdict(uri: &str) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.backchannel_logout_uri = Some(uri.to_owned());
    check_backchannel_logout_uri(&c).map_err(|e| e.reason())
}

#[test]
fn ocl13_https_is_accepted() {
    for u in [
        "https://rp.example/bcl",
        "https://rp.example:8443/bcl?x=1",
        "https://rp.example",
        "HTTPS://rp.example/bcl",
        "https://[2001:db8::1]/bcl",
        "https://[2001:db8::1]:8443/bcl",
        "https://rp.example./bcl",
        "https://rp.example:0443/bcl",
    ] {
        assert_eq!(verdict(u), Ok(()), "{u}");
    }
}

#[test]
fn ocl13_absent_is_accepted() {
    let c = base("n", ClientType::Public);
    assert_eq!(check_backchannel_logout_uri(&c), Ok(()));
}

#[test]
fn ocl13_non_https_is_rejected() {
    for u in [
        "http://rp.example/bcl",
        "HTTP://rp.example/bcl",
        "http://localhost/bcl",
        "ftp://rp.example/x",
        "javascript:alert(1)",
    ] {
        assert_eq!(verdict(u), Err(R::NotHttps), "{u}");
    }
}

#[test]
fn ocl13_malformed_is_rejected() {
    for u in [
        "",
        "rp.example/bcl",
        "/bcl",
        "https:/rp.example",
        "https:rp.example",
        "https://",
        "https:///bcl",
        "https://rp.example:0/",
        "https://rp.example:65536/",
        "https://rp.example:/",
        "https://[::1/",
        "https://[::1]x/",
        "https://rp..example/",
        "https://rp.example../",
        "https://./",
        "https://rp.example:000/",
        "https://rp.example:065536/",
        " https://rp.example/",
        "https://rp.example/ ",
        "https://rp.example/\t",
        "https://rp.example/\n",
        "https://rp.example/a b",
        "https://rp.exämple/",
        "https://rp.example/%GG",
        "https://rp.example/%",
        "https://rp.example/a%1",
        "https://rp.example/?q=%zz",
        "https://rp.example/#%4",
        "https://rp%40evil.example/",
    ] {
        assert_eq!(verdict(u), Err(R::Malformed), "{u:?}");
    }
}

#[test]
fn ocl13_userinfo_is_rejected() {
    // 資格情報らしい文字列は実行時に組み立てる（SECR-23）。
    for userinfo in ["", "u", "u:p", "u:"] {
        let uri = format!("https://{userinfo}@rp.example/");
        assert_eq!(verdict(&uri), Err(R::UserInfo), "{userinfo}");
    }
}

#[test]
fn ocl13_userinfo_is_rejected_before_host_and_port() {
    let at = "@";
    for tail in [
        "u:p@x@rp.example/",
        "u:p@/",
        "u:p@rp.example:0/",
        "u@[2001:db8::1]/",
        "rp.example@evil.example/",
        "u:p@rp.example:8443/bcl",
        "u:p@rp.example",
    ] {
        let uri = format!("https://{}", tail.replace('@', at));
        assert_eq!(verdict(&uri), Err(R::UserInfo), "{tail}");
    }
}

#[test]
fn ocl13_at_sign_outside_authority_is_accepted() {
    for u in [
        "https://rp.example/a@b",
        "https://rp.example/?m=a@b",
        "https://rp.example/#a@b",
        "https://rp.example:8443/a@b",
    ] {
        assert_eq!(verdict(u), Ok(()), "{u}");
    }
}

#[test]
fn ocl13_http_with_userinfo_stays_not_https() {
    let uri = format!("{}://{}@rp.example/", "http", "u:p");
    assert_eq!(verdict(&uri), Err(R::NotHttps));
}

#[test]
fn ocl13_userinfo_rejection_carries_no_value() {
    let secret_part = ["pa", "ss", "wd"].concat();
    let uri = format!("{}://{}:{secret_part}@rp.example/bcl", "https", "alice");
    let mut c = base("n", ClientType::Public);
    c.backchannel_logout_uri = Some(uri);
    let e: BackchannelLogoutRejected = check_backchannel_logout_uri(&c).unwrap_err();
    assert_eq!(e.reason(), R::UserInfo);
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(
            !s.contains(&secret_part) && !s.contains("rp.example") && !s.contains("alice"),
            "{s}"
        );
    }
    assert_eq!(
        e.to_string(),
        "backchannel_logout_uri: must not contain user information"
    );
}

#[test]
fn ocl13_rejection_carries_no_value() {
    // SECR-23: 値は実行時に組み立てる。
    let secret_part = ["pa", "ss", "wd"].concat();
    let uri = format!("{}://{}:{secret_part}@rp.example/bcl", "http", "user");
    let mut c = base("n", ClientType::Public);
    c.backchannel_logout_uri = Some(uri);
    let e: BackchannelLogoutRejected = check_backchannel_logout_uri(&c).unwrap_err();
    assert_eq!(e.item(), ITEM);
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(
            !s.contains(&secret_part) && !s.contains("rp.example"),
            "{s}"
        );
    }
    assert_eq!(
        e.to_string(),
        "backchannel_logout_uri: must be an https URL"
    );
}
