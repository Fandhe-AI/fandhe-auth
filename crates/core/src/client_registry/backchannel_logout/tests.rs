//! `backchannel_logout_uri` の検査の試験（`OCL-13`。TASK-302 1/4）。期待は実装から導かず、リテラルで持つ。

use super::{
    BackchannelLogoutReason as R, BackchannelLogoutRejected, ITEM, check_backchannel_logout_uri,
};
use crate::client_registry::ClientType;
use crate::client_registry::tests::base;
use crate::provider_profile::ProviderProfile;

fn dev_profile() -> ProviderProfile {
    ProviderProfile::development_for_issuer("http://localhost").unwrap()
}

fn verdict(uri: &str) -> Result<(), R> {
    verdict_in(uri, ProviderProfile::Production)
}

fn verdict_in(uri: &str, profile: ProviderProfile) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.backchannel_logout_uri = Some(uri.to_owned());
    check_backchannel_logout_uri(&c, profile).map_err(|e| e.reason())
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
    assert_eq!(
        check_backchannel_logout_uri(&c, ProviderProfile::Production),
        Ok(())
    );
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
        "https://rp.example:8443/a@b",
    ] {
        assert_eq!(verdict(u), Ok(()), "{u}");
    }
}

#[test]
fn ocl13_fragment_is_rejected_in_both_profiles() {
    for u in [
        "https://rp.example/bcl#f",
        "https://rp.example/bcl#",
        "https://rp.example#",
        "https://rp.example#f",
        "https://rp.example/bcl?x=1#f",
        "https://rp.example/bcl?x=1#",
        "https://rp.example?x#",
        "https://rp.example/bcl##",
        "https://rp.example/#a@b",
        "https://rp.example/#/bcl?x=1",
        "https://rp.example:8443#",
        "https://rp.example:8443/bcl#f",
        "https://[2001:db8::1]:8443/bcl#",
    ] {
        assert_eq!(verdict(u), Err(R::Fragment), "{u}");
        assert_eq!(dev(u), Err(R::Fragment), "{u}");
    }
    for u in [
        "http://localhost/bcl#f",
        "http://localhost#",
        "http://localhost:8080/bcl#",
        "http://localhost:8080/bcl?x=1#f",
        "http://rp.localhost:3000#f",
    ] {
        assert_eq!(dev(u), Err(R::Fragment), "{u}");
        assert_eq!(verdict(u), Err(R::NotHttps), "{u}");
    }
}

#[test]
fn ocl13_percent_encoded_hash_is_not_a_fragment() {
    for u in [
        "https://rp.example/bcl%23f",
        "https://rp.example/bcl?x=%23",
        "https://rp.example:8443/%23",
    ] {
        assert_eq!(verdict(u), Ok(()), "{u}");
        assert_eq!(dev(u), Ok(()), "{u}");
    }
    assert_eq!(dev("http://localhost:8080/bcl%23f"), Ok(()));
}

#[test]
fn ocl13_fragment_does_not_replace_other_reasons() {
    assert_eq!(verdict("http://rp.example/#f"), Err(R::NotHttps));
    assert_eq!(dev("http://127.0.0.1/#f"), Err(R::NotHttps));
    assert_eq!(verdict("https://rp.example:0/#f"), Err(R::Malformed));
    let uri = format!("https://{}@rp.example/#f", "u:p");
    assert_eq!(verdict(&uri), Err(R::UserInfo));
}

#[test]
fn ocl13_fragment_rejection_carries_no_value() {
    let secret_part = ["pa", "ss", "wd"].concat();
    let mut c = base("n", ClientType::Public);
    c.backchannel_logout_uri = Some(format!("https://rp.example/bcl#{secret_part}"));
    let e = check_backchannel_logout_uri(&c, ProviderProfile::Production).unwrap_err();
    assert_eq!(e.item(), ITEM);
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(
            !s.contains(&secret_part) && !s.contains("rp.example"),
            "{s}"
        );
    }
    assert_eq!(
        e.to_string(),
        "backchannel_logout_uri: must not contain a fragment"
    );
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
    let e: BackchannelLogoutRejected =
        check_backchannel_logout_uri(&c, ProviderProfile::Production).unwrap_err();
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
    let e: BackchannelLogoutRejected =
        check_backchannel_logout_uri(&c, ProviderProfile::Production).unwrap_err();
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

fn dev(uri: &str) -> Result<(), R> {
    verdict_in(uri, dev_profile())
}

#[test]
fn ocl13_dev_localhost_http_is_accepted() {
    for u in [
        "http://localhost/bcl",
        "http://localhost:8080/bcl",
        "HTTP://LOCALHOST/bcl",
        "http://LocalHost:18201/bcl?x=1",
        "http://rp.localhost/bcl",
        "http://a.b.localhost:3000/",
        "http://localhost",
        "http://localhost:08080/bcl",
    ] {
        assert_eq!(dev(u), Ok(()), "{u}");
    }
}

#[test]
fn ocl13_dev_https_unchanged() {
    for u in [
        "https://rp.example/bcl",
        "https://rp.example./bcl",
        "https://[2001:db8::1]/",
    ] {
        assert_eq!(dev(u), Ok(()), "{u}");
    }
    assert_eq!(dev("https://rp.example:0/"), Err(R::Malformed));
}

#[test]
fn ocl13_dev_non_localhost_http_is_rejected() {
    for u in [
        "http://127.0.0.1/bcl",
        "http://127.0.0.1:8080/",
        "http://[::1]/bcl",
        "http://[::1]:8080/",
        "http://[::ffff:127.0.0.1]/",
        "http://0.0.0.0/",
        "http://localhost.example.com/",
        "http://examplelocalhost/",
        "http://localhost./",
        "http://a.localhost./",
        "http://.localhost/",
        "http://rp.example/bcl",
        "http://localhost.localdomain/",
    ] {
        assert_eq!(dev(u), Err(R::NotHttps), "{u}");
    }
}

#[test]
fn ocl13_dev_other_schemes_stay_not_https() {
    for u in ["ftp://localhost/x", "ws://localhost/"] {
        assert_eq!(dev(u), Err(R::NotHttps), "{u}");
    }
}

#[test]
fn ocl13_dev_localhost_malformed() {
    for u in [
        "http://localhost:0/",
        "http://localhost:65536/",
        "http://localhost:/",
        "http://localhost/%GG",
        "http:/localhost/",
        "http:localhost",
        "http://localhost/a b",
    ] {
        assert_eq!(dev(u), Err(R::Malformed), "{u}");
    }
}

#[test]
fn ocl13_dev_userinfo_is_rejected() {
    // 資格情報らしい文字列は実行時に組み立てる（SECR-23）。
    let at = "@";
    for tail in [
        "u:p@localhost/",
        "u@localhost:8080/",
        "@localhost/",
        "localhost@rp.example/",
        "localhost:8080@rp.example/",
        "rp.example@localhost/",
        "u:p@rp.example/",
    ] {
        let uri = format!("http://{}", tail.replace('@', at));
        assert_eq!(dev(&uri), Err(R::UserInfo), "{tail}");
    }
    let uri = format!("https://{}{at}localhost/", "u:p");
    assert_eq!(dev(&uri), Err(R::UserInfo));
}

#[test]
fn ocl13_prod_localhost_http_stays_rejected() {
    for u in [
        "http://localhost:8080/",
        "http://rp.localhost/",
        "http://127.0.0.1/",
        "http://[::1]/",
    ] {
        assert_eq!(verdict(u), Err(R::NotHttps), "{u}");
    }
    let uri = format!("http://{}@localhost/", "u:p");
    assert_eq!(verdict(&uri), Err(R::NotHttps));
}

#[test]
fn ocl13_dev_rejection_carries_no_value() {
    let secret_part = ["pa", "ss", "wd"].concat();
    let mut c = base("n", ClientType::Public);
    for (uri, text) in [
        (
            format!("{}://alice:{secret_part}@localhost/bcl", "http"),
            "backchannel_logout_uri: must not contain user information",
        ),
        (
            format!("http://rp.example/{secret_part}"),
            "backchannel_logout_uri: must be an https URL",
        ),
    ] {
        c.backchannel_logout_uri = Some(uri);
        let e = check_backchannel_logout_uri(&c, dev_profile()).unwrap_err();
        for s in [e.to_string(), format!("{e:?}")] {
            assert!(
                !s.contains(&secret_part) && !s.contains("rp.example") && !s.contains("alice"),
                "{s}"
            );
        }
        assert_eq!(e.to_string(), text);
    }
}
