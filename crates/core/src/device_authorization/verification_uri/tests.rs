//! DGRT-1・DGRT-2: `verification_uri` の組み立て（〔モック〕。TASK-411 7/8）。

use super::*;

const ISSUER: &str = "https://issuer.example.test";

#[test]
fn builds_issuer_plus_device() {
    // DGRT-1
    for base in [
        ISSUER,
        "https://issuer.example.test:8443",
        "https://issuer.example.test/tenant-a",
    ] {
        let i = DeviceIssuer::new(base).unwrap();
        assert_eq!(verification_uri(&i), format!("{base}/device"));
    }
}

#[test]
fn refuses_malformed_issuers() {
    // 末尾 `/` の拒否は access_claims の iss の規則（CLM-17・D-2026-10-23-7）とそろえる。
    for bad in [
        "",
        "https://",
        "https://issuer.example.test/",
        "http://issuer.example.test",
        "HTTPS://issuer.example.test",
        "javascript:alert(1)",
        "data:text/html,x",
        "https://issuer.example.test?user_code=x",
        "https://issuer.example.test/p?x=1",
        "https://issuer.example.test#frag",
        "https://a@issuer.example.test",
        "https://issuer.example.test/a b",
        "https://issuer.example.test/a\nb",
        "https://issuer.example.test/\u{e9}",
        "https://issuer.example.test/%zz",
        "https://:8443",
        "https://issuer.example.test:",
        "https://issuer.example.test:80a",
        "https://issuer.example.test:0",
        "https://issuer.example.test:65536",
        "https://issuer.example.test:99999",
        "https://issuer.example.test:0443",
        "https://issuer.example.test:123456",
        "https://issuer.example.test//x",
        "https://issuer.example.test/./x",
        "https://issuer.example.test/../x",
        "https://issuer.example.test/a//b",
    ] {
        assert!(DeviceIssuer::new(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn accepts_port_bounds() {
    for ok in ["1", "443", "65535"] {
        let base = format!("{ISSUER}:{ok}");
        assert!(DeviceIssuer::new(&base).is_some(), "{base}");
    }
}
