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
        let i = Issuer::parse(base).unwrap();
        assert_eq!(verification_uri(&i), format!("{base}/device"));
    }
}
