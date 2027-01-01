//! DPOL-48: 発行者の識別子の形の規則と、利用側との整合（〔モック〕）。

use std::sync::LazyLock;

use super::*;
use crate::access_claims::{AccessTokenClaimParts, AccessTokenClaims};
use crate::auth_config::ConfigErrorKind;
use crate::db_contract::OutboxJti;
use crate::device_authorization::verification_uri::verification_uri;
use crate::jws_verify::VerifyIssuer;
use crate::logout_token::notice_names::SESSION_REVOKED_EVENT;
use crate::logout_token::{LogoutTokenClaimParts, LogoutTokenClaims};
use crate::provider_profile::ProviderProfile;

const ISSUER: &str = "https://issuer.example.test";

// SECR-26・27: セッションを指す値は固定の文字列で置かず、実行時に生成する。
static SID: LazyLock<String> = LazyLock::new(|| {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 12];
    SystemRandom::new().fill(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
});
static JTI: LazyLock<OutboxJti> = LazyLock::new(|| OutboxJti::new(b"jti-1".to_vec()).expect("jti"));

const ACCEPTED: [&str; 6] = [
    ISSUER,
    "https://issuer.example.test:1",
    "https://issuer.example.test:443",
    "https://issuer.example.test:65535",
    "https://issuer.example.test/tenant-a",
    "https://issuer.example.test:8443/a/b",
];

#[test]
fn accepts_and_keeps_the_given_bytes() {
    for ok in ACCEPTED {
        assert_eq!(Issuer::parse(ok).unwrap().as_str(), ok);
    }
}

#[test]
fn refuses_malformed_issuers() {
    // 末尾 `/` の拒否は CLM-17・D-2026-10-23-7、https 限定は OPRV-4・OPRV-73。
    for bad in [
        "",
        "https://",
        "https:///",
        "https:///path",
        "issuer.example.test",
        " https://issuer.example.test",
        "https://issuer.example.test ",
        "https://iss uer.example.test",
        "https://issuer.example.test\n",
        "https://issuer.\u{7}example.test",
        "https://issuer.example.test/",
        "http://issuer.example.test",
        "http://localhost:8080",
        "HTTPS://issuer.example.test",
        "https:/issuer.example.test",
        "https:issuer.example.test",
        "javascript:alert(1)",
        "data:text/html,x",
        "https://issuer.example.test?user_code=x",
        "https://issuer.example.test/p?x=1",
        "https://issuer.example.test#frag",
        "https://issuer.example.test/p#frag",
        "https://a@issuer.example.test",
        "https://issuer.example.test/p@q",
        "https://issuer.example.test/a b",
        "https://issuer.example.test/a\nb",
        "https://issuer.example.test/\u{e9}",
        "https://issuer.example.test/%zz",
        "https://[::1]",
        "https://issuer.example.test.",
        "https://:8443",
        "https://issuer.example.test:",
        "https://issuer.example.test:80a",
        "https://issuer.example.test:0",
        "https://issuer.example.test:65536",
        "https://issuer.example.test:99999",
        "https://issuer.example.test:0443",
        "https://issuer.example.test:123456",
        "https://issuer.example.test:+443",
        "https://issuer.example.test:443:443",
        "https://issuer.example.test//x",
        "https://issuer.example.test/./x",
        "https://issuer.example.test/../x",
        "https://issuer.example.test/a//b",
        "https://issuer.example.test/%2e%2e/x",
        "https://issuer.example.test/.%2E",
        "https://issuer.example.test/%2E./x",
        "https://issuer.example.test/a/%2e",
    ] {
        assert_eq!(
            Issuer::parse(bad).unwrap_err(),
            IssuerError::Invalid,
            "{bad:?}"
        );
    }
}

#[test]
fn from_config_tells_unset_from_invalid() {
    let unset = AuthConfig::new();
    assert_eq!(Issuer::from_config(&unset).unwrap_err(), IssuerError::Unset);
    let invalid = AuthConfig::new().with_provider_issuer("http://issuer.example.test");
    assert_eq!(
        Issuer::from_config(&invalid).unwrap_err(),
        IssuerError::Invalid
    );
}

fn filled(issuer: &str) -> AuthConfig {
    without_issuer().with_provider_issuer(issuer)
}

fn without_issuer() -> AuthConfig {
    let minute = std::time::Duration::from_secs(60);
    AuthConfig::new()
        .with_max_partition(minute)
        .with_first_passkey_grant_ttl(minute * 10)
        .with_status_probe_interval(minute)
        .with_status_snapshot_max_age(minute * 2)
        .with_external_login_flow_ttl(minute * 5)
        .with_outbox_lease(minute)
        .with_rp_iat_future_tolerance(minute)
        .with_client_assertion_max_lifetime(minute)
}

fn assert_issuer_rejected(issuer: &str) {
    let error = filled(issuer).validate().unwrap_err();
    assert_eq!(
        (error.item(), error.kind()),
        ("provider_issuer", ConfigErrorKind::NotAllowed),
        "{issuer:?}"
    );
    // SECR-23・HOST-17: 誤りの文に設定の値を出さない。
    assert_eq!(error.to_string(), "invalid provider_issuer: not allowed");
}

// OPRV-73 (a)・OPRV-4: https でない発行者は、localhost と IP リテラルでも起動の検査で拒否する。
#[test]
fn oprv73_non_https_issuer_is_rejected_by_validate() {
    for rest in [
        "auth.example.test",
        "auth.example.test:8443/tenant",
        "localhost",
        "localhost:8080",
        "a.localhost",
        "LOCALHOST",
        "127.0.0.1",
        "203.0.113.5",
    ] {
        // 対照: https なら通るので、下の拒否の理由は scheme だけ。
        assert!(filled(&format!("https://{rest}")).validate().is_ok());
        for scheme in ["http://", "HTTP://", "ftp://", "x-app://", ""] {
            assert_issuer_rejected(&format!("{scheme}{rest}"));
        }
    }
    // `[::1]` は https でも拒否する形なので、対照を置かない。
    assert_issuer_rejected("http://[::1]");
}

// OPRV-73・DPOL-32: 開発を明示しない設定は本番として扱う。開発を選べる形の発行者でも緩めない（結線は #3570）。
#[test]
fn oprv73_localhost_issuer_is_not_relaxed() {
    for issuer in [
        "http://localhost",
        "http://a.localhost:8080",
        "HTTP://LOCALHOST",
    ] {
        assert!(ProviderProfile::development_for_issuer(issuer).is_some());
        assert_issuer_rejected(issuer);
    }
}

// DPOL-48: 発行者なしでも検査は通るが、検査後の設定から発行者は取り出せない（番号 321）。
#[test]
fn valid_config_without_issuer_yields_unset() {
    let valid = without_issuer().validate().unwrap();
    assert_eq!(
        Issuer::from_config(valid.config()).unwrap_err(),
        IssuerError::Unset
    );
}

// DPOL-48: 未設定を空文字で埋めて渡しても、利用側が拒否する。`acr`（`CLM-21`）は `session_acr_tests` が見る。
#[test]
fn consumers_refuse_an_empty_issuer() {
    assert!(AccessTokenClaims::new(claim_parts("")).is_err());
    assert!(LogoutTokenClaims::new(logout_parts("")).is_err());
    assert!(SESSION_REVOKED_EVENT.under("").is_err());
    assert!(VerifyIssuer::new("").is_err());
    // 対照: 同じ部品で、値があれば通る。
    assert!(AccessTokenClaims::new(claim_parts(ISSUER)).is_ok());
    assert!(LogoutTokenClaims::new(logout_parts(ISSUER)).is_ok());
}

fn access_claims(iss: &str) -> AccessTokenClaims {
    AccessTokenClaims::new(claim_parts(iss)).unwrap()
}

fn claim_parts(iss: &str) -> AccessTokenClaimParts<'_> {
    AccessTokenClaimParts {
        iss,
        sub: "subject",
        aud: &["service"],
        iat: 1_700_000_100,
        exp: 1_700_000_900,
        jti: "jti-value",
        sid: &SID,
        client_id: "client",
        scope: "scope",
        auth_time: 1_700_000_050,
        acr: "acr",
        amr: &["amr"],
        auth_event_id: "event",
    }
}

fn logout_parts(iss: &str) -> LogoutTokenClaimParts<'_> {
    LogoutTokenClaimParts {
        iss,
        sub: "subject",
        aud: "service",
        jti: &JTI,
        sid: &SID,
    }
}

// DPOL-48: 設定で渡した値が、下の 4 か所にそのまま届く。`acr`（`CLM-21`）と Logout Token の `iss` は見ていない（後の段）。
#[test]
fn configured_issuer_reaches_four_consumers_unchanged() {
    for value in [
        "https://one.example.test",
        "https://two.example.test:8443/tenant",
    ] {
        let valid = filled(value).validate().unwrap();
        let issuer = Issuer::from_config(valid.config()).unwrap();
        let claims = access_claims(issuer.as_str());
        assert_eq!(claims.iss(), value);
        assert_eq!(
            claims.auth_event_id_claim_name(),
            format!("{value}/claims/auth_event_id")
        );
        assert_eq!(
            SESSION_REVOKED_EVENT.under(issuer.as_str()).unwrap(),
            format!("{value}/event/session-revoked")
        );
        assert_eq!(verification_uri(&issuer), format!("{value}/device"));
        assert_eq!(VerifyIssuer::from_issuer(&issuer).as_str(), value);
    }
}

// DPOL-48・OPRV-57: 3 つの組み立てを先に作り、交互に呼んでも、各組み立ての設定の値が discovery の項目になる（〔モック〕）。
#[test]
fn dpol48_discovery_issuer_follows_each_assembly() {
    let assemble = |value: &str| {
        let valid = filled(value).validate().unwrap();
        Issuer::from_config(valid.config()).unwrap()
    };
    let one = assemble("https://one.example.test");
    let two = assemble("https://two.example.test:8443/tenant");
    // 正規化で変わる形（大文字の host・既定のポート・小文字の 16 進）も、渡した表記のまま出る。
    let raw = assemble("https://Three.Example.test:443/Tenant%2fa");
    for (issuer, expected) in [
        (&one, "https://one.example.test"),
        (&two, "https://two.example.test:8443/tenant"),
        (&raw, "https://Three.Example.test:443/Tenant%2fa"),
        (&one, "https://one.example.test"),
    ] {
        assert_eq!(discovery::issuer_member(issuer), ("issuer", expected));
    }
}

#[test]
fn accepted_values_are_accepted_by_three_consumers() {
    for ok in ACCEPTED {
        assert_eq!(access_claims(ok).iss(), ok);
        assert!(SESSION_REVOKED_EVENT.under(ok).is_ok(), "{ok}");
        assert!(VerifyIssuer::new(ok).is_ok(), "{ok}");
    }
}
