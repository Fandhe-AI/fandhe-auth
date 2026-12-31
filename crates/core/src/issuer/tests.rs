//! DPOL-48: 発行者の識別子の形の規則と、利用側との整合（〔モック〕）。

use super::*;
use crate::access_claims::{AccessTokenClaimParts, AccessTokenClaims};
use crate::device_authorization::verification_uri::verification_uri;
use crate::jws_verify::VerifyIssuer;
use crate::logout_token::notice_names::SESSION_REVOKED_EVENT;

const ISSUER: &str = "https://issuer.example.test";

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
        "https://issuer.example.test//x",
        "https://issuer.example.test/./x",
        "https://issuer.example.test/../x",
        "https://issuer.example.test/a//b",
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
        .with_provider_issuer(issuer)
}

fn access_claims(iss: &str) -> AccessTokenClaims {
    AccessTokenClaims::new(AccessTokenClaimParts {
        iss,
        sub: "subject",
        aud: &["service"],
        iat: 1_700_000_100,
        exp: 1_700_000_900,
        jti: "jti",
        sid: "sid",
        client_id: "client",
        scope: "scope",
        auth_time: 1_700_000_050,
        acr: "acr",
        amr: &["amr"],
        auth_event_id: "event",
    })
    .unwrap()
}

// DPOL-48: 設定で渡した値が、そのまま利用側の 4 か所に届く。
#[test]
fn configured_issuer_reaches_every_consumer_unchanged() {
    for value in [
        "https://one.example.test",
        "https://two.example.test:8443/tenant",
    ] {
        let valid = filled(value).validate().unwrap();
        let issuer = Issuer::from_config(valid.config()).unwrap();
        let claims = access_claims(issuer.as_str());
        assert_eq!(claims.iss(), value);
        assert!(
            claims
                .auth_event_id_claim_name()
                .starts_with(&format!("{value}/"))
        );
        assert_eq!(
            SESSION_REVOKED_EVENT.under(issuer.as_str()).unwrap(),
            format!("{value}/event/session-revoked")
        );
        assert_eq!(verification_uri(&issuer), format!("{value}/device"));
        assert_eq!(VerifyIssuer::from_issuer(&issuer).as_str(), value);
    }
}

#[test]
fn accepted_values_are_accepted_by_every_consumer() {
    for ok in ACCEPTED {
        assert_eq!(access_claims(ok).iss(), ok);
        assert!(SESSION_REVOKED_EVENT.under(ok).is_ok(), "{ok}");
        assert!(VerifyIssuer::new(ok).is_ok(), "{ok}");
    }
}
