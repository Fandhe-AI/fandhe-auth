//! 発行した Logout Token を送出の本文にし、本文から取り出して検証部へ通す往復（TASK-379 の 7/8。`RVPG-10`）。〔モック〕
//! 合格しても確定にしない（ACPT-7）。失敗の表示にトークンを出さない（SECR-23）。

use super::logout_token_issue_tests::{verify_es256_only, with_keys};
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify};
use crate::auth_config::AuthConfig;
use crate::db_contract::OutboxJti;
use crate::jws_issue::IssueKeys;
use crate::logout_token::delivery::LogoutDelivery;
use crate::logout_token::{
    LogoutTokenClaimParts, LogoutTokenClaims, LogoutTokenLifetime, issue_logout_token,
};
use crate::signing_alg::SigningAlg;
use fandhe_auth_secret::SecretString;

const NOW_MS: i64 = 1_700_000_000_000;

fn issue(registered: Option<SigningAlg>, keys: &IssueKeys<'_>) -> SecretString {
    let jti = OutboxJti::new(b"jti-1".to_vec()).expect("jti");
    let claims = LogoutTokenClaims::new(LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: "user-1",
        aud: "svc-a",
        jti: &jti,
        sid: "sid-1",
    })
    .expect("claims");
    let lifetime = LogoutTokenLifetime::from_config(&AuthConfig::new()).expect("default");
    issue_logout_token(&claims, NOW_MS, lifetime, registered, keys).expect("issue")
}

#[test]
fn delivery_body_carries_a_verifiable_token() {
    with_keys(|keys, _, set| {
        let delivery = LogoutDelivery::new(&issue(None, keys)).expect("accepted");
        let compact = delivery
            .body()
            .expose()
            .strip_prefix("logout_token=")
            .expect("field name");
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
        assert!(
            verify_es256_only(compact, set, &es, &rs, NOW_MS).is_ok(),
            "rejected"
        );
    });
}

/// 文字の検査が RS256 の登録の実物のトークンも拒まないことを見る。
#[test]
fn rs256_token_is_accepted_by_the_delivery_form() {
    with_keys(|keys, _, _| {
        let token = issue(Some(SigningAlg::Rs256), keys);
        assert!(LogoutDelivery::new(&token).is_ok(), "rejected");
    });
}
