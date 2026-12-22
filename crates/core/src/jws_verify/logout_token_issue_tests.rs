//! 発行した Logout Token を core の検証部の全段へ通す往復（TASK-379 の 1/8。`RVPG-7`・`SIGN-1`）。〔モック〕
//! 合格しても確定にしない（ACPT-7）。1,000 件の集計と `sid`・`sub` の照合は #1253。失敗の表示にトークンを出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{
    RingEs256, SyntheticRs256, header_fields, registered, test_jwks,
};
use crate::jws_issue::{IssueKey, IssueKeys};
use crate::logout_token::{LogoutTokenClaimParts, LogoutTokenClaims, issue_logout_token};
use crate::rs256_sign::accept_rs256_key;

const NOW_MS: i64 = 1_700_000_000_000;

fn claims() -> LogoutTokenClaims {
    LogoutTokenClaims::new(LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: "user-1",
        aud: "svc-a",
        iat: 1_700_000_000,
        exp: 1_700_000_120,
        jti: "jti-1",
        sid: "sid-1",
    })
    .unwrap()
}

#[test]
fn issued_logout_token_passes_every_verify_stage() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let (es_reg, rs_reg) = (
        registered("es-test-key.1", SigningAlg::Es256),
        registered("rs-test-key.1", SigningAlg::Rs256),
    );
    let keys = IssueKeys::new(
        IssueKey::es256(&es_reg, &es).expect("es"),
        IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
    )
    .expect("keys");
    let jwks = test_jwks(&es, es_reg.kid(), rs_reg.kid());
    let set = key_set_from(&jwks);
    let es_verify = RingEs256Verify::new();

    for (registered_alg, alg) in [
        (None, SigningAlg::Es256),
        (Some(SigningAlg::Es256), SigningAlg::Es256),
        (Some(SigningAlg::Rs256), SigningAlg::Rs256),
    ] {
        let token = issue_logout_token(&claims(), registered_alg, &keys).expect("issue");
        let compact = token.expose();
        let h = header_fields(compact).expect("header");
        assert_eq!(h.typ, "logout+jwt");
        assert_eq!(h.alg, alg.header_name());

        let cfg = VerifierConfig::new(
            VerifyIssuer::new("https://issuer.example").unwrap(),
            VerifyAudience::new("svc-a").unwrap(),
            TokenKind::Logout,
            alg,
        );
        let rs_verify = match alg {
            SigningAlg::Es256 => ExactRs256Verify::new(vec![]),
            SigningAlg::Rs256 => {
                let (input, sig) = compact.rsplit_once('.').expect("3 parts");
                let sig = base64url::decode(sig.as_bytes()).expect("sig b64");
                ExactRs256Verify::new(vec![(
                    SyntheticRs256::modulus(),
                    input.as_bytes().to_vec(),
                    sig,
                )])
            }
        };
        let ports = VerifyPorts {
            es256: &es_verify,
            rs256: &rs_verify,
        };
        let res = cfg
            .allowlist()
            .verify_compact(compact, &set, &ports)
            .and_then(|c| cfg.check_claims(c, NOW_MS));
        assert!(res.is_ok(), "alg {} rejected", h.alg);
    }
}
