//! 発行した Logout Token を core の検証部の全段へ通す往復（TASK-379 の 1/8。`RVPG-7`・`SIGN-1`）。〔モック〕
//! 禁止クレームを持たないことと、Logout の種別・ES256 だけの許可での検証も見る（2/8。`SIGN-5`・`SIGN-12`）。
//! 合格しても確定にしない（ACPT-7）。1,000 件の集計と `sid`・`sub` の照合は `logout_token_revocation_tests`。
//! 失敗の表示にトークンを出さない（SECR-23）。

use super::claims_stage::ClaimsChecked;
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::auth_config::AuthConfig;
use crate::db_contract::OutboxJti;
use crate::dpop::base64url;
use crate::dpop::json_shape::top_level_members;
use crate::jws_issue::test_support::{
    RingEs256, SyntheticRs256, header_fields, registered, test_jwks,
};
use crate::jws_issue::{IssueKey, IssueKeys, issue_compact};
use crate::logout_token::{
    LogoutTokenClaimParts, LogoutTokenClaims, LogoutTokenLifetime, issue_logout_token,
};
use crate::rs256_sign::accept_rs256_key;

const NOW_MS: i64 = 1_700_000_000_000;

/// 既定の設定の期限の長さ。
fn lifetime() -> LogoutTokenLifetime {
    LogoutTokenLifetime::from_config(&AuthConfig::new()).expect("default")
}

/// 禁止の名前（`RVPG-7`）。集合の欠けを検出するため、検証部の定数を参照しない。
pub(super) const FORBIDDEN: [&str; 4] = ["nonce", "scope", "at_hash", "client_id"];

/// 発行する Logout Token の最上位の名前（昇順）。
pub(super) const ISSUED_NAMES: [&str; 8] =
    ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"];

/// 試験専用に生成した ES256・RS256 の鍵と、その公開鍵の集合を渡す。
pub(super) fn with_keys(f: impl FnOnce(&IssueKeys<'_>, &IssueKey<'_>, &VerifyKeySet)) {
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
    let set = key_set_from(&test_jwks(&es, es_reg.kid(), rs_reg.kid()));
    let es_key = IssueKey::es256(&es_reg, &es).expect("es");
    f(&keys, &es_key, &set);
}

/// 種別 Logout・ES256 だけを許可する検証部。
fn es256_only() -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        TokenKind::Logout,
        SigningAlg::Es256,
    )
}

/// ES256 だけの検証部の全段を通す。RS256 の口は何も受け付けない。
pub(super) fn verify_es256_only<'t>(
    compact: &'t str,
    set: &VerifyKeySet,
    es256: &RingEs256Verify,
    rs256: &ExactRs256Verify,
    now_ms: i64,
) -> Result<ClaimsChecked<'t>, VerifyRejection> {
    let cfg = es256_only();
    let ports = VerifyPorts { es256, rs256 };
    cfg.allowlist()
        .verify_compact(compact, set, &ports)
        .and_then(|c| cfg.check_claims(c, now_ms))
}

/// 検証を通ったペイロードの最上位の名前（昇順）。
pub(super) fn top_level_names(checked: &ClaimsChecked<'_>) -> Vec<String> {
    let bytes = base64url::decode(checked.payload_part().as_bytes()).expect("payload b64");
    let text = std::str::from_utf8(&bytes).expect("utf-8");
    let members = top_level_members(text).expect("object");
    let mut names: Vec<String> = members.iter().map(|m| m.key.to_string()).collect();
    names.sort();
    names
}

fn jti() -> OutboxJti {
    OutboxJti::new(b"jti-1".to_vec()).expect("jti")
}

fn claims() -> LogoutTokenClaims {
    LogoutTokenClaims::new(LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: "user-1",
        aud: "svc-a",
        jti: &jti(),
        sid: "sid-1",
    })
    .unwrap()
}

#[test]
fn issued_logout_token_passes_every_verify_stage() {
    with_keys(|keys, _, set| {
        let es_verify = RingEs256Verify::new();

        for (registered_alg, alg) in [
            (None, SigningAlg::Es256),
            (Some(SigningAlg::Es256), SigningAlg::Es256),
            (Some(SigningAlg::Rs256), SigningAlg::Rs256),
        ] {
            let token = issue_logout_token(&claims(), NOW_MS, lifetime(), registered_alg, keys)
                .expect("issue");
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
                .verify_compact(compact, set, &ports)
                .and_then(|c| cfg.check_claims(c, NOW_MS));
            assert!(res.is_ok(), "alg {} rejected", h.alg);
        }
    });
}

/// `RVPG-7`: 発行した形は禁止クレームを持たず、ES256 だけの検証部を通る。〔モック〕
#[test]
fn issued_logout_token_has_no_forbidden_claim() {
    with_keys(|keys, _, set| {
        for registered_alg in [None, Some(SigningAlg::Es256)] {
            let issued = issue_logout_token(&claims(), NOW_MS, lifetime(), registered_alg, keys)
                .expect("issue");
            let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
            let checked =
                verify_es256_only(issued.expose(), set, &es, &rs, NOW_MS).expect("accepted");
            let names = top_level_names(&checked);
            let found = FORBIDDEN
                .iter()
                .filter(|f| names.iter().any(|n| n == *f))
                .count();
            assert_eq!(found, 0, "forbidden claims");
            assert!(names == ISSUED_NAMES, "claim names: {}", names.len());
        }
    });
}

/// `SIGN-5`・`SIGN-6`: RS256 で発行した Logout Token は、ES256 だけの許可では鍵と署名の口の前に拒む。〔モック〕
#[test]
fn rs256_logout_token_is_rejected_by_es256_only() {
    with_keys(|keys, _, set| {
        let issued =
            issue_logout_token(&claims(), NOW_MS, lifetime(), Some(SigningAlg::Rs256), keys)
                .expect("issue");
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
        let res = verify_es256_only(issued.expose(), set, &es, &rs, NOW_MS);
        assert!(matches!(res, Err(VerifyRejection::AlgNotAllowed)));
        assert_eq!((es.calls.get(), rs.calls.get()), (0, 0));
    });
}

/// `RVPG-7`・`SIGN-12`: 発行する形に禁止の名前を足して署名すると、値によらず拒む。〔モック〕
#[test]
fn issued_shape_with_forbidden_claim_is_rejected() {
    with_keys(|_, es_key, set| {
        let base = claims()
            .to_json_payload(NOW_MS, lifetime())
            .expect("payload");
        let head = base.expose().strip_suffix('}').expect("object");
        for name in FORBIDDEN {
            for (label, value) in [("string", "\"x\""), ("null", "null")] {
                let payload = format!("{head},\"{name}\":{value}}}");
                let issued =
                    issue_compact(TokenKind::Logout, es_key, payload.as_bytes()).expect("sign");
                let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
                let res = verify_es256_only(issued.expose(), set, &es, &rs, NOW_MS);
                assert!(
                    matches!(res, Err(VerifyRejection::ForbiddenClaim)),
                    "{name} ({label})"
                );
                assert_eq!(es.calls.get(), 1, "{name} ({label}): signature stage");
            }
        }
    });
}

/// `RVPG-7`: 引用符を含む値を入れても、クレームは増えない。〔モック〕
#[test]
fn claim_values_cannot_inject_forbidden_claim() {
    let injected = "\",\"nonce\":\"x";
    let claims = LogoutTokenClaims::new(LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: injected,
        aud: "svc-a",
        jti: &jti(),
        sid: injected,
    })
    .unwrap();
    with_keys(|keys, _, set| {
        let issued = issue_logout_token(&claims, NOW_MS, lifetime(), None, keys).expect("issue");
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
        let checked = verify_es256_only(issued.expose(), set, &es, &rs, NOW_MS).expect("accepted");
        let names = top_level_names(&checked);
        assert!(names == ISSUED_NAMES, "claim names: {}", names.len());
    });
}
