//! クレームの段の単体試験（SIGN-5・SIGN-17。TASK-353 の 5/8）。ES256 は試験専用 `ring` の実署名で、
//! 署名の段を通したトークンだけを入力にする。通っても SIGN-5・SIGN-17 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示にトークン・クレームの値を出さない（SECR-23）。

use super::claim_sets::ID_FILL as FILL;
use super::claims_stage::ClaimsChecked;
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::jws_issue::test_support::{RingEs256, kid, test_jwks};
use crate::jws_issue::{IssueKey, issue_compact};

const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;
const ISS: &str = "\"https://issuer.example\"";
const AUD: &str = "\"svc-a\"";

struct Fixture {
    es: RingEs256,
    es_kid: crate::db_contract::SigningKeyId,
    keys: VerifyKeySet,
}

impl Fixture {
    fn new() -> Self {
        let es = RingEs256::new();
        let es_kid = kid("es-test-key.1");
        let jwks = test_jwks(&es, &es_kid, &kid("rs-test-key.1"));
        let keys = key_set_from(&jwks);
        Self { es, es_kid, keys }
    }

    fn token(&self, payload: &str) -> String {
        let key = IssueKey::Es256 {
            kid: &self.es_kid,
            port: &self.es,
        };
        issue_compact(TokenKind::ALL[0], &key, payload.as_bytes())
            .expect("issue")
            .expose()
            .to_owned()
    }

    fn run_with(
        &self,
        config: &VerifierConfig,
        token: &str,
        now: i64,
    ) -> Result<(SigningAlg, String), VerifyRejection> {
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
        let ports = VerifyPorts {
            es256: &es,
            rs256: &rs,
        };
        let checked = VerifierConfig::new(
            config.issuer().clone(),
            config.audience().clone(),
            config.kind(),
            SigningAlg::Es256,
        )
        .allowlist()
        .verify_compact(token, &self.keys, &ports)
        .expect("signature stage passes");
        config
            .check_claims(checked, now)
            .map(|c: ClaimsChecked<'_>| (c.alg(), c.payload_part().to_owned()))
    }

    fn check_raw(&self, payload: &str, now: i64) -> Result<(), VerifyRejection> {
        let t = self.token(payload);
        self.run_with(&config(SigningAlg::Es256), &t, now)
            .map(|_| ())
    }

    fn check(&self, iss: &str, aud: &str, exp: &str) -> Result<(), VerifyRejection> {
        self.check_raw(
            &format!("{{\"iss\":{iss},\"aud\":{aud},\"exp\":{exp}{FILL}}}"),
            NOW_MS,
        )
    }
}

fn config(alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        TokenKind::ALL[0],
        alg,
    )
}

fn future() -> String {
    (NOW_S + 600).to_string()
}

#[test]
fn matching_claims_pass() {
    let f = Fixture::new();
    assert_eq!(f.check(ISS, AUD, &future()), Ok(()));
    assert_eq!(
        f.check(r#""https:\/\/issuer.example""#, AUD, &future()),
        Ok(())
    );
}

#[test]
fn iss_must_match_exactly() {
    let f = Fixture::new();
    for bad in [
        "\"https://issuer.example/\"",
        "\"https://ISSUER.example\"",
        "\"http://issuer.example\"",
        "\"https://issuer.example.evil\"",
        "\"https://issuer\"",
        "\"\"",
    ] {
        assert_eq!(
            f.check(bad, AUD, &future()),
            Err(VerifyRejection::IssMismatch)
        );
    }
    for bad in ["1", "null", "[\"https://issuer.example\"]"] {
        assert_eq!(
            f.check(bad, AUD, &future()),
            Err(VerifyRejection::Malformed)
        );
    }
    // SIGN-12: ID の必須の欠けは集合の段で拒む（拒否のまま。受理は増えない。AUDB-6）。
    let no_iss = format!("{{\"aud\":{AUD},\"exp\":{}{FILL}}}", future());
    assert_eq!(
        f.check_raw(&no_iss, NOW_MS),
        Err(VerifyRejection::MissingClaim)
    );
}

#[test]
fn aud_string_or_array_containing_expected() {
    let f = Fixture::new();
    for ok in [
        AUD,
        "[\"svc-a\"]",
        "[\"other\",\"svc-a\"]",
        "[ \"x\" , \"svc-a\" ]",
    ] {
        assert_eq!(f.check(ISS, ok, &future()), Ok(()), "{ok}");
    }
    for bad in [
        "\"svc-b\"",
        "\"svc-a2\"",
        "\"xsvc-a\"",
        "[\"svc-b\"]",
        "[]",
        "[\"svc\",\"a\"]",
    ] {
        assert_eq!(
            f.check(ISS, bad, &future()),
            Err(VerifyRejection::AudMismatch),
            "{bad}"
        );
    }
    for bad in ["1", "null", "[1]", "[\"svc-a\",1]", "[[\"svc-a\"]]", "{}"] {
        assert_eq!(
            f.check(ISS, bad, &future()),
            Err(VerifyRejection::Malformed),
            "{bad}"
        );
    }
    // SIGN-12: ID の必須の欠けは集合の段で拒む（拒否のまま。受理は増えない。AUDB-6）。
    let no_aud = format!("{{\"iss\":{ISS},\"exp\":{}{FILL}}}", future());
    assert_eq!(
        f.check_raw(&no_aud, NOW_MS),
        Err(VerifyRejection::MissingClaim)
    );
}

#[test]
fn exp_in_the_past_is_expired_and_extremes_do_not_overflow() {
    let f = Fixture::new();
    assert_eq!(
        f.check(ISS, AUD, &(NOW_S - 1).to_string()),
        Err(VerifyRejection::Expired)
    );
    assert_eq!(f.check(ISS, AUD, "0"), Err(VerifyRejection::Expired));
    assert_eq!(
        f.check(ISS, AUD, &i64::MIN.to_string()),
        Err(VerifyRejection::Expired)
    );
    assert_eq!(f.check(ISS, AUD, &i64::MAX.to_string()), Ok(()));
    assert_eq!(f.check(ISS, AUD, &(NOW_S + 1).to_string()), Ok(()));
}

#[test]
fn exp_must_be_a_plain_integer() {
    let f = Fixture::new();
    let big = format!("{}0", i64::MAX);
    for bad in [
        "1.5e9",
        "1700000600.0",
        "1.7e9",
        "01",
        "\"1700000600\"",
        "null",
        "-",
        &big,
    ] {
        assert_eq!(
            f.check(ISS, AUD, bad),
            Err(VerifyRejection::Malformed),
            "{bad}"
        );
    }
    // SIGN-12: ID の必須の欠けは集合の段で拒む（拒否のまま。受理は増えない。AUDB-6）。
    let no_exp = format!("{{\"iss\":{ISS},\"aud\":{AUD}{FILL}}}");
    assert_eq!(
        f.check_raw(&no_exp, NOW_MS),
        Err(VerifyRejection::MissingClaim)
    );
}

#[test]
fn payload_shape_errors_are_malformed() {
    let f = Fixture::new();
    for bad in [
        "[]",
        "\"s\"",
        "{",
        &format!(
            "{{\"iss\":{ISS},\"iss\":{ISS},\"aud\":{AUD},\"exp\":{}{FILL}}}",
            future()
        ),
    ] {
        assert_eq!(f.check_raw(bad, NOW_MS), Err(VerifyRejection::Malformed));
    }
}

#[test]
fn check_order_is_iss_then_aud_then_exp() {
    let f = Fixture::new();
    let past = (NOW_S - 10).to_string();
    assert_eq!(
        f.check("\"https://x.example\"", "\"svc-b\"", &past),
        Err(VerifyRejection::IssMismatch)
    );
    assert_eq!(
        f.check(ISS, "\"svc-b\"", &past),
        Err(VerifyRejection::AudMismatch)
    );
    assert_eq!(f.check(ISS, AUD, &past), Err(VerifyRejection::Expired));
}

#[test]
fn other_alg_config_is_rejected() {
    let f = Fixture::new();
    let t = f.token(&format!(
        "{{\"iss\":{ISS},\"aud\":{AUD},\"exp\":{}{FILL}}}",
        future()
    ));
    let res = f.run_with(&config(SigningAlg::Rs256), &t, NOW_MS);
    assert_eq!(res.err(), Some(VerifyRejection::AlgNotAllowed));
}

#[test]
fn mark_exposes_alg_and_payload_but_debug_hides_values() {
    let f = Fixture::new();
    let payload = format!(
        "{{\"iss\":{ISS},\"aud\":{AUD},\"exp\":{}{FILL},\"zz\":\"marker-9\"}}",
        future()
    );
    let t = f.token(&payload);
    let (alg, part) = f.run_with(&config(SigningAlg::Es256), &t, NOW_MS).unwrap();
    assert_eq!(alg, SigningAlg::Es256);
    assert_eq!(part, t.split('.').nth(1).unwrap());

    let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
    let ports = VerifyPorts {
        es256: &es,
        rs256: &rs,
    };
    let checked = config(SigningAlg::Es256)
        .allowlist()
        .verify_compact(&t, &f.keys, &ports)
        .unwrap();
    let marked = config(SigningAlg::Es256)
        .check_claims(checked, NOW_MS)
        .unwrap();
    let shown = format!("{marked:?}");
    assert!(!shown.contains("marker-9") && !shown.contains("issuer.example"));
    assert!(shown.contains("ClaimsChecked"));
}

#[test]
fn rejection_reasons_are_distinct_and_use_sign5_spellings() {
    let all = [
        VerifyRejection::AlgNotAllowed,
        VerifyRejection::Malformed,
        VerifyRejection::UnknownKid,
        VerifyRejection::KeyAlgMismatch,
        VerifyRejection::BadSignature,
        VerifyRejection::IssMismatch,
        VerifyRejection::AudMismatch,
        VerifyRejection::Expired,
    ];
    let mut reasons: Vec<_> = all.iter().map(|r| r.reason()).collect();
    reasons.sort_unstable();
    reasons.dedup();
    assert_eq!(reasons.len(), all.len());
    assert_eq!(VerifyRejection::IssMismatch.reason(), "iss_mismatch");
    assert_eq!(VerifyRejection::AudMismatch.reason(), "aud_mismatch");
    assert_eq!(VerifyRejection::Expired.reason(), "expired");
}
