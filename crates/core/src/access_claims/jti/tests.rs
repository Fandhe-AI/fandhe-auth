use super::*;
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::ports::fixed::FixedRng;
use std::collections::HashSet;

const AUD: [&str; 1] = ["rs-one"];
const AMR: [&str; 1] = ["amr-value-q9"];
const ISSUANCES: usize = 1_000;

struct ConstantRng;

impl Rng for ConstantRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        buf.fill(0x5a);
        Ok(())
    }
}

struct FailingRng(RngError);

impl Rng for FailingRng {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
        Err(self.0)
    }
}

fn draft(jti: &str) -> AccessTokenClaimsDraft<'_> {
    AccessTokenClaimsDraft {
        iss: Some("https://issuer.example.test"),
        sub: Some("subject-value-q1"),
        aud: Some(&AUD),
        iat: Some(1_700_000_111),
        exp: Some(1_700_000_999),
        jti: Some(jti),
        sid: Some("sid-value-q3"),
        client_id: Some("client-value-q4"),
        scope: Some("scope-value-q5"),
        auth_time: 1_700_000_050,
        acr: "acr-value-q8",
        amr: &AMR,
        auth_event_id: "event-value-q10",
    }
}

/// 生成器から組み立てまで通し、(組み立てに成功した件数, 異なる jti の件数) を返す。
fn issue_many(rng: &dyn Rng) -> (usize, usize) {
    let mut built = 0;
    let mut seen = HashSet::new();
    for _ in 0..ISSUANCES {
        let jti = new_access_jti(rng).unwrap();
        let claims = AccessTokenClaims::from_draft(draft(jti.as_str())).unwrap();
        built += 1;
        seen.insert(claims.jti().to_owned());
    }
    (built, seen.len())
}

#[test]
fn clm_1_jti_differs_per_issuance() {
    let (built, distinct) = issue_many(&FixedRng::new(1));
    assert_eq!(built, ISSUANCES);
    assert_eq!(distinct, ISSUANCES);
}

#[test]
fn clm_1_duplicate_counter_detects_constant_rng() {
    let (built, distinct) = issue_many(&ConstantRng);
    assert_eq!(built, ISSUANCES);
    assert_eq!(distinct, 1);
}

#[test]
fn host_2_rng_failure_yields_no_jti_and_no_claims() {
    for e in [RngError::Unavailable, RngError::Timeout] {
        let mut built = 0;
        match new_access_jti(&FailingRng(e)) {
            Ok(j) => {
                let _ = AccessTokenClaims::from_draft(draft(j.as_str())).unwrap();
                built += 1;
            }
            Err(got) => assert_eq!(got, e),
        }
        assert_eq!(built, 0);
    }
}

#[test]
fn clm_1_jti_is_ascii_base64url_of_128_bits() {
    let jti = new_access_jti(&FixedRng::new(3)).unwrap();
    let s = jti.as_str();
    assert_eq!(s.len(), ACCESS_JTI_CHARS);
    assert!(
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(
        base64url::decode(s.as_bytes()).unwrap().len(),
        ACCESS_JTI_RANDOM_BYTES
    );
}

#[test]
fn jti_debug_does_not_print_value() {
    let jti = new_access_jti(&FixedRng::new(5)).unwrap();
    assert!(!format!("{jti:?}").contains(jti.as_str()));
}
