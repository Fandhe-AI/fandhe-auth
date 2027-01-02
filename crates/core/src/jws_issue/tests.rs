//! SIGN-1・SIGN-2・SIGN-4・SIGN-8・SECR-23・AGCR-27 を〔モック〕の範囲で確かめる。
//! ES256 は実署名と JWKS の鍵での検証（試験専用の `ring`）。RS256 は発行と形の検査だけで、暗号はこの試験では検証しない
//! （実鍵は `jws_verify::generated_key_tests`）。`openidconnect` との比較は未実施（#3599）。
//! TODO(#1192): 本番の口の実装。
//! 失敗の表示は件数だけで、トークン・鍵・署名の値は出さない。

use super::test_support::*;
use super::*;
use crate::es256_sign::{ES256_SIGNATURE_LEN, Es256SignPort, Es256SignPortFailed};
use crate::rs256_sign::accept_rs256_key;

const PER_CELL: usize = 1000;

fn parts(token: &SecretString) -> Vec<String> {
    token.expose().split('.').map(str::to_owned).collect()
}

#[test]
fn sign4_matrix_is_6000_and_each_cell_is_1000() {
    let m = issue_matrix(PER_CELL);
    assert_eq!(m.records.len(), 6000);
    for kind in TokenKind::ALL {
        for alg in SigningAlg::ALL {
            let n = m
                .records
                .iter()
                .filter(|r| r.kind == kind && r.alg == alg)
                .count();
            assert_eq!(n, PER_CELL, "cell count");
        }
    }
}

#[test]
fn sign1_es256_three_kinds_1000_each_verify_with_jwks() {
    let m = issue_matrix(PER_CELL);
    let mut checked = 0usize;
    let mut failures = 0usize;
    for r in m.records.iter().filter(|r| r.alg == SigningAlg::Es256) {
        checked += 1;
        let p = parts(&r.token);
        let expected_header = format!(
            "{{\"alg\":\"ES256\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
            m.es_kid,
            r.kind.typ()
        );
        let sig_len = base64url::decode(p[2].as_bytes()).map(|s| s.len());
        let ok = p.len() == 3
            && r.header_json == expected_header
            && r.kid == m.es_kid
            && sig_len == Some(ES256_SIGNATURE_LEN)
            && verify_es256_with_jwks(&m.jwks, r.token.expose());
        if !ok {
            failures += 1;
        }
    }
    assert_eq!(checked, 3000);
    assert_eq!(failures, 0, "es256 verification failures");
}

/// 〔モック〕: 発行と形だけ。暗号はこの試験では検証しない（実鍵は `generated_key_tests`）。
#[test]
fn sign2_rs256_three_kinds_1000_each_issued_shape_unverified() {
    let m = issue_matrix(PER_CELL);
    let mut checked = 0usize;
    let mut failures = 0usize;
    for r in m.records.iter().filter(|r| r.alg == SigningAlg::Rs256) {
        checked += 1;
        let p = parts(&r.token);
        let expected_header = format!(
            "{{\"alg\":\"RS256\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
            m.rs_kid,
            r.kind.typ()
        );
        let sig_len = base64url::decode(p[2].as_bytes()).map(|s| s.len());
        let in_jwks = m
            .jwks
            .keys
            .iter()
            .any(|k| k.kid == r.kid && k.alg == "RS256" && k.kty == "RSA");
        if !(p.len() == 3 && r.header_json == expected_header && in_jwks && sig_len == Some(RS_LEN))
        {
            failures += 1;
        }
    }
    assert_eq!(checked, 3000);
    assert_eq!(failures, 0, "rs256 shape failures");
}

#[test]
fn typ_values_are_exact() {
    let typs: Vec<&str> = TokenKind::ALL.iter().map(|k| k.typ()).collect();
    assert_eq!(typs, ["JWT", "at+jwt", "logout+jwt"]);
}

/// 陰性対照: 検証器が常に成功を返す状態でないことの証拠。
#[test]
fn negative_controls_are_rejected() {
    let m = issue_matrix(5);
    let es: Vec<&IssuedRecord> = m
        .records
        .iter()
        .filter(|r| r.alg == SigningAlg::Es256)
        .collect();
    assert!(!es.is_empty());
    let mut accepted = 0usize;
    let rs_kid_header = |kind: TokenKind| {
        base64url::encode(
            format!(
                "{{\"alg\":\"ES256\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
                m.rs_kid,
                kind.typ()
            )
            .as_bytes(),
        )
    };
    let no_key = m.jwks.without(&m.es_kid);
    for r in &es {
        let t = r.token.expose();
        assert!(verify_es256_with_jwks(&m.jwks, t), "positive control");
        let p: Vec<&str> = t.split('.').collect();
        // ペイロードを変える。
        let tampered_payload = base64url::encode(b"{\"n\":-1}");
        let a = format!("{}.{}.{}", p[0], tampered_payload, p[2]);
        // 署名の 1 バイトを変える。
        let mut sig = base64url::decode(p[2].as_bytes()).expect("sig");
        sig[0] ^= 1;
        let b = format!("{}.{}.{}", p[0], p[1], base64url::encode(&sig));
        // kid を RS256 の鍵のものに差し替える。
        let c = format!("{}.{}.{}", rs_kid_header(r.kind), p[1], p[2]);
        // 鍵を JWKS から除く。
        for (jwks, tok) in [
            (&m.jwks, &a),
            (&m.jwks, &b),
            (&m.jwks, &c),
            (&no_key, &t.to_owned()),
        ] {
            if verify_es256_with_jwks(jwks, tok) {
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 0, "negative control accepted");
}

#[test]
fn unsafe_kid_is_rejected_without_calling_the_port() {
    let es = RingEs256::new();
    for bad in ["a\"b", "a\\b", "a\nb", "a b", "日本語", "a/b", "a\u{7f}"] {
        let k = kid(bad);
        let key = IssueKey::Es256 { kid: &k, port: &es };
        assert!(issue_compact(TokenKind::Id, &key, b"{}").is_err());
    }
    assert_eq!(es.calls.get(), 0);
}

struct FailingEs;

impl Es256SignPort for FailingEs {
    fn sign_es256(&self, _: &[u8]) -> Result<[u8; ES256_SIGNATURE_LEN], Es256SignPortFailed> {
        Err(Es256SignPortFailed)
    }
}

#[test]
fn port_failures_yield_no_token() {
    let k = kid("k1");
    let key = IssueKey::Es256 {
        kid: &k,
        port: &FailingEs,
    };
    assert!(issue_compact(TokenKind::Access, &key, b"{}").is_err());

    let mut rs = SyntheticRs256::new();
    rs.sig_len = RS_LEN - 1;
    let rk = accept_rs256_key(&rs).expect("accepted");
    let key = IssueKey::Rs256 { kid: &k, key: &rk };
    assert!(issue_compact(TokenKind::Logout, &key, b"{}").is_err());
    assert_eq!(rs.calls.get(), 1);
}

#[test]
fn issued_token_and_error_do_not_leak_in_debug() {
    let es = RingEs256::new();
    let k = kid("k1");
    let key = IssueKey::Es256 { kid: &k, port: &es };
    let t = issue_compact(TokenKind::Id, &key, b"{}").expect("issue");
    let head = t.expose().split('.').next().expect("head").to_owned();
    assert!(!format!("{t:?}").contains(&head));
    assert_eq!(format!("{:?}", JwsIssueError), "JwsIssueError");
}
