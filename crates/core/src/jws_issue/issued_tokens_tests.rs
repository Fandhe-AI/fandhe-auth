//! 発行経路で得た実署名のトークンの試験（TASK-371 の 5/8。`SIGN-51`・`SIGN-1`・`SIGN-9`）。
//! 合格しても確定にしない（ACPT-7）。失敗の表示は区画のラベルと件数だけにする（SECR-23）。

use std::collections::HashSet;

use fandhe_auth_secret::SecretString;

use super::issued_tokens::*;
use super::test_support::*;
use super::*;
use crate::dpop::base64url;

/// 1 区画の件数。要件の値ではない。
const PER_CELL_ISSUED: usize = 100;

fn verify(jwks: &TestJwks, alg: SigningAlg, token: &str) -> bool {
    match alg {
        SigningAlg::Es256 => verify_es256_with_jwks(jwks, token),
        SigningAlg::Rs256 => verify_rs256_with_jwks(jwks, token),
    }
}

fn passed(jwks: &TestJwks, alg: SigningAlg, tokens: &[SecretString]) -> usize {
    tokens
        .iter()
        .filter(|t| verify(jwks, alg, t.expose()))
        .count()
}

fn of_alg(set: &IssuedSet, alg: SigningAlg) -> Vec<SecretString> {
    set.tokens
        .iter()
        .filter(|t| t.alg == alg)
        .map(|t| t.token.clone())
        .collect()
}

fn payload_of(token: &str) -> SecretString {
    let part = token.split('.').nth(1).expect("payload part");
    let bytes = base64url::decode(part.as_bytes()).expect("b64");
    // `FromUtf8Error` の `Debug` は中身を出すので、借用の形で読む。
    let text = std::str::from_utf8(&bytes).expect("utf-8");
    SecretString::new(text.to_owned())
}

#[test]
fn sign51_issues_six_cells_with_expected_headers_and_payload_values() {
    let set = issue_provider_tokens(PER_CELL_ISSUED);
    let cells = [
        (TokenKind::Id, "JWT", set.client_id),
        (TokenKind::Access, "at+jwt", set.api_audience),
        (TokenKind::Logout, "logout+jwt", set.client_id),
    ];
    for (alg, alg_name, kid) in [
        (SigningAlg::Es256, "ES256", "es-test-key.1"),
        (SigningAlg::Rs256, "RS256", "rs-test-key.1"),
    ] {
        for (kind, typ, aud) in cells {
            // アクセストークンの `aud` は配列、他は 1 つの文字列。
            let aud = match kind {
                TokenKind::Access => format!("\"aud\":[\"{aud}\"]"),
                TokenKind::Id | TokenKind::Logout => format!("\"aud\":\"{aud}\""),
            };
            let (mut count, mut bad) = (0, 0);
            for t in set.tokens.iter().filter(|t| t.alg == alg && t.kind == kind) {
                count += 1;
                let header_ok = header_fields(t.token.expose())
                    .is_some_and(|h| h.alg == alg_name && h.kid == kid && h.typ == typ);
                let payload = payload_of(t.token.expose());
                let payload = payload.expose();
                let payload_ok = payload.contains(&format!("\"iss\":\"{}\"", set.iss))
                    && payload.contains(&format!("\"iat\":{},", set.issued_at))
                    && payload.contains(&aud);
                bad += usize::from(!(header_ok && payload_ok));
            }
            assert_eq!(count, PER_CELL_ISSUED, "count {alg_name} {typ}");
            assert_eq!(bad, 0, "header or payload {alg_name} {typ}");
        }
    }
    let distinct: HashSet<&str> = set.tokens.iter().map(|t| t.token.expose()).collect();
    assert_eq!(distinct.len(), 6 * PER_CELL_ISSUED, "distinct tokens");
}

#[test]
fn sign51_every_signature_verifies_with_the_jwks_key() {
    let set = issue_provider_tokens(PER_CELL_ISSUED);
    for alg in SigningAlg::ALL {
        let tokens = of_alg(&set, alg);
        assert_eq!(tokens.len(), 3 * PER_CELL_ISSUED, "{alg:?} count");
        assert_eq!(
            passed(&set.jwks, alg, &tokens),
            3 * PER_CELL_ISSUED,
            "{alg:?} verified"
        );
    }
}

/// ペイロードを同じ方式の次の件のものに差し替える。
fn swap_payloads(tokens: &[SecretString]) -> Vec<SecretString> {
    tokens
        .iter()
        .zip(tokens.iter().cycle().skip(1))
        .map(|(a, b)| {
            let a: Vec<&str> = a.expose().split('.').collect();
            let b: Vec<&str> = b.expose().split('.').collect();
            SecretString::new(format!("{}.{}.{}", a[0], b[1], a[2]))
        })
        .collect()
}

fn flip_signature_byte(tokens: &[SecretString]) -> Vec<SecretString> {
    tokens
        .iter()
        .map(|t| {
            let (head, sig) = t.expose().rsplit_once('.').expect("signature part");
            let mut sig = base64url::decode(sig.as_bytes()).expect("b64");
            sig[0] ^= 0x01;
            SecretString::new(format!("{head}.{}", base64url::encode(&sig)))
        })
        .collect()
}

#[test]
fn sign51_tampered_tokens_and_wrong_keys_do_not_verify() {
    let set = issue_provider_tokens(PER_CELL_ISSUED);
    // ES256・RS256 の両方を別の鍵にした集合。
    let other_es = RingEs256::new();
    let other_rs = AwsLcRs256::new();
    let other_modulus =
        crate::rs256_sign::Rs256SignPort::public_modulus(&other_rs).expect("modulus");
    let other = test_jwks_with_modulus(&other_es, &kid(ES_KID), &kid(RS_KID), &other_modulus);
    for (alg, key_id) in [(SigningAlg::Es256, ES_KID), (SigningAlg::Rs256, RS_KID)] {
        let tokens = of_alg(&set, alg);
        assert_eq!(
            passed(&set.jwks, alg, &swap_payloads(&tokens)),
            0,
            "{alg:?} swapped payload"
        );
        assert_eq!(
            passed(&set.jwks, alg, &flip_signature_byte(&tokens)),
            0,
            "{alg:?} modified signature"
        );
        assert_eq!(
            passed(&set.jwks.without(key_id), alg, &tokens),
            0,
            "{alg:?} key removed"
        );
        assert_eq!(passed(&other, alg, &tokens), 0, "{alg:?} other key");
    }
}

#[test]
fn sign51_synthetic_rs256_signature_does_not_verify() {
    let set = issue_provider_tokens(1);
    let records = issue_matrix(PER_CELL_ISSUED).records;
    // ヘッダの不一致でなく署名の検証で拒否されることを保つ。
    let unmatched = records
        .iter()
        .filter(|r| r.alg == SigningAlg::Rs256)
        .filter(|r| {
            !header_fields(r.token.expose())
                .is_some_and(|h| h.alg == "RS256" && h.kid == RS_KID && h.typ == r.kind.typ())
        })
        .count();
    assert_eq!(unmatched, 0, "synthetic header");
    let synthetic: Vec<SecretString> = records
        .iter()
        .filter(|r| r.alg == SigningAlg::Rs256)
        .map(|r| r.token.clone())
        .collect();
    assert_eq!(synthetic.len(), 3 * PER_CELL_ISSUED, "synthetic count");
    assert_eq!(
        passed(&set.jwks, SigningAlg::Rs256, &synthetic),
        0,
        "synthetic signature accepted"
    );
}

#[test]
fn secr23_issued_token_debug_does_not_show_the_token() {
    let set = issue_provider_tokens(1);
    let leaked = set
        .tokens
        .iter()
        .any(|t| format!("{:?}", t.token).contains(t.token.expose()));
    assert!(!leaked, "token in Debug output");
}
