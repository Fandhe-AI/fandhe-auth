//! `none`・HS 系・`alg` 書き換えの拒否の件数の行列（SIGN-5。TASK-353 の 3/8）。
//! ES256 は試験専用 `ring` の実署名、RS256 は合成の署名〔モック〕。この試験が通っても SIGN-5 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示は件数と区分名だけで、トークンの中身を出さない（SECR-23）。

use ring::hmac;

use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{IssuedRecord, Matrix, TestJwks, header_fields, issue_matrix};

const PER_CELL: usize = 100;

fn allowlist_for(r: &IssuedRecord) -> AlgAllowlist {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        r.kind,
        r.alg,
    )
    .allowlist()
}

fn parts(token: &str) -> (String, String, String) {
    let mut it = token.split('.');
    let h = it.next().unwrap().to_owned();
    let p = it.next().unwrap().to_owned();
    let s = it.next().unwrap().to_owned();
    (h, p, s)
}

fn header_with(r: &IssuedRecord, alg: &str) -> String {
    let f = header_fields(r.token.expose()).expect("canonical header");
    let json = format!(
        "{{\"alg\":\"{alg}\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
        f.kid, f.typ
    );
    base64url::encode(json.as_bytes())
}

/// 公開鍵のバイト列（EC は `0x04‖x‖y`、RSA は `n`）。
fn public_bytes(jwks: &TestJwks, kid: &str) -> Vec<u8> {
    let key = jwks.keys.iter().find(|k| k.kid == kid).expect("jwk");
    let get = |name: &str| {
        let v = &key
            .params
            .iter()
            .find(|(n, _)| *n == name)
            .expect("param")
            .1;
        base64url::decode(v.as_bytes()).expect("b64")
    };
    if key.kty == "EC" {
        let mut out = vec![0x04];
        out.extend(get("x"));
        out.extend(get("y"));
        out
    } else {
        get("n")
    }
}

fn hs256_token(r: &IssuedRecord, m: &Matrix) -> (String, hmac::Key, String) {
    let (_, p, _) = parts(r.token.expose());
    let input = format!("{}.{p}", header_with(r, "HS256"));
    let key = hmac::Key::new(hmac::HMAC_SHA256, &public_bytes(&m.jwks, &r.kid));
    let tag = hmac::sign(&key, input.as_bytes());
    let token = format!("{input}.{}", base64url::encode(tag.as_ref()));
    (token, key, input)
}

#[test]
fn f1_forged_alg_matrix_is_all_rejected() {
    let m = issue_matrix(PER_CELL);
    assert_eq!(m.records.len(), 3 * 2 * PER_CELL);
    // 陽性対照 1: 正規のトークンは alg の段を通る。
    for r in &m.records {
        assert_eq!(allowlist_for(r).check_compact(r.token.expose()), Ok(r.alg));
    }
    let mut counts = [[0usize; 6]; 3];
    let mut accepted = 0usize;
    for (n, r) in m.records.iter().enumerate() {
        let list = allowlist_for(r);
        let cell = TokenKind::ALL.iter().position(|k| *k == r.kind).unwrap() * 2
            + SigningAlg::ALL.iter().position(|a| *a == r.alg).unwrap();
        let (_, p, s) = parts(r.token.expose());

        // none: 署名の部が空。
        let none = format!("{}.{p}.", header_with(r, "none"));
        // HS256: 公開鍵を共有鍵にした正しい HMAC。
        let (hs, key, input) = hs256_token(r, &m);
        // 陽性対照 2: 偽造が本当に正しい HMAC になっている。
        let tag = parts(&hs).2;
        assert!(
            hmac::verify(
                &key,
                input.as_bytes(),
                &base64url::decode(tag.as_bytes()).unwrap()
            )
            .is_ok()
        );
        // 書き換え: 署名とペイロードはそのまま、alg だけを差し替える。
        let other = SigningAlg::ALL
            .iter()
            .find(|a| **a != r.alg)
            .unwrap()
            .header_name();
        let swapped = ["none", "HS256", other][n % 3];
        let rewritten = format!("{}.{p}.{s}", header_with(r, swapped));

        for (i, t) in [none, hs, rewritten].iter().enumerate() {
            let res = list.check_compact(t);
            if res.is_ok() {
                accepted += 1;
            }
            assert_eq!(res, Err(VerifyRejection::AlgNotAllowed), "class {i}");
            counts[i][cell] += 1;
        }
    }
    assert_eq!(accepted, 0);
    for per_class in counts {
        assert_eq!(per_class, [PER_CELL; 6]);
        assert_eq!(per_class.iter().sum::<usize>(), 6 * PER_CELL);
    }
    assert_eq!(VerifyRejection::AlgNotAllowed.reason(), "alg_not_allowed");
}
