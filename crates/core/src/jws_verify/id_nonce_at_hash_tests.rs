//! ID トークンの `nonce`・`at_hash` の有無が検証部の受理を変えないことの件数（SIGN-12。関連 OPRV-38。TASK-352 の 8/8）。〔モック〕
//! (`nonce` あり／なし) × (`at_hash` あり／なし) の 4 通りを方式（ES256・RS256）ごとに 100 件、全段（署名 → クレーム）で通す。
//! 値の照合（`nonce` が要求と同じ・`at_hash` がアクセストークンの SHA-256 の左半分）は発行側が TASK-284、RP 側が TASK-320 で、
//! この試験は名前の有無だけを見る。`at_hash` は実物の形（左半分の base64url）で載せるが、検証部は値を見ない。
//! Access・Logout が両方を拒むことは 4/8・5/8 が数えるので、ここでは集合の名前の照合だけを置く。
//! 通っても SIGN-12・OPRV-38 を確定にしない（ACPT-7）。失敗の表示は区画・方式・件の番号だけで、値を出さない（SECR-23）。

use fandhe_auth_secret::SecretString;

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};
use crate::jws_issue::{IssueKey, issue_compact};
use crate::rs256_sign::accept_rs256_key;

const PER_CELL: usize = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

/// アクセストークンの ASCII の SHA-256 の左半分を base64url（パディングなし）にしたもの。
fn at_hash_of(access: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, access.as_bytes());
    base64url::encode(&d.as_ref()[..16])
}

fn id_payload(n: usize, nonce: Option<String>, at_hash: Option<String>) -> String {
    let aud = if n.is_multiple_of(2) {
        "\"svc-a\"".to_owned()
    } else {
        "[\"other\",\"svc-a\"]".to_owned()
    };
    let mut m = vec![
        "\"iss\":\"https://issuer.example\"".to_owned(),
        format!("\"aud\":{aud}"),
        format!("\"exp\":{}", NOW_S + 600 + n as i64),
        "\"iat\":1700000000".to_owned(),
        "\"sub\":\"x\"".to_owned(),
        "\"sid\":\"x\"".to_owned(),
    ];
    if let Some(v) = nonce {
        m.push(format!("\"nonce\":\"{v}\""));
    }
    if let Some(v) = at_hash {
        m.push(format!("\"at_hash\":\"{v}\""));
    }
    format!("{{{}}}", m.join(","))
}

fn triple(t: &SecretString) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let token = t.expose();
    let (signing_input, sig) = token.rsplit_once('.').expect("compact");
    (
        SyntheticRs256::modulus(),
        signing_input.as_bytes().to_vec(),
        base64url::decode(sig.as_bytes()).expect("b64"),
    )
}

/// 1 区画（方式 × `nonce` の有無 × `at_hash` の有無）の 100 件を全段で検証し、受理の件数を返す。
fn cell(alg: SigningAlg, with_nonce: bool, with_at_hash: bool) -> usize {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let (es_kid, rs_kid) = (kid("es-test-key.1"), kid("rs-test-key.1"));
    let vkeys = key_set_from(&test_jwks(&es, &es_kid, &rs_kid));
    let keys = [
        IssueKey::Es256 {
            kid: &es_kid,
            port: &es,
        },
        IssueKey::Rs256 {
            kid: &rs_kid,
            key: &rs_key,
        },
    ];
    let (key, access_key) = match alg {
        SigningAlg::Es256 => (&keys[0], &keys[0]),
        SigningAlg::Rs256 => (&keys[1], &keys[1]),
    };
    let tokens: Vec<SecretString> = (0..PER_CELL)
        .map(|n| {
            let access_body = format!("{{\"n\":{n}}}");
            let access = issue_compact(TokenKind::Access, access_key, access_body.as_bytes())
                .expect("issue access");
            let nonce = with_nonce.then(|| format!("nonce-{n}"));
            let at_hash = with_at_hash.then(|| at_hash_of(access.expose()));
            let payload = id_payload(n, nonce, at_hash);
            issue_compact(TokenKind::Id, key, payload.as_bytes()).expect("issue id")
        })
        .collect();
    let known = if alg == SigningAlg::Rs256 {
        tokens.iter().map(triple).collect()
    } else {
        Vec::new()
    };
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };
    let mut accepted = 0;
    for (n, t) in tokens.iter().enumerate() {
        let r = config(TokenKind::Id, alg)
            .allowlist()
            .verify_compact(t.expose(), &vkeys, &ports)
            .and_then(|c| config(TokenKind::Id, alg).check_claims(c, NOW_MS))
            .map(|_| ())
            .map_err(|e| e.reason());
        assert_eq!(
            r,
            Ok(()),
            "{alg:?} nonce={with_nonce} at_hash={with_at_hash} index {n}"
        );
        accepted += 1;
    }
    let calls = match alg {
        SigningAlg::Es256 => es_v.calls.get(),
        SigningAlg::Rs256 => rs_v.calls.get(),
    };
    assert_eq!(calls, PER_CELL, "signature port calls {alg:?}");
    accepted
}

#[test]
fn oprv38_id_nonce_at_hash_presence_4x2x100_all_pass() {
    let mut total = 0;
    for alg in SigningAlg::ALL {
        for with_nonce in [false, true] {
            for with_at_hash in [false, true] {
                total += cell(alg, with_nonce, with_at_hash);
            }
        }
    }
    assert_eq!(total, 4 * 2 * PER_CELL);
}

#[test]
fn at_hash_helper_is_left_half_of_sha256() {
    for n in 0..PER_CELL {
        let input = format!("header.payload-{n}.sig");
        let h = at_hash_of(&input);
        assert_eq!(h.len(), 22, "length index {n}");
        assert!(!h.contains('='), "padding index {n}");
        let raw = base64url::decode(h.as_bytes()).expect("b64");
        let d = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
        assert_eq!(raw.len(), 16, "decoded length index {n}");
        assert_eq!(raw.as_slice(), &d.as_ref()[..16], "left half index {n}");
    }
}

#[test]
fn nonce_at_hash_only_forbidden_on_access_and_logout() {
    let names = |k| config(k, SigningAlg::Es256).claim_sets().names();
    let (id_req, id_forb) = names(TokenKind::Id);
    for n in ["nonce", "at_hash"] {
        assert!(!id_req.contains(&n) && !id_forb.contains(&n), "id {n}");
        assert!(names(TokenKind::Access).1.contains(&n), "access {n}");
        assert!(names(TokenKind::Logout).1.contains(&n), "logout {n}");
    }
}
