//! `org_id` を要求しない経路の試験（SIGN-13。TASK-352 の 6/8。〔モック〕）。
//! 種別 × 方式の全設定でポリシーが `NotRequired` であること、設定の文字列から作る口が無いこと、`org*` を持たない
//! 本人トークン（Access）が各方式 300 件とも全段を通ることを確かめる。ES256 は試験専用 `ring` の実署名・実検証、
//! RS256 は合成の署名と既知の組の口。`org_id` 必須の対照は 7/8。通っても SIGN-13 を確定にしない（ACPT-7）。
//! 失敗の表示は方式・件の番号だけで、トークンを出さない（SECR-23）。

use fandhe_auth_secret::SecretString;

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};
use crate::jws_issue::{IssueKey, issue_compact};
use crate::rs256_sign::accept_rs256_key;

use super::org_id_policy::OrgIdPolicy;

const COUNT: usize = 300;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;

assert_not_impl!(OrgIdPolicy: Default);
assert_not_impl!(OrgIdPolicy: core::str::FromStr);
assert_not_impl!(OrgIdPolicy: for<'a> From<&'a str>);
assert_not_impl!(OrgIdPolicy: for<'a> TryFrom<&'a str>);

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

/// 正常な本人トークン（必須 9 つ・禁止 3 つなし・`org*` なし）。`n` で決定的に変える。
fn payload(n: usize) -> String {
    let aud = if n.is_multiple_of(2) {
        "\"svc-a\"".to_owned()
    } else {
        "[\"other\",\"svc-a\"]".to_owned()
    };
    let head = "\"iss\":\"https://issuer.example\",\"iat\":1700000000,\"client_id\":\"c\",\"scope\":\"openid\"";
    format!(
        "{{{head},\"sub\":\"u{n}\",\"aud\":{aud},\"exp\":{},\"jti\":\"j{n}\",\"sid\":\"s{n}\"}}",
        NOW_S + 600 + n as i64
    )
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

#[test]
fn sign13_policy_is_not_required_for_every_kind_and_alg() {
    for kind in TokenKind::ALL {
        for alg in SigningAlg::ALL {
            assert_eq!(
                config(kind, alg).org_id_policy(),
                OrgIdPolicy::NotRequired,
                "{kind:?} {alg:?}"
            );
        }
    }
}

#[test]
fn org_id_policy_check_is_noop_on_valid_members() {
    let text = payload(0);
    let members = crate::dpop::json_shape::top_level_members(&text).expect("object");
    assert_eq!(OrgIdPolicy::NotRequired.check(&members), Ok(()));
}

#[test]
fn sign13_principal_token_path_accepts_300_per_alg_without_org_claims() {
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
    let mut accepted = 0;
    for (alg, key) in SigningAlg::ALL.into_iter().zip(&keys) {
        let payloads: Vec<String> = (0..COUNT).map(payload).collect();
        // 前提: 最上位の名前に `org` で始まるものが 0 件（本番の判定とは独立のリテラルで確かめる）。
        for (n, p) in payloads.iter().enumerate() {
            let members = crate::dpop::json_shape::top_level_members(p).expect("object");
            for m in &members {
                assert!(!m.key.starts_with("org"), "{alg:?} index {n}: org name");
                assert!(
                    !crate::access_claims::is_forbidden_claim_name(&m.key),
                    "{alg:?} index {n}: forbidden name"
                );
            }
        }
        let tokens: Vec<SecretString> = payloads
            .iter()
            .map(|p| issue_compact(TokenKind::Access, key, p.as_bytes()).expect("issue"))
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
        let cfg = config(TokenKind::Access, alg);
        for (n, t) in tokens.iter().enumerate() {
            let r = cfg
                .allowlist()
                .verify_compact(t.expose(), &vkeys, &ports)
                .and_then(|c| cfg.check_claims(c, NOW_MS))
                .map(|_| ())
                .map_err(|e| e.reason());
            assert_eq!(r, Ok(()), "{alg:?} index {n}");
            accepted += 1;
        }
        let calls = if alg == SigningAlg::Es256 {
            es_v.calls.get()
        } else {
            rs_v.calls.get()
        };
        assert_eq!(calls, COUNT, "signature port calls {alg:?}");
    }
    assert_eq!(accepted, 2 * COUNT);
}
