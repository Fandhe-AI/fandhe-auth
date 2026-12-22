//! 最悪の形の N_max 件の組を載せた Logout Token の受理の試験（TASK-355 の 5/6。`SIGN-16` の関連・`RVPG-16`・`OCL-41`）。〔モック〕
//! 本体の検証部は長さの上限を置かない。隠れた上限が入ったときの回帰を RS256・ES256 の両方で防ぐ。RS256 の署名は合成の値。
//! 通っても確定にしない（ACPT-7）。人のレビュー（`TASK-83`）の代わりにならない。失敗の表示にトークン・鍵を出さない（SECR-23）。

use super::non_utf8_encoding_tests::{NOW_MS, NOW_S};
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, Triple, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};
use fandhe_auth_secret::SecretString;

/// 組の件数の上限 N_max（`TASK-42`・`OCL-41`）。
const N_MAX: usize = 217;
/// PoC-5 の検証部の既定の長さの上限（対照用。要件の値ではない）。
const POC5_DEFAULT_LIMIT: usize = 8192;
/// 発行者のホスト名の長さ。
const HOST_LEN: usize = 253;
/// RS256 の最悪の形のトークンの長さ。client の試験の同名の値と揃える。
pub(super) const WORST_LOGOUT_LEN_RS256: usize = 65_393;

const BC_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// 253 文字のホスト名（ラベルは 63 文字以下。予約の TLD `.test` で終える）。
fn host() -> String {
    let label = "a".repeat(63);
    let h = format!("{label}.{label}.{label}.{}.test", "b".repeat(56));
    assert_eq!(h.len(), HOST_LEN);
    h
}

/// 64 文字の VSCHAR を全て `"` と `\` にした値の JSON 表記（128 バイト）。件番号ごとに並びを変える。
fn escaped64(n: usize) -> String {
    (0..64)
        .map(|i| {
            if (n >> (i % 8)) & 1 == 1 {
                "\\\""
            } else {
                "\\\\"
            }
        })
        .collect()
}

/// `escaped64` の復号後の値（64 文字）。
fn unescaped64(n: usize) -> String {
    (0..64)
        .map(|i| if (n >> (i % 8)) & 1 == 1 { '"' } else { '\\' })
        .collect()
}

fn word(prefix: char, n: usize) -> String {
    format!("{prefix}{n:063}")
}

fn kid_long(tag: &str) -> String {
    format!("{tag}-{}", "k".repeat(40))
}

struct Built {
    token: SecretString,
    known: Vec<Triple>,
}

fn iss() -> String {
    format!("https://{}", host())
}

fn payload(n: usize) -> String {
    let iss = iss();
    let pairs: Vec<String> = (0..n)
        .map(|i| {
            format!(
                "{{\"client_id\":\"{}\",\"sid\":\"{}\"}}",
                escaped64(i),
                word('s', i)
            )
        })
        .collect();
    format!(
        "{{\"iss\":\"{iss}\",\"aud\":\"{aud}\",\"sub\":\"{sub}\",\"jti\":\"{jti}\",\"iat\":{iat},\"exp\":{exp},\"events\":{{\"{BC_EVENT}\":{{}},\"{iss}/event/{tail}\":{{}}}},\"{iss}/claims/{tail}\":[{pairs}]}}",
        aud = escaped64(N_MAX + 1),
        sub = word('u', 0),
        jti = word('j', 0),
        iat = NOW_S,
        exp = NOW_S + 600,
        tail = "t".repeat(32),
        pairs = pairs.join(","),
    )
}

fn build(es: &RingEs256, alg: SigningAlg, n: usize) -> Built {
    let kid_value = match alg {
        SigningAlg::Es256 => kid_long("es"),
        SigningAlg::Rs256 => kid_long("rs"),
    };
    let header = format!(
        "{{\"alg\":\"{}\",\"typ\":\"{}\",\"kid\":\"{kid_value}\"}}",
        alg.header_name(),
        TokenKind::Logout.typ()
    );
    let input = format!(
        "{}.{}",
        base64url::encode(header.as_bytes()),
        base64url::encode(payload(n).as_bytes())
    );
    let (sig, known) = match alg {
        SigningAlg::Es256 => (es.sign_es256(input.as_bytes()).unwrap().to_vec(), vec![]),
        SigningAlg::Rs256 => {
            let sig = vec![0x5a; SyntheticRs256::modulus().len()];
            (
                sig.clone(),
                vec![(SyntheticRs256::modulus(), input.clone().into_bytes(), sig)],
            )
        }
    };
    Built {
        token: SecretString::new(format!("{input}.{}", base64url::encode(&sig))),
        known,
    }
}

/// 署名の段からクレームの段まで通す。戻りは (結果, トークンの長さ, 署名の口の呼び出し回数)。
fn run(alg: SigningAlg, n: usize) -> (Result<(), VerifyRejection>, usize, usize) {
    let es = RingEs256::new();
    let jwks = test_jwks(&es, &kid(&kid_long("es")), &kid(&kid_long("rs")));
    let keys = key_set_from(&jwks);
    let built = build(&es, alg, n);
    let cfg = VerifierConfig::new(
        VerifyIssuer::new(iss()).unwrap(),
        VerifyAudience::new(unescaped64(N_MAX + 1)).unwrap(),
        TokenKind::Logout,
        alg,
    );
    let (esv, rsv) = (RingEs256Verify::new(), ExactRs256Verify::new(built.known));
    let ports = VerifyPorts {
        es256: &esv,
        rs256: &rsv,
    };
    let res = cfg
        .allowlist()
        .verify_compact(built.token.expose(), &keys, &ports)
        .and_then(|c| cfg.check_claims(c, NOW_MS))
        .map(|_| ());
    (
        res,
        built.token.expose().len(),
        esv.calls.get() + rsv.calls.get(),
    )
}

#[test]
fn n_max_worst_case_logout_token_is_accepted_rs256_and_es256() {
    for alg in SigningAlg::ALL {
        let (res, len, calls) = run(alg, N_MAX);
        assert_eq!(res, Ok(()), "alg={alg:?} len={len}");
        assert_eq!(calls, 1, "alg={alg:?}");
        assert!(len > POC5_DEFAULT_LIMIT, "alg={alg:?} len={len}");
        if alg == SigningAlg::Rs256 {
            assert_eq!(len, WORST_LOGOUT_LEN_RS256);
        }
    }
}

#[test]
fn logout_token_lengths_grow_with_pairs_and_all_are_accepted() {
    let (mut cases, mut accepted) = (0usize, 0usize);
    for alg in SigningAlg::ALL {
        let mut prev = 0usize;
        for n in [0, 1, 2, 10, 100, N_MAX - 1, N_MAX] {
            let (res, len, _) = run(alg, n);
            cases += 1;
            accepted += usize::from(res.is_ok());
            assert_eq!(res, Ok(()), "alg={alg:?} n={n} len={len}");
            assert!(len > prev, "alg={alg:?} n={n}");
            prev = len;
        }
    }
    assert_eq!(accepted, cases);
}
