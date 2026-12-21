//! 検証部の間の一致（TASK-353 の 8/8・SIGN-5・SIGN-17）の core 側。種別 3 × 方式 2 × 13 件の判定を、
//! client と同一の対照表（`cross_verifier_cases.txt`）と突き合わせる。表の同一性は `tests/cross_verifier_table_sync.rs`。
//! ES256 は試験専用 `ring` の実署名、RS256 は合成の署名と既知の組の口〔モック〕。合格しても SIGN-17 を確定にしない（ACPT-7）。
//! 失敗の表示は区分名だけで、トークン・クレームの値を出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{
    AltSyntheticRs256, RingEs256, SyntheticRs256, kid, test_jwks,
};
use crate::jws_issue::{IssueKey, issue_compact};
use crate::rs256_sign::{Rs256SignPort, accept_rs256_key};

const TABLE: &str = include_str!("cross_verifier_cases.txt");
const ISS: &str = "https://issuer.example";
const AUD: &str = "svc-a";
const NOW_S: i64 = 1_700_000_000;

fn table() -> Vec<(&'static str, &'static str)> {
    TABLE
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_once(' ').expect("case line"))
        .collect()
}

/// client が種別ごとに必須とするクレームを全て持つペイロード（偽の差を出さないため）。
fn payload(kind: TokenKind, iss: &str, aud: &str, exp: i64) -> String {
    let common = format!(
        "\"iss\":\"{iss}\",\"aud\":\"{aud}\",\"exp\":{exp},\"iat\":{}",
        NOW_S - 10
    );
    match kind {
        TokenKind::Id => format!("{{{common},\"sub\":\"x\",\"sid\":\"x\"}}"),
        TokenKind::Access => format!(
            "{{{common},\"sub\":\"x\",\"jti\":\"x\",\"client_id\":\"x\",\"scope\":\"x\",\"sid\":\"x\"}}"
        ),
        TokenKind::Logout => format!(
            "{{{common},\"jti\":\"x\",\"sid\":\"x\",\"events\":{{\"http://schemas.openid.net/event/backchannel-logout\":{{}}}}}}"
        ),
    }
}

fn parts(token: &str) -> (String, String, String) {
    let mut it = token.split('.');
    let mut next = || it.next().unwrap().to_owned();
    (next(), next(), next())
}

fn other_alg(a: SigningAlg) -> SigningAlg {
    *SigningAlg::ALL.iter().find(|x| **x != a).unwrap()
}

fn header_json(alg: &str, kid_s: &str, kind: TokenKind) -> String {
    format!(
        "{{\"alg\":\"{alg}\",\"kid\":\"{kid_s}\",\"typ\":\"{}\"}}",
        kind.typ()
    )
}

struct Env {
    es: RingEs256,
    es_other: RingEs256,
    rs: SyntheticRs256,
    es_kid: crate::db_contract::SigningKeyId,
    rs_kid: crate::db_contract::SigningKeyId,
}

impl Env {
    fn issue(&self, kind: TokenKind, alg: SigningAlg, payload: &str) -> String {
        let rs_key = accept_rs256_key(&self.rs).expect("modulus");
        let key = match alg {
            SigningAlg::Es256 => IssueKey::Es256 {
                kid: &self.es_kid,
                port: &self.es,
            },
            SigningAlg::Rs256 => IssueKey::Rs256 {
                kid: &self.rs_kid,
                key: &rs_key,
            },
        };
        issue_compact(kind, &key, payload.as_bytes())
            .expect("issue")
            .expose()
            .to_owned()
    }

    fn kid_of(&self, alg: SigningAlg) -> &str {
        match alg {
            SigningAlg::Es256 => self.es_kid.as_str(),
            SigningAlg::Rs256 => self.rs_kid.as_str(),
        }
    }
}

/// 1 件分の入力。判定は `now_ms` ごとに行う。
struct Input {
    token: String,
    drop_kid: bool,
    now_ms: Vec<i64>,
}

fn build(env: &Env, kind: TokenKind, alg: SigningAlg, case: &str) -> Input {
    let other = other_alg(alg);
    let ok = |exp: i64| payload(kind, ISS, AUD, exp);
    let valid = || env.issue(kind, alg, &ok(NOW_S + 10));
    let now = vec![NOW_S * 1000];
    let mut drop_kid = false;
    let mut now_ms = now;
    let token = match case {
        "valid" => valid(),
        "alg_none" | "alg_hs256" | "alg_rewritten" => {
            let (_, p, s) = parts(&valid());
            let a = match case {
                "alg_none" => "none",
                "alg_hs256" => "HS256",
                _ => other.header_name(),
            };
            let sig = if case == "alg_none" { String::new() } else { s };
            let h = base64url::encode(header_json(a, env.kid_of(alg), kind).as_bytes());
            format!("{h}.{p}.{sig}")
        }
        "alg_outside_allowlist" => env.issue(kind, other, &payload(kind, ISS, AUD, NOW_S + 10)),
        "key_alg_mismatch" => {
            let (_, p, s) = parts(&valid());
            let h = base64url::encode(
                header_json(alg.header_name(), env.kid_of(other), kind).as_bytes(),
            );
            format!("{h}.{p}.{s}")
        }
        "unknown_kid" => {
            drop_kid = true;
            valid()
        }
        "foreign_signature" => {
            let (h, p, _) = parts(&valid());
            let input = format!("{h}.{p}");
            let sig = match alg {
                SigningAlg::Es256 => env.es_other.sign_es256(input.as_bytes()).unwrap().to_vec(),
                SigningAlg::Rs256 => AltSyntheticRs256.sign_rs256(b"").unwrap(),
            };
            format!("{input}.{}", base64url::encode(&sig))
        }
        "iss_mismatch" => env.issue(
            kind,
            alg,
            &payload(kind, "https://other.example", AUD, NOW_S + 10),
        ),
        "aud_mismatch" => env.issue(kind, alg, &payload(kind, ISS, "other", NOW_S + 10)),
        "expired_past" => env.issue(kind, alg, &ok(NOW_S - 1)),
        // exp == now は同じ秒の両端のミリ秒で、どちらも拒否（SIGN-17）。
        "exp_equal_now" => {
            now_ms = vec![NOW_S * 1000, NOW_S * 1000 + 999];
            env.issue(kind, alg, &ok(NOW_S))
        }
        "exp_one_second_ahead" => {
            now_ms = vec![(NOW_S - 1) * 1000 + 999];
            env.issue(kind, alg, &ok(NOW_S))
        }
        other => panic!("unknown case id {other}"),
    };
    Input {
        token,
        drop_kid,
        now_ms,
    }
}

#[test]
fn core_matches_cross_verifier_table_for_every_pair() {
    let rows = table();
    assert_eq!(rows.len(), 13);
    let env = Env {
        es: RingEs256::new(),
        es_other: RingEs256::new(),
        rs: SyntheticRs256::new(),
        es_kid: kid("es-test-key.1"),
        rs_kid: kid("rs-test-key.1"),
    };
    let jwks = test_jwks(&env.es, &env.es_kid, &env.rs_kid);
    let without = |alg: SigningAlg| key_set_from(&jwks.without(env.kid_of(alg)));

    let mut inputs = Vec::new();
    for kind in TokenKind::ALL {
        for alg in SigningAlg::ALL {
            for (case, want) in &rows {
                inputs.push((kind, alg, *case, *want, build(&env, kind, alg, case)));
            }
        }
    }
    // RS256 の既知の組: SyntheticRs256 で発行した未改ざんの署名だけ。
    // 改ざん・別方式・外来の署名のケースは含めない。
    const ISSUED: [&str; 7] = [
        "valid",
        "unknown_kid",
        "iss_mismatch",
        "aud_mismatch",
        "expired_past",
        "exp_equal_now",
        "exp_one_second_ahead",
    ];
    let known: Vec<_> = inputs
        .iter()
        .filter(|(_, a, c, _, _)| *a == SigningAlg::Rs256 && ISSUED.contains(c))
        .map(|(_, _, _, _, i)| {
            let (h, p, s) = parts(&i.token);
            (
                SyntheticRs256::modulus(),
                format!("{h}.{p}").into_bytes(),
                base64url::decode(s.as_bytes()).unwrap_or_default(),
            )
        })
        .collect();
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };

    let mut pairs = 0;
    let mut differing = Vec::new();
    for (kind, alg, case, want, input) in &inputs {
        let cfg = VerifierConfig::new(
            VerifyIssuer::new(ISS).unwrap(),
            VerifyAudience::new(AUD).unwrap(),
            *kind,
            *alg,
        );
        let keys = if input.drop_kid {
            without(*alg)
        } else {
            key_set_from(&jwks)
        };
        let mut verdicts = Vec::new();
        for now in &input.now_ms {
            let r = cfg
                .allowlist()
                .verify_compact(&input.token, &keys, &ports)
                .and_then(|c| cfg.check_claims(c, *now));
            verdicts.push(match r {
                Ok(_) => "accept",
                Err(e) => e.reason(),
            });
        }
        pairs += 1;
        if verdicts.iter().any(|v| v != want) {
            differing.push(format!("{kind:?} {alg:?} {case}"));
        }
    }
    assert_eq!(pairs, 78);
    assert!(differing.is_empty(), "differing pairs: {differing:?}");
}
