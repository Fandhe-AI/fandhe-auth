//! ID トークンとアクセストークンの `iss` と検証の設定が、組み立てごとの発行者に追随することの試験（`DPOL-48`・`SIGN-5`。TASK-780）。
//!
//! - 〔モック〕で、`DPOL-48` を満たした・確定にする記録ではない（ACPT-7・CG-2）。
//! - ID のペイロードは試験側の組み立てで、発行側の追随は循環する。本番の組み立てができたら差し替える（TODO(TASK-284)）。
//! - アクセスのペイロードは本番の組み立てだが、発行の呼び出しは試験の生成器で、結線の確認ではない。
//! - 失敗の表示は番号・種別・方式・件数・拒否の理由だけで、トークンとクレームの値を出さない（SECR-23）。

use std::collections::BTreeMap;

use super::claims_stage::ClaimsChecked;
use super::issued_tokens_acceptance_tests::{Ports, Tally, audience};
use super::signature_stage::VerifyKeySet;
use super::signature_stage_tests::key_set_from;
use super::*;
use crate::auth_config::AuthConfig;
use crate::dpop::base64url;
use crate::dpop::json_shape::{decode_string, top_level_members};
use crate::jws_issue::issued_tokens::{IssuedSet, IssuedToken, issue_provider_tokens_for};

/// 1 区画の件数と発行時刻（秒）。要件の値ではない。
const PER_CELL: usize = 2;
const ISSUED_AT: u64 = 1_700_000_000;

/// 検証側の試験で見る種別。
const KINDS: [TokenKind; 2] = [TokenKind::Id, TokenKind::Access];

/// `iss` の後ろに付くクレーム名の部分。
const EVENT_ID_PATH: &str = "/claims/auth_event_id";

/// 組み立てに渡す発行者。3 つ目は正規化すると変わる表記。
const ISSUERS: [&str; 3] = [
    "https://one.example.test",
    "https://two.example.test:8443/tenant",
    "https://Three.Example.test:443/Tenant%2fa",
];

fn assemblies() -> [Issuer; 3] {
    ISSUERS.map(|value| {
        let config = AuthConfig::new().with_provider_issuer(value);
        Issuer::from_config(&config).expect("issuer")
    })
}

/// `expected_iss` の発行者を `from_issuer` で渡した設定で、発行した種別として全段の検証に通す。
fn verify_token<'t>(
    set: &IssuedSet,
    of: &'t IssuedToken,
    expected_iss: &Issuer,
    keys: &VerifyKeySet,
    ports: &Ports,
) -> Result<ClaimsChecked<'t>, VerifyRejection> {
    let aud = audience(set, of.kind);
    let config = VerifierConfig::new(
        VerifyIssuer::from_issuer(expected_iss),
        VerifyAudience::new(aud).expect("aud"),
        of.kind,
        of.alg,
    );
    let checked =
        config
            .allowlist()
            .verify_compact(of.token.expose(), keys, &ports.verify_ports())?;
    let now_ms = i64::try_from(set.issued_at * 1000).expect("time");
    config.check_claims(checked, now_ms)
}

fn tokens_of(set: &IssuedSet, kind: TokenKind) -> impl Iterator<Item = &IssuedToken> {
    set.tokens.iter().filter(move |t| t.kind == kind)
}

/// 表示用の固定のラベル。
fn label(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Access => "access",
        TokenKind::Id => "id",
        TokenKind::Logout => "logout",
    }
}

/// 復号したペイロードの文字列。
fn payload_text(checked: &ClaimsChecked<'_>) -> Option<String> {
    let bytes = base64url::decode(checked.payload_part().as_bytes())?;
    String::from_utf8(bytes).ok()
}

/// 最上位の `iss` を復号した値。
fn payload_iss(checked: &ClaimsChecked<'_>) -> Option<String> {
    let text = payload_text(checked)?;
    let members = top_level_members(&text)?;
    let iss = members.iter().find(|m| m.key == "iss")?;
    decode_string(iss.raw).map(|v| v.to_string())
}

#[test]
fn dpol48_id_token_iss_follows_each_assembly() {
    let issuers = assemblies();
    for (step, i) in [0, 1, 2, 0].into_iter().enumerate() {
        let set = issue_provider_tokens_for(&issuers[i], PER_CELL, ISSUED_AT);
        let keys = key_set_from(&set.jwks);
        let ports = Ports::new();
        let mut checked_count = 0;
        for t in tokens_of(&set, TokenKind::Id) {
            let alg = t.alg.header_name();
            let checked = verify_token(&set, t, &issuers[i], &keys, &ports)
                .unwrap_or_else(|e| panic!("step {step} {alg}: {}", e.reason()));
            // 期待値は試験のリテラル（`set.iss` とは比べない）。
            let follows = payload_iss(&checked).as_deref() == Some(ISSUERS[i]);
            assert!(follows, "step {step} {alg}: iss");
            checked_count += 1;
        }
        assert_eq!(
            checked_count,
            SigningAlg::ALL.len() * PER_CELL,
            "step {step}"
        );
    }
}

#[test]
fn dpol48_access_token_iss_follows_each_assembly() {
    let issuers = assemblies();
    for (step, i) in [0, 1, 2, 0].into_iter().enumerate() {
        let set = issue_provider_tokens_for(&issuers[i], PER_CELL, ISSUED_AT);
        let keys = key_set_from(&set.jwks);
        let ports = Ports::new();
        let mut checked_count = 0;
        for t in tokens_of(&set, TokenKind::Access) {
            let alg = t.alg.header_name();
            let checked = verify_token(&set, t, &issuers[i], &keys, &ports)
                .unwrap_or_else(|e| panic!("step {step} {alg}: {}", e.reason()));
            let follows = payload_iss(&checked).as_deref() == Some(ISSUERS[i]);
            assert!(follows, "step {step} {alg}: iss");
            // `iss` から導くクレーム名（`CLM-17`）も、同じ発行者の 1 つだけ。
            let text = payload_text(&checked).expect("payload");
            let members = top_level_members(&text).expect("members");
            let names: Vec<&str> = members
                .iter()
                .map(|m| m.key.as_str())
                .filter(|k| k.ends_with(EVENT_ID_PATH))
                .collect();
            let expected = format!("{}{EVENT_ID_PATH}", ISSUERS[i]);
            assert!(
                names == [expected.as_str()],
                "step {step} {alg}: event id name"
            );
            checked_count += 1;
        }
        assert_eq!(
            checked_count,
            SigningAlg::ALL.len() * PER_CELL,
            "step {step}"
        );
    }
}

#[test]
fn dpol48_verifier_accepts_only_its_own_assembly_issuer() {
    let issuers = assemblies();
    let total = SigningAlg::ALL.len() * PER_CELL;
    for (i, issuer) in issuers.iter().enumerate() {
        let set = issue_provider_tokens_for(issuer, PER_CELL, ISSUED_AT);
        // 鍵は発行した側のものに固定し、変えるのは検証の設定の発行者だけにする。
        let keys = key_set_from(&set.jwks);
        let ports = Ports::new();
        for (j, expected) in issuers.iter().enumerate() {
            for kind in KINDS {
                let mut tally = Tally::default();
                for t in tokens_of(&set, kind) {
                    tally.add(verify_token(&set, t, expected, &keys, &ports));
                }
                let (accepted, rejected) = if i == j {
                    (total, BTreeMap::new())
                } else {
                    (0, BTreeMap::from([("iss_mismatch", total)]))
                };
                let k = label(kind);
                assert_eq!(tally.accepted, accepted, "{k} issued {i} verified {j}");
                assert!(
                    tally.rejected == rejected,
                    "{k} issued {i} verified {j}: {:?}",
                    tally.rejected
                );
            }
        }
    }
}

/// 近い発行者（前方一致・ポート・パス・表記だけの違い）を同じとみなさない。
#[test]
fn sign5_near_issuers_are_rejected_as_iss_mismatch() {
    const CASES: [(&str, &[&str]); 2] = [
        (
            "https://two.example.test:8443/tenant",
            &[
                "https://two.example.test:8443",
                "https://two.example.test:8443/tenan",
                "https://two.example.test:8443/tenant/a",
                "https://two.example.test:8443/other",
                "https://two.example.test:8443/Tenant",
                "https://two.example.test:8444/tenant",
                "https://two.example.test/tenant",
                "https://TWO.example.test:8443/tenant",
            ],
        ),
        (
            "https://Three.Example.test:443/Tenant%2fa",
            &[
                "https://three.example.test:443/Tenant%2fa",
                "https://Three.Example.test/Tenant%2fa",
                "https://Three.Example.test:443/Tenant%2Fa",
                "https://Three.Example.test:443/Tenant/a",
            ],
        ),
    ];
    for (c, (issued, near)) in CASES.into_iter().enumerate() {
        let issuer = Issuer::parse(issued).expect("issuer");
        let set = issue_provider_tokens_for(&issuer, 1, ISSUED_AT);
        let keys = key_set_from(&set.jwks);
        let ports = Ports::new();
        for kind in KINDS {
            let k = label(kind);
            let mut count = 0;
            for t in tokens_of(&set, kind) {
                // 対照: 発行した側の発行者なら通る。
                let own = verify_token(&set, t, &issuer, &keys, &ports);
                assert!(own.is_ok(), "case {c} {k}: control");
                for (n, value) in near.iter().enumerate() {
                    let expected = Issuer::parse(value).expect("issuer");
                    let reason = verify_token(&set, t, &expected, &keys, &ports)
                        .err()
                        .map(|e| e.reason());
                    assert_eq!(reason, Some("iss_mismatch"), "case {c} {k} near {n}");
                }
                count += 1;
            }
            assert_eq!(count, SigningAlg::ALL.len(), "case {c} {k}: count");
        }
    }
}
