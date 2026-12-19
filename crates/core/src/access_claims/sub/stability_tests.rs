//! ログインをまたいだ `sub` の安定性の試験（TASK-330 5/8。#475。`CLM-6`・`CLM-7`）。
//!
//! 〔モック〕で、合格しても満たしたことにはならない（ACPT-7）。値（`sub`・鍵・セッション ID）は assert に出さず、件数だけを比べる（SECR-23）。
//! 復旧は `db_contract` の型の上の模擬で、復旧の流れを実行したものではない。本人 ID の不変は `LIFE-57` の行が持つ。
//! 20 × 50 件の割り方は試験の選択で、要件の値ではない。範囲外: ブラウザ E2E（#476）、保存つきの取得（TASK-708・#4478。この試験を保存つきの取得で流し直す）、鍵の共有と再起動（TASK-334）、TASK-331。
//! 置き場と名前は仮称で、人の確認待ち（`LIB-15`）。

use std::collections::HashSet;

use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

use super::format::{SubLengthLimit, check_sub_format};
use super::issuance_tests::{ConstSubMac, CountingSubMac, RingSubMac};
use super::{SubMacPort, SubjectSector, derive_sub};
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::access_claims::jti::new_access_jti;
use crate::db_contract::{
    AuthenticatedSession, CredentialId, NewCredential, NewRecoveryCode, PresentedRecoveryCode,
    PrincipalId, RecoveryCodeId, RecoveryCompletion, RecoveryStart, SessionId,
};
use crate::ports::fixed::FixedRng;

const ISS: &str = "https://issuer.example.test";
const CLIENTS: [&str; 3] = ["client-value-a", "client-value-b", "client-value-c"];
const AUD: [&str; 1] = ["rs-value-a"];
const AMR: [&str; 1] = ["amr-value-q9"];
const LOGINS: usize = 20;
const PER_LOGIN: usize = 50;
/// 試験用の仮の上限。自社 RP の上限ではない（A-2026-10-15-7）。
const TEST_ONLY_LIMIT: usize = 255;

/// 実行時の乱数による 16 進の文字列（source に秘密値を置かない。SECR-23）。
fn random_hex() -> String {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).expect("rng");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn principal() -> PrincipalId {
    // 本人は毎回同じバイト列から作り直す。
    PrincipalId::new(b"principal-value-1".to_vec()).expect("principal")
}

/// 復旧の前後の本人を、型の上で導く模擬。`after` が返した本人をそのまま返すだけで、復旧後の本人が前と同じになることは
/// この関数では検証しない（呼び出し側が渡す値の通りになる。限界は先頭の doc とレコードに記す）。
fn recover(before: &PrincipalId, after: impl Fn() -> PrincipalId) -> PrincipalId {
    let code = PresentedRecoveryCode::new(
        before.clone(),
        RecoveryCodeId::new(b"code-id-old".to_vec()).expect("id"),
        SecretString::new(random_hex()),
    )
    .expect("code");
    // 復旧の開始の入力が組めること（構築の成否）だけを確かめる。値は使わない。
    let _ = RecoveryStart::new(
        code,
        SessionId::new(random_hex()).expect("sid"),
        2_000,
        1_000,
    )
    .expect("start");
    let completion = RecoveryCompletion::new(
        SessionId::new(random_hex()).expect("sid"),
        NewCredential::new(
            after(),
            CredentialId::new(b"cred-new".to_vec()).expect("cred"),
        ),
        vec![
            NewRecoveryCode::new(
                RecoveryCodeId::new(b"code-id-new".to_vec()).expect("id"),
                SecretString::new(random_hex()),
            )
            .expect("new code"),
        ],
        1_500,
    )
    .expect("completion");
    completion.credential().principal().clone()
}

#[derive(Default)]
struct Tally {
    issued: usize,
    violations: usize,
    mismatch: usize,
    per_client: [HashSet<String>; 3],
    /// 復旧の前に導いた値と、復旧の後に導いた値が食い違った件数。
    recovery_mismatch: usize,
}

impl Tally {
    fn pairwise_equal(&self) -> usize {
        let p = &self.per_client;
        p[0].intersection(&p[1]).count()
            + p[0].intersection(&p[2]).count()
            + p[1].intersection(&p[2]).count()
    }

    fn distinct(&self) -> [usize; 3] {
        [
            self.per_client[0].len(),
            self.per_client[1].len(),
            self.per_client[2].len(),
        ]
    }
}

/// `LOGINS` 回のログインを模擬し、ログインごとに `PER_LOGIN` 件をクライアントごとに発行する。
/// ログインごとの値（セッション・`sid`・`auth_time`・認証イベント ID）は毎回変える。
fn run_logins(
    port: &dyn SubMacPort,
    t: &mut Tally,
    principal_of: &dyn Fn() -> PrincipalId,
    reference: &mut [Option<String>; 3],
    after_recovery: bool,
) {
    let limit = SubLengthLimit::new(TEST_ONLY_LIMIT).expect("limit");
    // 復旧の前後で sid・auth_time・認証イベント ID・iat・exp・jti が重ならないよう、ログイン番号と乱数の開始位置をずらす。
    let base = if after_recovery { LOGINS } else { 0 };
    let rng = FixedRng::new(1 + (base * PER_LOGIN * CLIENTS.len()) as u64);
    for n in base..base + LOGINS {
        let session =
            AuthenticatedSession::new(SessionId::new(random_hex()).expect("sid"), principal_of());
        let sid = format!("sid-login-{n}");
        let event = format!("event-login-{n}");
        for (ci, client) in CLIENTS.iter().enumerate() {
            for i in 0..PER_LOGIN {
                let sector = SubjectSector::ClientIdDeemed(client);
                let derived = derive_sub(session.principal(), &sector, port).expect("derive");
                let jti = new_access_jti(&rng).expect("rng");
                let claims = AccessTokenClaims::from_draft(AccessTokenClaimsDraft {
                    iss: Some(ISS),
                    sub: Some(derived.as_str()),
                    aud: Some(&AUD),
                    iat: Some(1_700_000_000 + (n * PER_LOGIN + i) as u64),
                    exp: Some(1_700_001_000 + (n * PER_LOGIN + i) as u64),
                    jti: Some(jti.as_str()),
                    sid: Some(&sid),
                    client_id: Some(client),
                    scope: Some("scope-value-q5"),
                    auth_time: 1_700_000_050 + n as u64,
                    acr: "acr-value-q8",
                    amr: &AMR,
                    auth_event_id: &event,
                })
                .expect("issuance refused");
                t.issued += 1;
                t.violations += usize::from(check_sub_format(Some(claims.sub()), limit).is_err());
                t.mismatch +=
                    usize::from(claims.sub() != derived.as_str() || claims.client_id() != *client);
                t.per_client[ci].insert(claims.sub().to_owned());
                if after_recovery {
                    t.recovery_mismatch +=
                        usize::from(reference[ci].as_deref() != Some(claims.sub()));
                } else if reference[ci].is_none() {
                    reference[ci] = Some(claims.sub().to_owned());
                }
            }
        }
    }
}

#[test]
fn clm6_twenty_logins_yield_one_distinct_sub_per_client() {
    // 前提: 1 つの口 / 操作: 3 クライアント × 20 ログイン × 50 件を発行 / 期待: 違反 0・不一致 0・各クライアントで異なる値 1・クライアント間の一致 0
    let mut t = Tally::default();
    run_logins(
        &RingSubMac::random(),
        &mut t,
        &principal,
        &mut [None, None, None],
        false,
    );
    assert_eq!(t.issued, 3 * LOGINS * PER_LOGIN, "issued total");
    assert_eq!(t.violations, 0, "CLM-4 format violations");
    assert_eq!(t.mismatch, 0, "claim mismatch");
    assert_eq!(t.distinct(), [1, 1, 1], "CLM-6 distinct sub per client");
    assert_eq!(t.pairwise_equal(), 0, "CLM-7 equal sub across clients");
}

#[test]
fn clm6_sub_unchanged_across_code_recovery() {
    // 限界: 復旧後の本人は同じ作り方で渡す模擬のため、「同じ本人から導けば同じ sub」の再確認にとどまり、復旧の流れの検証ではない。
    // 前提: 1 つの口 / 操作: 20 ログインで発行 → 復旧の模擬 → 復旧後の 20 ログインで発行 / 期待: 前後の不一致 0・前後を通して各クライアントで異なる値 1・クライアント間の一致 0
    let port = RingSubMac::random();
    let mut t = Tally::default();
    let mut reference = [None, None, None];
    run_logins(&port, &mut t, &principal, &mut reference, false);
    let recovered = recover(&principal(), principal);
    run_logins(&port, &mut t, &|| recovered.clone(), &mut reference, true);
    assert_eq!(t.issued, 2 * 3 * LOGINS * PER_LOGIN, "issued total");
    assert_eq!(t.recovery_mismatch, 0, "CLM-6 mismatch across recovery");
    assert_eq!(t.distinct(), [1, 1, 1], "CLM-6 distinct sub per client");
    assert_eq!(t.pairwise_equal(), 0, "CLM-7 equal sub across clients");
}

#[test]
fn clm6_counter_detects_per_call_variation() {
    // 前提: 呼び出しごとに値が変わる口 / 操作: 20 ログイン × 50 件を発行 / 期待: 各クライアントで異なる値が 1000 件（安定性の試験が変動を検出できる）
    let mut t = Tally::default();
    run_logins(
        &CountingSubMac::default(),
        &mut t,
        &principal,
        &mut [None, None, None],
        false,
    );
    assert_eq!(t.distinct(), [LOGINS * PER_LOGIN; 3]);
}

#[test]
fn clm6_counter_detects_principal_change_on_recovery() {
    // 前提: 1 つの口 / 操作: 復旧で本人が別の値に変わる模擬 / 期待: 復旧後の全件が不一致・各クライアントで異なる値 2
    let port = RingSubMac::random();
    let mut t = Tally::default();
    let mut reference = [None, None, None];
    run_logins(&port, &mut t, &principal, &mut reference, false);
    let other = || PrincipalId::new(b"principal-value-2".to_vec()).expect("principal");
    let recovered = recover(&principal(), other);
    run_logins(&port, &mut t, &|| recovered.clone(), &mut reference, true);
    assert_eq!(t.recovery_mismatch, 3 * LOGINS * PER_LOGIN);
    assert_eq!(t.distinct(), [2, 2, 2]);
}

#[test]
fn clm7_counter_detects_shared_sub_with_constant_port() {
    // 前提: 入力によらず同じ値を返す口 / 操作: 3 クライアントで発行 / 期待: クライアント間の一致が 3 組（共有を検出できる）
    let mut t = Tally::default();
    run_logins(
        &ConstSubMac,
        &mut t,
        &principal,
        &mut [None, None, None],
        false,
    );
    assert_eq!(t.pairwise_equal(), 3);
}
