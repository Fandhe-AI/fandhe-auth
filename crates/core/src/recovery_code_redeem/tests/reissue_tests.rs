//! 再発行した後の旧い復旧コードと新しいコードを、段 1・段 2 に通す試験（`LIFE-28`）。
//! 保存先は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。表示は件数と本人の番号だけ（`SECR-23`）。

use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::{REJECTED, RedeemModelStore, ReissueMode, redeem, redeem_in, refused, verify};
use crate::ports::fixed::FixedRng;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{AUTH_AT, FRESH, FakeSessions, WINDOW, presented};
use crate::recovery_code_reissue::{RecoveryCodeReissueError, reissue_recovery_codes_with_session};
use crate::session_value::completion_tests::block_on;
use crate::uniform_failure::RecoveryFailureReason;

mod refusal_tests;

fn store_with(reissue: ReissueMode) -> RedeemModelStore {
    RedeemModelStore {
        reissue,
        ..RedeemModelStore::default()
    }
}

/// 本番の入口で本人 `n` の組を発行し直す。1 組は乱数を 16 回使うので、組ごとに初期値を離す。
fn reissue_at(
    store: &RedeemModelStore,
    n: u8,
    set: u64,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<Vec<SecretString>, RecoveryCodeReissueError> {
    let rng = FixedRng::new(u64::from(n) * 32 + set * 16);
    block_on(reissue_recovery_codes_with_session(
        &FakeSessions::ok(n, AUTH_AT),
        store,
        &presented(),
        &rng,
        now_ms,
        window,
    ))
    .map(|issued| issued.into_plaintexts())
}

fn reissue(store: &RedeemModelStore, n: u8, set: u64) -> Vec<SecretString> {
    let codes = reissue_at(store, n, set, FRESH, WINDOW).expect("reissued");
    assert!(codes.len() == 8, "principal {n}");
    codes
}

/// 本人 `n` として各コードを段 1・段 2 に通し、（受理, `CodeRejected` の拒否）の件数を返す。
/// どちらでもない結果は数えないので、和が本数に届かない。
fn tally(store: &RedeemModelStore, n: u8, codes: &[SecretString], set: &str) -> (usize, usize) {
    let (mut accepted, mut rejected) = (0, 0);
    for (i, code) in codes.iter().enumerate() {
        match verify(store, Some(n), code) {
            Ok(verified) => {
                if redeem_in(store, verified, n, &format!("{set}-{n}-{i}"), super::EXPIRY).is_ok() {
                    accepted += 1;
                }
            }
            Err(e) => {
                if Some(e) == refused(RecoveryFailureReason::CodeRejected) {
                    rejected += 1;
                }
            }
        }
    }
    (accepted, rejected)
}

/// 段 1 だけを通る件数。
fn verifiable(store: &RedeemModelStore, n: u8, codes: &[SecretString]) -> usize {
    codes
        .iter()
        .filter(|c| verify(store, Some(n), c).is_ok())
        .count()
}

// LIFE-28: 再発行の前は旧い 8 本が段 1 を通り、後は受理 0 件で、新しい 8 本は全て復旧を開始できる。
#[test]
fn reissue_replaces_the_old_set_with_a_usable_new_set() {
    let store = store_with(ReissueMode::Replace);
    let old = reissue(&store, 1, 0);
    assert!(verifiable(&store, 1, &old) == 8);

    let new = reissue(&store, 1, 1);
    assert!(tally(&store, 1, &old, "old") == (0, 8));
    assert!(store.used() == 0 && store.sessions() == 0);
    assert!(tally(&store, 1, &new, "new") == (8, 0));
    assert!(store.used() == 8 && store.sessions() == 8);
    assert!(store.counts().2 == 0);
}

// AUDB-49: ある本人の再発行は、別の本人の 8 本を変えない。
#[test]
fn reissue_keeps_the_codes_of_another_principal() {
    let store = store_with(ReissueMode::Replace);
    reissue(&store, 1, 0);
    let other = reissue(&store, 2, 0);
    reissue(&store, 1, 1);
    assert!(tally(&store, 2, &other, "other") == (8, 0));
}

// LIFE-24・LIFE-28: 使用済みのコードは、再発行の後も拒否のまま。
#[test]
fn a_used_code_stays_refused_after_reissue() {
    let store = store_with(ReissueMode::Replace);
    let old = reissue(&store, 1, 0);
    assert!(tally(&store, 1, &old[..1], "first") == (1, 0));
    reissue(&store, 1, 1);
    assert!(tally(&store, 1, &old[..1], "again") == (0, 1));
    assert!(store.used() == 1 && store.sessions() == 1);
}

// LIFE-28・LIFE-62: 段 1 を通した後に再発行された旧いコードは、段 2 で拒否する。
#[test]
fn a_code_verified_before_reissue_is_refused_at_the_start() {
    let store = store_with(ReissueMode::Replace);
    let old = reissue(&store, 1, 0);
    let verified = verify(&store, Some(1), &old[0]).expect("verified");
    reissue(&store, 1, 1);
    assert!(redeem(&store, verified, 1) == Err(REJECTED));
    assert!(store.used() == 0 && store.sessions() == 0);
}

// SESS-38・SESS-45: 窓の外の再発行は関門で拒否され、旧い 8 本は使えるまま。窓の内なら旧い 8 本が使えなくなる。
#[test]
fn reissue_needs_a_recent_authentication() {
    let store = store_with(ReissueMode::Replace);
    let old = reissue(&store, 1, 0);

    let got = reissue_at(&store, 1, 1, FRESH + 1, WINDOW).err();
    let want = RecoveryCodeReissueError::Gate(ReauthGateRefusal::ReauthRequired);
    assert!(got == Some(want), "{got:?}");
    assert!(verifiable(&store, 1, &old) == 8);

    reissue(&store, 1, 1);
    assert!(verifiable(&store, 1, &old) == 0);
}

// AUDB-6: 旧い組を残す保存先では、上の集計が旧いコードの受理を報告する。
#[test]
fn the_reissue_tally_reports_a_store_that_keeps_the_old_set() {
    let store = store_with(ReissueMode::KeepOld);
    let old = reissue(&store, 1, 0);
    reissue(&store, 1, 1);
    assert!(tally(&store, 1, &old, "old") == (8, 0));
}
