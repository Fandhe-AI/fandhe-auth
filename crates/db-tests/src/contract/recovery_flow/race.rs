//! 復旧の開始・完了の同時実行（TASK-621 6/6。AUDB-54）。
//!
//! 同じ復旧セッション、および同じ本人の別の復旧セッションから完了を同時に出しても成功はちょうど 1 件。
//! 同じコードでの同時の開始も、本人ごとに成功はちょうど 1 件（LIFE-24・AUDB-12）。
//! 競争者と本人の数は試験の値で要件の値ではない（AUDB-23）。
//! 実際の割り込みは複数接続の実装でだけ起きる。ランタイムを持たない join は future を同時に poll するだけ。
//! 参照実装・偽の実装の合格は、組込み先の合格にも `AUDB-54` の確定にも数えない（ACPT-7）。

use super::start::started_state;
use super::{
    EXPIRES, NEW_CODES, NOW, RecoveryFlowFixture, RecoveryFlowReadBack, RecoveryFlowSeed, observe,
    pair_state, prepare, runtime_hex,
};
use crate::contract::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{RecoveryFlowStore, SessionId, StoreError};
use std::future::Future;
use std::pin::Pin;

const CASE_RACE_SAME: u8 = 0xC8;
const CASE_RACE_TWO: u8 = 0xC9;
const CASE_RACE_START: u8 = 0xCA;
/// 同時の完了の競争者の数（接続プールの待ちで飢えない範囲。試験の値）。
const RACERS: u8 = 8;
/// 同じコードで同時に出す開始の本数と、繰り返す本人の数（試験の値）。
const START_RACERS: u8 = 64;
const START_PRINCIPALS: usize = 10;
const RACE_AT: i64 = NOW + 10;

type Run<'a> = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;

/// 同時実行のケース表。
pub fn race_cases<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>() -> Vec<Case<S>>
{
    vec![
        Case {
            id: "AUDB-54/race-complete-same-session",
            run: race_complete_same::<S>,
        },
        Case {
            id: "AUDB-54/race-complete-two-sessions",
            run: race_complete_two::<S>,
        },
        Case {
            id: "AUDB-54/race-start-same-code",
            run: race_start_same_code::<S>,
        },
    ]
}

/// 成功がちょうど 1 件で、負けは全て `Rejected`（成否不明・再試行可を成功と数えない）。
fn only_one_won(results: &[Result<(), StoreError>]) -> Vec<&'static str> {
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let other = results
        .iter()
        .filter(|r| matches!(r, Err(e) if !matches!(e, StoreError::Rejected(_))))
        .count();
    let mut bad = Vec::new();
    if ok != 1 {
        bad.push("success_count");
    }
    if other != 0 {
        bad.push("non_rejection_loser");
    }
    bad
}

fn race_complete_same<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let fx = RecoveryFlowFixture::new(CASE_RACE_SAME, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let s = fx.recovery_session().ok_or("session")?;
        let (_, before) = prepare(store, &fx, &s, "race-same").await?;
        let mut futs: Vec<Run<'_>> = Vec::new();
        for k in 0..RACERS {
            let c = fx.completion_n(&s, RACE_AT, k).ok_or("completion")?;
            futs.push(Box::pin(store.complete_recovery(c)));
        }
        let results = join_all(futs).await;
        let after = observe(store, &principal, "race-same").await?;
        let mut bad = only_one_won(&results);
        bad.extend(completed_state(&before, &after));
        finish("race-same", bad)
    })
}

fn race_complete_two<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let fx = RecoveryFlowFixture::new(CASE_RACE_TWO, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let s1 = fx.recovery_session().ok_or("session")?;
        let (_, _) = prepare(store, &fx, &s1, "race-two").await?;
        let s2 = fx.recovery_session_n(0xA2).ok_or("session")?;
        store
            .start_recovery(fx.start_with(1, &s2, EXPIRES, NOW).ok_or("start")?)
            .await
            .map_err(|_| "race-two: second start failed".to_owned())?;
        let before = observe(store, &principal, "race-two").await?;
        let mut futs: Vec<Run<'_>> = Vec::new();
        for k in 0..RACERS {
            let s = if k % 2 == 0 { &s1 } else { &s2 };
            let c = fx.completion_n(s, RACE_AT, k).ok_or("completion")?;
            futs.push(Box::pin(store.complete_recovery(c)));
        }
        let results = join_all(futs).await;
        let after = observe(store, &principal, "race-two").await?;
        let mut bad = only_one_won(&results);
        bad.extend(completed_state(&before, &after));
        finish("race-two", bad)
    })
}

/// 完了の事後: 有効な passkey は新しい 1 件、旧いものは失効、通知は印と対、復旧セッションと他セッションは無い。
fn completed_state(
    before: &super::RecoveryObservation,
    after: &super::RecoveryObservation,
) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if after.valid_credentials != 1 {
        bad.push("valid_credentials");
    }
    if after.credential_rows != before.credential_rows + 1 {
        bad.push("credential_rows");
    }
    if after.unused_codes != NEW_CODES {
        bad.push("unused_codes");
    }
    if after.active_recovery_sessions != 0 {
        bad.push("active_recovery_sessions");
    }
    if after.active_other_sessions != 0 {
        bad.push("active_other_sessions");
    }
    bad.extend(pair_state(before, after));
    bad
}

fn race_start_same_code<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        // 記録の件数は表全体の数なので、本人は 1 人ずつ順に回す。
        for p in 0..START_PRINCIPALS {
            let label = format!("race-start principal {p}");
            let fx = RecoveryFlowFixture::new(CASE_RACE_START, 0, p);
            let principal = fx.principal().ok_or("principal")?;
            store
                .seed_recovery_flow(fx.plan().ok_or("plan")?)
                .await
                .map_err(|_| format!("{label}: seed failed"))?;
            let before = observe(store, &principal, &label).await?;
            let mut futs: Vec<Run<'_>> = Vec::new();
            for k in 0..START_RACERS {
                let s = SessionId::new(runtime_hex(CASE_RACE_START, p, k)).ok_or("session")?;
                let st = fx.start_with(0, &s, EXPIRES, NOW).ok_or("start")?;
                futs.push(Box::pin(store.start_recovery(st)));
            }
            let results = join_all(futs).await;
            let after = observe(store, &principal, &label).await?;
            let mut bad = only_one_won(&results);
            bad.extend(started_state(&before, &after));
            finish(&label, bad)?;

            let s =
                SessionId::new(runtime_hex(CASE_RACE_START, p, START_RACERS)).ok_or("session")?;
            let again = store
                .start_recovery(fx.start_with(0, &s, EXPIRES, NOW).ok_or("start")?)
                .await;
            if !matches!(again, Err(StoreError::Rejected(_))) {
                return Err(format!("{label}: used code not rejected"));
            }
            if observe(store, &principal, &label).await? != after {
                return Err(format!("{label}: state_changed after reuse"));
            }
        }
        Ok(())
    })
}

fn finish(label: &str, bad: Vec<&str>) -> Result<(), String> {
    if bad.is_empty() {
        Ok(())
    } else {
        Err(format!("{label}: unexpected state: {}", bad.join(",")))
    }
}
