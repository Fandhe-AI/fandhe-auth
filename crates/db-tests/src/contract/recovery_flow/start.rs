//! 復旧を始める操作（コードの消費と復旧セッションの発行）の失敗の注入（TASK-621 6/6。AUDB-54・D-2026-12-12-14）。
//!
//! 名前は仮称で人の確認待ち。参照実装・偽の実装の合格は、組込み先の合格にも `AUDB-54` の確定にも数えない（ACPT-7）。

use super::{
    ATTEMPTS, RecoveryFlowFixture, RecoveryFlowReadBack, RecoveryFlowSeed, RecoveryObservation,
    observe, runtime_hex,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    Recorded, RecoveryFlowStore, RecoveryStart, SessionId, StoreError,
};
use std::future::Future;

const CASE_START_INJECT: u8 = 0xC6;
const CASE_START_CONTROL: u8 = 0xC7;

/// 開始で失敗を注入する位置（仮称）。`non_exhaustive` にしない（完了側と同じ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartInjection {
    /// コードの消費の後。
    AfterConsume,
    /// 復旧セッションの発行の後。
    AfterIssueSession,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

const START_POINTS: [(StartInjection, u8); 3] = [
    (StartInjection::AfterConsume, 0),
    (StartInjection::AfterIssueSession, 1),
    (StartInjection::BeforeCommit, 2),
];

/// 試験専用の注入つきの開始（仮称）。契約の `start_recovery` と同じ文の並びを同じトランザクションで流し、
/// `at` の位置で失敗させて commit しない。既定の実装は置かない（HOST-23）。
pub trait RecoveryFlowInterruptedStart: Send + Sync {
    /// `at` で失敗させる開始。成功も拒否も返さず、全てを無かったことにする。
    fn start_recovery_interrupted(
        &self,
        start: Recorded<RecoveryStart>,
        at: StartInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 開始の契約のケース表。[0] 注入なしの対照、[1] 各点の失敗の注入。
pub fn start_cases<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedStart + RecoveryFlowReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-54/start-control",
            run: start_control::<S>,
        },
        Case {
            id: "AUDB-54/start-injection",
            run: start_injection::<S>,
        },
    ]
}

fn session(fx: &RecoveryFlowFixture) -> Option<SessionId> {
    SessionId::new(runtime_hex(fx.case, fx.attempt, 0xA1))
}

/// 開始の成功の事後条件（使用済み +1・未使用 -1・復旧セッション +1・変更の記録が増える）の違反を項目名で返す。
/// 記録の件数は固定しない（種別は今あるものだけを使う。`D-2026-12-31-3` の (3)(y)。HOST-11）。
pub(super) fn started_state(
    before: &RecoveryObservation,
    after: &RecoveryObservation,
) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if after.consumed_codes != before.consumed_codes + 1 {
        bad.push("consumed_codes");
    }
    if after.unused_codes + 1 != before.unused_codes {
        bad.push("unused_codes");
    }
    if after.active_recovery_sessions != before.active_recovery_sessions + 1 {
        bad.push("active_recovery_sessions");
    }
    if after.records <= before.records {
        bad.push("records");
    }
    bad
}

fn start_control<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedStart + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let fx = RecoveryFlowFixture::new(CASE_START_CONTROL, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let s = session(&fx).ok_or("session")?;
        store
            .seed_recovery_flow(fx.plan().ok_or("plan")?)
            .await
            .map_err(|_| "start-control: seed failed".to_owned())?;
        let before = observe(store, &principal, "start-control").await?;
        store
            .start_recovery(fx.start(&s).ok_or("start")?)
            .await
            .map_err(|_| "start-control: start failed".to_owned())?;
        let after = observe(store, &principal, "start-control").await?;
        let bad = started_state(&before, &after);
        if bad.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "start-control: unexpected state: {}",
                bad.join(",")
            ))
        }
    })
}

/// 点ごとに `ATTEMPTS` 回、注入つきの開始が成功も拒否も返さず、事後が事前と完全に等しいこと。
/// 「コードだけ消費」「セッションだけ発行」は項目名を付けて独立に確かめ、出し直した開始が成功することも見る。
fn start_injection<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedStart + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, sub) in START_POINTS {
            for attempt in 0..ATTEMPTS {
                let label = format!("start {at:?} attempt {attempt}");
                let fx = RecoveryFlowFixture::new(CASE_START_INJECT, sub, attempt);
                let principal = fx.principal().ok_or("principal")?;
                let s = session(&fx).ok_or("session")?;
                store
                    .seed_recovery_flow(fx.plan().ok_or("plan")?)
                    .await
                    .map_err(|_| format!("{label}: seed failed"))?;
                let before = observe(store, &principal, &label).await?;

                let r = store
                    .start_recovery_interrupted(fx.start(&s).ok_or("start")?, at)
                    .await;
                if r.is_ok() || matches!(r, Err(StoreError::Rejected(_))) {
                    return Err(format!("{label}: injection not effective"));
                }
                let after = observe(store, &principal, &label).await?;
                let mut bad: Vec<&str> = Vec::new();
                if after.consumed_codes > before.consumed_codes
                    && after.active_recovery_sessions == before.active_recovery_sessions
                {
                    bad.push("code_consumed_without_session");
                }
                if after.active_recovery_sessions > before.active_recovery_sessions
                    && after.consumed_codes == before.consumed_codes
                {
                    bad.push("session_without_code_consumed");
                }
                if after != before {
                    bad.push("state_changed");
                }
                if !bad.is_empty() {
                    return Err(format!("{label}: not rolled back: {}", bad.join(",")));
                }

                store
                    .start_recovery(fx.start(&s).ok_or("start")?)
                    .await
                    .map_err(|_| format!("{label}: restart failed"))?;
                let again = observe(store, &principal, &label).await?;
                let bad = started_state(&before, &again);
                if !bad.is_empty() {
                    return Err(format!("{label}: unexpected state: {}", bad.join(",")));
                }
            }
        }
        Ok(())
    })
}
