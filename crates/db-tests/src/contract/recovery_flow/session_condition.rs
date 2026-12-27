//! 完了に使える復旧セッションの条件のケース（`AUDB-54`・`LIFE-24`・`LIFE-29`・`THRT-25`）。
//!
//! 別の本人の復旧セッションと、復旧用でないスコープのセッションでは完了できず、何も変わらない。
//! 拒否の種類は固定せず、未知のセッションの拒否と区別できないことを見る。
//! 合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。名前は仮称で、人の確認待ち。

use super::{
    RecoveryFlowFixture, RecoveryFlowReadBack, RecoveryFlowSeed, RecoveryFlowStore, observe,
    prepare, prepare_with,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{Recorded, RecoveryCompletion, SessionId, StoreError};

const CASE_OTHER_PRINCIPAL: u8 = 0xCB;
const CASE_NOT_RECOVERY: u8 = 0xCC;
/// どこにも置かない復旧セッションの値の番号。
const UNKNOWN_SESSION: u8 = 0xA4;

/// 復旧セッションの条件のケース表（仮称）。[0] 別の本人の復旧セッション、[1] 復旧用でないセッション。
pub fn session_condition_cases<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-54/complete-other-principal-session",
            run: other_principal_session::<S>,
        },
        Case {
            id: "AUDB-54/complete-non-recovery-session",
            run: non_recovery_session::<S>,
        },
    ]
}

/// `session` での完了が、未知のセッションと同じ拒否になること。何も変えないことは呼び出し側が見る。
pub(super) async fn rejected_like_unknown<S: RecoveryFlowStore>(
    store: &S,
    fx: &RecoveryFlowFixture,
    session: &SessionId,
    label: &str,
) -> Result<(), String> {
    let got = complete(store, fx, session).await?;
    let unknown_session = fx.recovery_session_n(UNKNOWN_SESSION).ok_or("session")?;
    let unknown = complete(store, fx, &unknown_session).await?;
    if !matches!(unknown, Err(StoreError::Rejected(_))) {
        return Err(format!("{label}: unknown session not rejected"));
    }
    if got.is_ok() {
        return Err(format!("{label}: accepted"));
    }
    if got != unknown {
        return Err(format!("{label}: rejection differs from unknown session"));
    }
    Ok(())
}

async fn complete<S: RecoveryFlowStore>(
    store: &S,
    fx: &RecoveryFlowFixture,
    session: &SessionId,
) -> Result<Result<(), StoreError>, String> {
    let input: Recorded<RecoveryCompletion> = fx.completion(session).ok_or("complete input")?;
    Ok(store.complete_recovery(input).await)
}

/// 本人 A の新しい passkey を、本人 B の復旧セッションで登録できないこと。
fn other_principal_session<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let label = "other principal";
        let a = RecoveryFlowFixture::new(CASE_OTHER_PRINCIPAL, 0, 0);
        let b = RecoveryFlowFixture::new(CASE_OTHER_PRINCIPAL, 1, 0);
        let pa = a.principal().ok_or("principal")?;
        let pb = b.principal().ok_or("principal")?;
        let sa = a.recovery_session().ok_or("session")?;
        let sb = b.recovery_session().ok_or("session")?;
        let (complete_a, _) = prepare(store, &a, &sa, label).await?;
        let (complete_b, _) = prepare(store, &b, &sb, label).await?;
        // 通知・記録の件数は表全体なので、両方の準備の後に控える。
        let before_a = observe(store, &pa, label).await?;
        let before_b = observe(store, &pb, label).await?;

        rejected_like_unknown(store, &a, &sb, label).await?;
        if observe(store, &pa, label).await? != before_a
            || observe(store, &pb, label).await? != before_b
        {
            return Err(format!("{label}: state_changed"));
        }

        store
            .complete_recovery(complete_a)
            .await
            .map_err(|_| format!("{label}: own session failed"))?;
        store
            .complete_recovery(complete_b)
            .await
            .map_err(|_| format!("{label}: own session failed"))?;
        Ok(())
    })
}

/// 本人の有効な通常のセッションでは完了できないこと。
fn non_recovery_session<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let label = "non recovery";
        let fx = RecoveryFlowFixture::new(CASE_NOT_RECOVERY, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let session = fx.recovery_session().ok_or("session")?;
        let plan = fx.plan().ok_or("plan")?;
        // `plan` の値は呼ぶたびに変わるので、置く前に控える。
        let other = plan.other_session.clone();
        let (own, before) = prepare_with(store, &fx, plan, &session, label).await?;
        if before.active_other_sessions != 1 {
            return Err(format!("{label}: other session not stored"));
        }

        rejected_like_unknown(store, &fx, &other, label).await?;
        if observe(store, &principal, label).await? != before {
            return Err(format!("{label}: state_changed"));
        }

        store
            .complete_recovery(own)
            .await
            .map_err(|_| format!("{label}: own session failed"))?;
        Ok(())
    })
}
