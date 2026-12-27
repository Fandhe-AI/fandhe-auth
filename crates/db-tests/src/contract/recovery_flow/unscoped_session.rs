//! スコープが未保存のセッションでは復旧を完了できないことのケース（`IDLK-16`・`LIFE-29`・`THRT-25`）。
//!
//! 外部ログインの完了の直後の形のセッションを置き、本人のセッションでも拒否が未知のセッションと同じで、
//! 何も変わらないことを見る。`SUITE` には含めない。合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。
//! trait とケースの名前は仮称で、人の確認待ち。

use super::session_condition::rejected_like_unknown;
use super::{
    RecoveryFlowFixture, RecoveryFlowReadBack, RecoveryFlowSeed, RecoveryFlowStore, observe,
    prepare,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{PrincipalId, SessionId, StoreError};
use std::future::Future;

const CASE_UNSCOPED: u8 = 0xCE;
/// スコープの無いセッションの値の番号。
const UNSCOPED_SESSION: u8 = 0xA7;

/// 試験の準備専用（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait RecoveryFlowUnscopedSessionSeed: Send + Sync {
    /// `principal` の有効なセッションを、スコープを保存せずに置く。`session` は完了の入力が指す値。
    fn seed_unscoped_session(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// スコープが未保存のセッションのケース表（仮称。1 件）。
pub fn unscoped_session_cases<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + RecoveryFlowUnscopedSessionSeed,
>() -> Vec<Case<S>> {
    vec![Case {
        id: "IDLK-16/complete-unscoped-session",
        run: unscoped_session::<S>,
    }]
}

fn unscoped_session<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + RecoveryFlowUnscopedSessionSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let label = "unscoped";
        let fx = RecoveryFlowFixture::new(CASE_UNSCOPED, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let session = fx.recovery_session().ok_or("session")?;
        let unscoped = fx.recovery_session_n(UNSCOPED_SESSION).ok_or("session")?;
        let (own, started) = prepare(store, &fx, &session, label).await?;

        store
            .seed_unscoped_session(&principal, &unscoped)
            .await
            .map_err(|_| format!("{label}: unscoped seed failed"))?;
        let before = observe(store, &principal, label).await?;
        if before.active_other_sessions != started.active_other_sessions + 1 {
            return Err(format!("{label}: unscoped session not stored"));
        }

        rejected_like_unknown(store, &fx, &unscoped, label).await?;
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
