//! `start_recovery` が作った復旧セッションを、通常のスコープの保存で広げられないことのケース（`IDLK-16`・`LIFE-29`・`AUDB-49`）。
//!
//! 準備の口でなく契約の操作が作った行を使う。復旧の印をスコープと別の場所に持つ保存先を見つけるため。
//! 対応表 `SUITE` には含めず、入口の `suite::recovery_flow` で流す。合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。ケースの名前は仮称で、人の確認待ち。

use super::{
    NOW, RecoveryFlowFixture, RecoveryFlowReadBack, RecoveryFlowSeed, RecoveryFlowStore, observe,
    prepare,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Recorded, Rejection, SessionScope, SessionScopeAssignment, SessionStore, StoreError,
};

const CASE_STARTED_SCOPE: u8 = 0x45;

/// 開始が作った復旧セッションのスコープのケース表（仮称。1 件）。
pub fn started_session_scope_cases<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + SessionStore,
>() -> Vec<Case<S>> {
    vec![Case {
        id: "IDLK-16/started-recovery-scope-not-widened",
        run: started_scope::<S>,
    }]
}

fn started_scope<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack + SessionStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let label = "started scope";
        let fx = RecoveryFlowFixture::new(CASE_STARTED_SCOPE, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let session = fx.recovery_session().ok_or("session")?;
        let (own, before) = prepare(store, &fx, &session, label).await?;

        let widen = SessionScopeAssignment::standard(session.clone(), NOW + 1);
        let got = store
            .assign_session_scope(Recorded::new(widen, ChangeKind::Issuance))
            .await;
        if got != Err(StoreError::Rejected(Rejection::AlreadyRegistered)) {
            return Err(format!("{label}: assign not already_registered"));
        }
        match store.session_authentication(&session, NOW + 2).await {
            Ok(Some(a)) if a.scope() == Some(SessionScope::RecoveryPasskeyRegistration) => {}
            _ => return Err(format!("{label}: recovery scope not read back")),
        }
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
