//! 復旧のスコープの行を置く、試験の準備専用の口（IDLK-16・LIFE-29）。名前は仮称で人の確認待ち。
//!
//! `SessionStore::assign_session_scope` は通常のスコープだけを保存するので、ケースの準備はこの口で行う。

use fandhe_auth_core::db_contract::{SessionId, SessionScope, SessionStore, StoreError};
use std::future::Future;

/// 試験の準備専用（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait SessionRecoveryScopeSeed: Send + Sync {
    /// スコープが未保存で未失効の行 1 件を復旧のスコープにする。該当の行が無ければ `Err`。変更の記録は書かない。
    ///
    /// 置く行は `RecoveryFlowStore::start_recovery` が作る復旧セッションと同じ保存の形にする。
    fn seed_recovery_scope(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 口を呼んで読み返す。何もしない口が、スコープ未保存の拒否で合格にならないため（AUDB-6）。
pub(crate) async fn seed_recovery_scope<S: SessionStore + SessionRecoveryScopeSeed>(
    store: &S,
    session: &SessionId,
    now_ms: i64,
) -> Result<(), String> {
    store
        .seed_recovery_scope(session)
        .await
        .map_err(|_| "setup: recovery scope seed not ok".to_owned())?;
    match store.session_authentication(session, now_ms).await {
        Ok(Some(a)) if a.scope() == Some(SessionScope::RecoveryPasskeyRegistration) => Ok(()),
        _ => Err("setup: recovery scope not stored".to_owned()),
    }
}
