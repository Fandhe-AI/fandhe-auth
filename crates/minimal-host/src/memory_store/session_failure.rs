//! 認証セッションの契約の操作を失敗させる切り替え（試験専用。`LIB-7`）。
//!
//! 失敗にしか倒せない（拒否や成功に変える値・環境変数・feature は持たない。`DPOL-28`・`DPOL-30`〜`32`）。
//! 名前は仮称で、人の確認待ち（`ACPT-7`）。

use std::collections::HashMap;

use fandhe_auth_core::db_contract::StoreError;

use super::MemoryStore;

/// 失敗させる操作（`SessionStore` の全操作と、通知つきの 1 件の失効 2 種）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionOperation {
    /// `insert_session`
    InsertSession,
    /// `rotate_session_with_notice`
    RotateSessionWithNotice,
    /// `renew_session_value`
    RenewSessionValue,
    /// `authenticate_session`
    AuthenticateSession,
    /// `touch_session`
    TouchSession,
    /// `revoke_session`
    RevokeSession,
    /// `revoke_sessions_by_connection`
    RevokeSessionsByConnection,
    /// `record_session_reauthentication`
    RecordSessionReauthentication,
    /// `session_authentication`
    SessionAuthentication,
    /// `assign_session_scope`
    AssignSessionScope,
    /// `list_principal_sessions`
    ListPrincipalSessions,
    /// `RevocationStore::revoke_session_with_notice`
    RevokeSessionWithNotice,
    /// `RevocationStore::revoke_own_session_with_notice`
    RevokeOwnSessionWithNotice,
}

/// 失敗のさせ方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStoreFailure {
    /// 何も書かず `StoreError::Retryable`。
    Retryable,
    /// 何も書かず `StoreError::Unknown`。
    Unknown,
    /// 操作は実行して応答だけ失う。操作の結果によらず `StoreError::Unknown`（`AUDB-28`）。
    UnknownAfterCommit,
}

pub(super) type Failures = HashMap<SessionOperation, SessionStoreFailure>;

impl MemoryStore {
    /// `operation` を解除まで失敗させる（契約の操作ではない）。
    pub fn fail_session_operation(
        &self,
        operation: SessionOperation,
        failure: SessionStoreFailure,
    ) {
        // 毒されたロックでは全ての操作が `Unknown` になるので、書けなくても成功には倒れない。
        if let Ok(mut failures) = self.session_failures.lock() {
            failures.insert(operation, failure);
        }
    }

    /// 全ての切り替えを解除する（契約の操作ではない）。
    pub fn clear_session_failures(&self) {
        if let Ok(mut failures) = self.session_failures.lock() {
            failures.clear();
        }
    }

    /// 切り替えを見てから `run` を実行する。`run` の間は切り替えのロックを持たない。
    pub(super) fn guarded<T>(
        &self,
        operation: SessionOperation,
        run: impl FnOnce() -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let failure = self
            .session_failures
            .lock()
            .map_err(|_| StoreError::Unknown)?
            .get(&operation)
            .copied();
        match failure {
            None => run(),
            Some(SessionStoreFailure::Retryable) => Err(StoreError::Retryable),
            Some(SessionStoreFailure::Unknown) => Err(StoreError::Unknown),
            Some(SessionStoreFailure::UnknownAfterCommit) => {
                // 応答を失う形なので、結果は捨てる。
                drop(run());
                Err(StoreError::Unknown)
            }
        }
    }
}
