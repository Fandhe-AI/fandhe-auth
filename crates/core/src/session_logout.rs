//! 本人のログアウトの判定の入口（`SESS-27`・`SESS-31`・`AUDB-62`・`TASK-230`）。
//!
//! 操作中の認証セッションを対象に、契約の操作 [`RevocationStore::revoke_session_with_notice`] を呼ぶ薄い入口。
//! 通知の記録を約束しない `SessionStore` の失効の操作は使わない。
//! HTTP は受けず、CSRF の検査・認証 Cookie の消去・応答は持たない。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `SESS-27` を満たしたことにはならない（`ACPT-7`）。

use crate::db_contract::{
    AuthenticatedSession, ChangeKind, Recorded, RevocationStore, SessionRevocation, StoreError,
};

#[cfg(test)]
mod tests;

/// `current` の認証セッションを失効させ、通知を記録する。
///
/// - 前提: `current` は同じ要求の `SessionStore::authenticate_session` の戻り値。利用者の入力から組み立てた値を渡さない
///   （認可も持ち主の照合もせず、型でも縛れない）。
/// - 時刻は引数の `at_ms` だけで扱う（`AUDB-16`）。
/// - エラー: `Err` はログアウト済みと扱わない。この関数は再試行しない（`AUDB-28`・`AUDB-30`）。
pub(crate) async fn revoke_current_session<S: RevocationStore>(
    store: &S,
    current: &AuthenticatedSession,
    at_ms: i64,
) -> Result<(), StoreError> {
    let target = SessionRevocation::new(current.session().clone(), at_ms);
    store
        .revoke_session_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await
}
