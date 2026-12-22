//! 本人の停止に伴う失効の入口（`IDLK-11`・`AUDB-47`・`TASK-754`）。
//!
//! 契約の操作 [`RevocationStore::revoke_principal_with_notice`] の上の薄い入口で、本人の状態は読まず変えない。
//! 外部の状態の変化を見て自動で呼ぶ経路は本体に置かない（`IDLK-11`）。権限と承認の判定は呼び出し側が持つ。
//! 停止した本人の新しいログインの拒否は含まない（TODO(TASK-267)）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `IDLK-11` を満たしたことにはならない（`ACPT-7`）。

use crate::db_contract::{
    ChangeKind, PrincipalId, PrincipalRevocation, Recorded, RevocationStore, StoreError,
};

#[cfg(test)]
mod tests;

/// `principal` の認証セッションとエージェントの登録を全て失効させ、通知を記録する。
///
/// - 前提: 本人を停止した状態を確定させた後に呼ぶ。先に呼ぶと、その間に確立したセッションが残る。
/// - 前提: 管理者の停止の操作は先に人の承認の関門（`AdminOperation::Suspend`。`HAPR-20`・`LIFE-49`）を通す。
///   運用者の運用コマンド（`LIFE-49`）の経路が通す関門は未定（経路はまだ無い。決める人は利用者）。
/// - 戻り値: 対象が 0 件でも `Ok`。系列の失効と通知は同じ 1 操作（`AUDB-62`）。時刻は引数だけ（`AUDB-16`）。
/// - エラー: 失効済みと扱わない。再試行しない（`AUDB-28`・`AUDB-30`）。
///   未知の本人の `Rejected` は外向きに区別しない（`THRT-25`）。
pub(crate) async fn revoke_all_of_principal<S: RevocationStore>(
    store: &S,
    principal: PrincipalId,
    at_ms: i64,
) -> Result<(), StoreError> {
    let target = PrincipalRevocation::new(principal, at_ms);
    store
        .revoke_principal_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await
}
