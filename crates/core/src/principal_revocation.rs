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
/// 登録を含めるのは、契約の doc では厳しい側の仮置き。
///
/// 決定（利用者の 2026-12-22 の答え。#5541 のコメントに記録）: 停止と同時に自社 API Key も失効させる。本人単位の失効に含め、
/// 同じ 1 回の操作で全部失効させる。停止を解いた後はキーの発行し直しが要る。未実装（`TASK-767`・`TASK-267`）で、
/// いまの契約の操作は API Key（`ApiKeyStore`）に及ばず、停止した本人のキーが受理され続ける可能性がある。
///
/// - 前提: 本人を停止した状態を確定させた後に呼ぶ。先に呼ぶと、その間に確立したセッションが残る。
/// - 前提: 管理者の停止の操作は先に人の承認の関門（`AdminOperation::Suspend`。`HAPR-20`・`LIFE-49`）を通す。
///   運用者の運用コマンド（`LIFE-49`）の経路が通す関門は未定（経路はまだ無い。決める人は利用者）。
/// - 競合: 停止の前に検査を通った処理が、失効の後にセッションを確立しうる（確かめるのは #5542。未検証）。
/// - 戻り値: 対象が 0 件でも `Ok`。系列の失効と通知は同じ 1 操作（`AUDB-62`）。時刻は引数だけ（`AUDB-16`）。
/// - エラー: 失効済みと扱わない。この関数は再試行しない（`AUDB-28`・`AUDB-30`）。
///   未知の本人の `Rejected` は外向きに区別しない（`THRT-25`）。
/// - `Err` のとき: 「停止済みだがセッションは生きている」状態が残りうる。
/// - 呼び出し側の義務（利用者の 2026-12-22 の答え。#5541 のコメントに記録）: `Ok` を得るまで停止の処理を完了と扱わずに
///   呼び直す。この関数の中では自動で繰り返さない。呼び直しを認めるのは失効だけで、答えは成否不明
///   （[`StoreError::Unknown`]）についてのもの。要求 ID の無い他の操作を再試行しない決まりは変わらない。
///   先例は RFC 7009 の 2.2.1。
/// - `Rejected` は契約の結果としての拒否で、呼び直さない（`AUDB-30`）。
/// - Claude の案（決定ではない）: `Ok` が得られないとき（`Rejected` を含む）は、完了と扱わず、失敗として止めて人に知らせる。
/// - Claude の読み（決定ではない）: [`StoreError::Retryable`] も同じく呼び直してよい。
/// - 残り: 契約の doc（`StoreError`・`RevocationStore`）への反映。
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
