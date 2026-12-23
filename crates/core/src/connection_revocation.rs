//! 接続の無効化に伴う失効の入口（`IDLK-10`・`AUDB-78`・`TASK-754`）。
//!
//! 契約の操作 [`SessionStore::revoke_sessions_by_connection`] の上の薄い入口で、接続の状態は読まず変えない。
//! 外部の状態の変化を見て自動で呼ぶ経路は本体に置かない（`IDLK-11`）。呼ぶ権限の判定は呼び出し側が持つ。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `IDLK-10` を満たしたことにはならない（`ACPT-7`）。

use crate::db_contract::{
    ChangeKind, Recorded, SessionOrigin, SessionOriginRevocation, SessionStore, StoreError,
};
use crate::external_login::ConnectionId;

#[cfg(test)]
pub(crate) mod tests;

/// 失効の失敗。どちらも失効済みと読まない。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionRevokeError {
    /// 対象を組み立てられない（到達しない形を成功にしない）。ストアは呼ばない。
    Target,
    /// ストアの拒否・失敗。再試行しない（`AUDB-28`・`AUDB-30`）。
    Store(StoreError),
}

/// `connection` で確立したセッションを、本人で絞らずに失効させる。
///
/// - 前提: 接続を無効にした状態を確定させた後に呼ぶ。先に呼ぶと、その間に確立したセッションが残る。
/// - 競合: 無効化の前に検査を通った処理が、失効の後にセッションを確立しうる（確かめるのは #5542。未検証）。
/// - 戻り値: 対象が 0 件でも `Ok`。連結の行には触れない（`IDLK-10`）。時刻は引数だけ（`AUDB-16`）。
/// - エラー: 失効が済んだものとして扱わない。
///   [`ConnectionRevokeError::Store`] の「再試行しない」の主語はこの関数。
/// - 呼び出し側の義務: `Err` では「無効化済みだがセッションは生きている」状態が残りうる。`Ok` を得るまで無効化の処理を
///   完了と扱わない（Claude の案で、決定ではない）。
/// - Claude の案（決定ではない）: `Ok` が得られないとき（`Rejected` のときや、呼び直しをまだ認めないいまを含む）は、
///   完了と扱わず、失敗として止めて人に知らせる。
/// - 呼び直し（利用者の 2026-12-22 の答え。#5541 のコメントに記録）: この失効も失効だけの再実行の対象だが、2 回呼んでも
///   結果が同じことを契約と試験で確かめてから当てる。まだ当てないので、いまは呼び直しを認めた扱いにしない。
///   答えは成否不明（[`StoreError::Unknown`]）についてのもので、要求 ID の無い他の操作を再試行しない決まりは変わらない。
///   先例は RFC 7009 の 2.2.1。
/// - Claude の読み（決定ではない）: [`StoreError::Retryable`] の扱いも、当てるときに `Unknown` と同じにする。
/// - 残り: 上の確かめと、契約の doc（`StoreError`・`SessionStore`）への反映。
/// - 系譜の資格情報を同じ単位で失効させるのは契約の実装側の義務（`AUDB-78`）。
pub(crate) async fn revoke_established_by_connection<S: SessionStore>(
    store: &S,
    connection: ConnectionId,
    at_ms: i64,
) -> Result<(), ConnectionRevokeError> {
    let target =
        SessionOriginRevocation::new(SessionOrigin::ExternalLogin(connection), None, at_ms)
            .ok_or(ConnectionRevokeError::Target)?;
    store
        .revoke_sessions_by_connection(Recorded::new(target, ChangeKind::Revocation))
        .await
        .map_err(ConnectionRevokeError::Store)
}
