//! 接続の状態の検査（仮称。TASK-746 4/6。`PLG-40`・`IDLK-10`）。開始と完了の入口が使う。
//!
//! 役割: 消費・結び付け・接続と目的の照合を通した流れについて、固定した接続が今も有効かを組込み先の口から読み直す。
//! 無効・未登録・口の失敗は全て拒否する（fail-closed）。通ったときだけ印 [`ConnectionActiveVerified`] を返す。
//!
//! 開始の側は `read_connection_active` で同じ読み取りと分類を使う（印は返さない）。以下は完了の側の話である。
//!
//! 前提: 接続・目的の照合の印 [`CompletionTargetVerified`] を受け取り、順序を型で強制する。状態は呼ばれた時点の接続の設定から読む。本体は値を保持せず、開始で取った値を使わない（`PLG-40`・R6）。
//! 引く ID は固定した接続だけで、コールバックの入力から選び直さない（`PLG-1`）。
//! 外向きは `CompleteError` の 1 種類で、無効の分類は内部の理由にだけ残す（`PLG-32`・`THRT-25`）。
//! 限界: 無効化と完了の競合（`PLG-40` (2)）の確認は `connection_race_tests`（5/6）。無効化の操作・既存セッションの失効は組込み先。
//! この module があることは `PLG-40` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by `start` and `complete`, which have no production caller until #8217"
    )
)]

use core::fmt;

use super::complete_error::CompleteRejectReason;
use super::completion_target::CompletionTargetVerified;
use super::{CompleteError, ConnectionId, RestoredFlow};

/// 接続の状態。閉じた列挙で、`bool` への変換と `Default` を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionStatus {
    Enabled,
    Disabled,
}

/// 口が返す 1 件。接続 ID を持たせ、本体がバイト列の完全一致で確かめる（前方一致・大小文字無視の実装を弾く）。
pub(crate) struct ConnectionStatusEntry {
    connection_id: ConnectionId,
    status: ConnectionStatus,
}

impl ConnectionStatusEntry {
    pub(crate) fn new(connection_id: ConnectionId, status: ConnectionStatus) -> Self {
        Self {
            connection_id,
            status,
        }
    }
}

/// 口の失敗。理由も値も運ばない。
pub(crate) struct ConnectionStatusUnavailable;

impl fmt::Debug for ConnectionStatusUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionStatusUnavailable")
    }
}

/// 接続の状態を読む口。組込み先が実装する。既定の実装は置かない（`HOST-23`）。
///
/// 呼ばれた時点の接続の設定から読む。保持・キャッシュせず、開始で取った値を返してはならない。
/// 引けなければ `Ok(None)`、読めなければ `Err`。値をログに出さない。
pub(crate) trait ConnectionStatusLookup: Send + Sync {
    fn status(
        &self,
        id: &ConnectionId,
    ) -> Result<Option<ConnectionStatusEntry>, ConnectionStatusUnavailable>;
}

/// 接続が有効だと確かめた印。作る道は [`verify_connection_active`] の成功だけで、複製できない。
/// 秘密の取得（`connection_secrets`）・検証の印（`VerificationScope`）・根拠の照合（`evidence_match`）はこの印を要求する。
// TODO(TASK-752): 本人や連結の作成へ進む処理ができたら、この印か照合の印を要求させる。
pub(crate) struct ConnectionActiveVerified<'a> {
    flow_state: &'a RestoredFlow,
}

impl<'a> ConnectionActiveVerified<'a> {
    /// 確かめた流れ。
    pub(crate) fn flow_state(&self) -> &'a RestoredFlow {
        self.flow_state
    }
}

impl fmt::Debug for ConnectionActiveVerified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionActiveVerified")
    }
}

/// 有効と確かめられなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectionInactive {
    /// 口が引けない・返した ID が一致しない。
    Unknown,
    Disabled,
    /// 口の失敗。
    Unavailable,
}

/// `id` の接続が今も有効かを読む。開始と完了で同じ判定を使う。印は作らない。
pub(super) fn read_connection_active(
    id: &ConnectionId,
    connections: &dyn ConnectionStatusLookup,
) -> Result<(), ConnectionInactive> {
    match connections.status(id) {
        Err(ConnectionStatusUnavailable) => Err(ConnectionInactive::Unavailable),
        Ok(None) => Err(ConnectionInactive::Unknown),
        Ok(Some(e)) if e.connection_id.as_str().as_bytes() != id.as_str().as_bytes() => {
            Err(ConnectionInactive::Unknown)
        }
        Ok(Some(e)) => match e.status {
            ConnectionStatus::Enabled => Ok(()),
            ConnectionStatus::Disabled => Err(ConnectionInactive::Disabled),
        },
    }
}

/// 固定した接続が今も有効かを完了の時点で読み直す（`PLG-40`）。
/// 未登録・ID の不一致は `ConnectionUnknown`、無効は `ConnectionDisabled`、口の失敗は `DependencyUnavailable`。
pub(crate) fn verify_connection_active<'a>(
    verified: &CompletionTargetVerified<'a>,
    connections: &dyn ConnectionStatusLookup,
) -> Result<ConnectionActiveVerified<'a>, CompleteError> {
    let state = verified.flow_state();
    read_connection_active(state.connection_id(), connections).map_err(|e| {
        CompleteError::new(match e {
            ConnectionInactive::Unknown => CompleteRejectReason::ConnectionUnknown,
            ConnectionInactive::Disabled => CompleteRejectReason::ConnectionDisabled,
            ConnectionInactive::Unavailable => CompleteRejectReason::DependencyUnavailable,
        })
    })?;
    Ok(ConnectionActiveVerified { flow_state: state })
}
