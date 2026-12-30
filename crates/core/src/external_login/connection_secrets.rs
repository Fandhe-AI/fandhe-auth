//! 接続の秘密の取得と、得られないときの拒否（仮称。`TASK-722` 3/8。`HOST-5`・`HOST-3`・`HOST-6`）。
//!
//! 役割: 外部ログインの開始・完了で [`SecretProvider`] から秘密を引き、失敗・空・別の接続の秘密は全て拒否する（fail-closed）。
//! 外向きは `BeginError`・`CompleteError` の 1 種類で、保管先の状態は出さない（`THRT-25`・`PLG-32`）。
//!
//! 前提: 期限は組込み先の実装が持つ。解決しない間は `Pending` のままで成功を返さない（`HOST-5` の追記）。
//! 境界: 再試行・キャッシュ・ログを持たない（`DPOL-1`・`HOST-6`）。
//! 回転（`HOST-6`）: 開始と完了のたびに引き直し、完了はその時点の秘密を使う。旧い秘密は持たず、戻さず、開始の値と比べない。
//! 完了は `state` の消費の後に引くので、取得に失敗した流れはやり直しになる（`PLG-3`）。新旧 2 つを同時に受ける形は持たない。
//! 順序: 開始の確かめを通した印 [`BeginSecretsVerified`] が無いと `flow_store::store_flow_state` を呼べない。
//! 名前・形は仮称で人の確認待ち。この module があることは `HOST-5` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "begin goes through `start`, which has no production caller until publication (TODO(TASK-726): #8216); the entry in `complete` has none until #8217"
    )
)]

use core::fmt;

use super::complete_error::CompleteRejectReason;
use super::connection_status::ConnectionActiveVerified;
use super::connection_validate::ValidConnection;
use super::{BeginError, BeginOutcome, BeginRejectReason, CompleteError, ConnectionId};
use crate::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};

/// 秘密を使えない内部の理由。値・文字列を持たず、crate の外に出さない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretRejectReason {
    Missing,
    Unavailable,
    Timeout,
    PermissionDenied,
    /// client secret が空（`HOST-3`）。
    EmptySecret,
    /// 返った接続 ID が要求とバイト列で一致しない（`HOST-25`）。
    ConnectionMismatch,
}

/// 接続の秘密を 1 回だけ引き、使えるものだけを返す。
pub(crate) async fn fetch_connection_secrets(
    provider: &impl SecretProvider,
    conn: &ConnectionId,
) -> Result<ConnectionSecrets, SecretRejectReason> {
    // wildcard を置かない（種別を足したら、ここの見直しを強いる）。
    let secrets = provider
        .connection_secrets(conn)
        .await
        .map_err(|e| match e {
            SecretError::Missing => SecretRejectReason::Missing,
            SecretError::Unavailable => SecretRejectReason::Unavailable,
            SecretError::Timeout => SecretRejectReason::Timeout,
            SecretError::PermissionDenied => SecretRejectReason::PermissionDenied,
        })?;
    if secrets.connection_id().as_str().as_bytes() != conn.as_str().as_bytes() {
        return Err(SecretRejectReason::ConnectionMismatch);
    }
    if secrets.client_secret().expose().is_empty() {
        return Err(SecretRejectReason::EmptySecret);
    }
    Ok(secrets)
}

/// 秘密を使えると確かめた開始の結果を指す印。作る道は [`require_secrets_for_begin`] の成功だけで、複製できない。
/// 秘密の値は持たない（`HOST-6`）。
pub(crate) struct BeginSecretsVerified<'a> {
    outcome: &'a BeginOutcome,
}

impl<'a> BeginSecretsVerified<'a> {
    /// 確かめた開始の結果。
    pub(crate) fn outcome(&self) -> &'a BeginOutcome {
        self.outcome
    }
}

impl fmt::Debug for BeginSecretsVerified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BeginSecretsVerified")
    }
}

/// 開始の事前の確かめ。`Ok` の印を得るまで状態を保存せず、IdP へリダイレクトしない。
/// 得た秘密はここで破棄する（`HOST-6`）。
pub(crate) async fn require_secrets_for_begin<'a>(
    outcome: &'a BeginOutcome,
    provider: &impl SecretProvider,
) -> Result<BeginSecretsVerified<'a>, BeginError> {
    match fetch_connection_secrets(provider, outcome.pinned().connection_id()).await {
        Ok(_) => Ok(BeginSecretsVerified { outcome }),
        Err(_) => Err(BeginError {
            reason: BeginRejectReason::SecretUnavailable,
        }),
    }
}

/// 完了で使う秘密を引く。接続が有効だと確かめた後にだけ呼べる。ID は検査済みの接続から取り、
/// 流れの固定した ID と違えば引かずに拒否する（`PLG-1`）。
pub(crate) async fn secrets_for_complete(
    active: &ConnectionActiveVerified<'_>,
    connection: &ValidConnection,
    provider: &impl SecretProvider,
) -> Result<ConnectionSecrets, CompleteError> {
    if connection.connection_id() != active.flow_state().connection_id() {
        return Err(CompleteError::new(CompleteRejectReason::ConnectionMismatch));
    }
    fetch_connection_secrets(provider, connection.connection_id())
        .await
        .map_err(|_| CompleteError::new(CompleteRejectReason::DependencyUnavailable))
}
