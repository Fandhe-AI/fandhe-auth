//! 接続の秘密の取得と、得られないときの拒否（仮称。`TASK-722` 3/8。`HOST-5`・`HOST-3`・`HOST-6`）。
//!
//! 役割: 外部ログインの開始・完了で [`SecretProvider`] から秘密を引き、失敗・空・別の接続の秘密は全て拒否する（fail-closed）。
//! 外向きは `BeginError`・`CompleteError` の 1 種類で、保管先の状態は出さない（`THRT-25`・`PLG-32`）。
//!
//! 前提: 期限は組込み先の実装が持つ。解決しない間は `Pending` のままで成功を返さない（`HOST-5` の追記）。
//! 境界: 再試行・キャッシュ・ログを持たない（`DPOL-1`・`HOST-6`）。
//! 回転（`HOST-6`）: 開始と完了のたびに引き直し、完了はその時点の秘密を使う。旧い秘密は持たず、戻さず、開始の値と比べない。
//! 完了は `state` の消費の後に引くので、取得に失敗した流れはやり直しになる（`PLG-3`）。新旧 2 つを同時に受ける形は持たない。
//! 限界: 開始の確かめは `flow_store::store_flow_state` の前に呼ぶ約束で、型では縛っていない。
//! 名前・形は仮称で人の確認待ち。この module があることは `HOST-5` を満たしたことを意味しない（`ACPT-7`）。

// TODO(#7168): 完了の入口へ結線する。開始の側は公開の前提（#5294・#5295）が揃うまで呼び出し元が無い。
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the begin and complete entry points land (#5294, #5295, #7168); only tests call these yet"
    )
)]

use super::complete_error::CompleteRejectReason;
use super::connection_status::ConnectionActiveVerified;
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

/// 開始の事前の確かめ。`Ok` を得るまで状態を保存せず、IdP へリダイレクトしない。
/// 得た秘密はここで破棄する（`HOST-6`）。
pub(crate) async fn require_secrets_for_begin(
    outcome: &BeginOutcome,
    provider: &impl SecretProvider,
) -> Result<(), BeginError> {
    match fetch_connection_secrets(provider, outcome.pinned().connection_id()).await {
        Ok(_) => Ok(()),
        Err(_) => Err(BeginError {
            reason: BeginRejectReason::SecretUnavailable,
        }),
    }
}

/// 完了で使う秘密を引く。接続が有効だと確かめた後にだけ呼べ、ID は固定した流れから取る（`PLG-1`）。
pub(crate) async fn secrets_for_complete(
    active: &ConnectionActiveVerified<'_>,
    provider: &impl SecretProvider,
) -> Result<ConnectionSecrets, CompleteError> {
    fetch_connection_secrets(provider, active.flow_state().connection_id())
        .await
        .map_err(|_| CompleteError::new(CompleteRejectReason::DependencyUnavailable))
}
