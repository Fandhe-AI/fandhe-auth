//! 本人が passkey を削除する操作の判定の入口（`SESS-33`・`SESS-38`・`PKEY-26`・`TASK-234`）。
//!
//! 再認証の鮮度を確かめてから、契約の失効と通知の 1 操作を呼ぶ。確認で拒否した要求は保存先に書かない。
//! 削除と他セッションの失効はこの 1 操作の原子性に任せ、2 回の呼び出しに分けない（`SESS-33`・`AUDB-47`）。
//! 操作中のセッションは残す（`SESS-34`・検討中）。残す対象は関門の照会の結果からだけ取る。
//! 再認証をしていなくても、ログインの `auth_time` が窓の内なら通る（`SESS-40`・検討中）。
//! エージェントの登録への影響は `TASK-234` の対象外（`AGCR-41`。追跡は `TASK-437`）。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`・`CSRF-2`）。
//! 最後の 1 つの削除の拒否（`PKEY-28`・`AUDB-66`）が無いので、`TASK-614` の前に本番の経路へつながない。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `SESS-33`・`SESS-38`・`PKEY-26` を満たしたことにはならない（`ACPT-7`）。

use std::time::Duration;

use crate::db_contract::{
    ChangeKind, CredentialId, CredentialRevocation, PresentedSession, Recorded, RevocationStore,
    SessionStore, StoreError,
};
use crate::reauth_gate::{ReauthGateRefusal, require_fresh};

#[cfg(test)]
mod tests;

/// 削除の要求。本人は受けず、提示されたセッションからだけ取る。
pub(crate) struct PasskeyDeleteRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    pub(crate) credential_id: CredentialId,
    /// 判定と書き込みに使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// 拒否の内部の分類。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasskeyDeleteError {
    /// 関門の拒否。削除は始めていない。専用のエラーは [`ReauthGateRefusal::fold`] で得る（`SESS-45`）。
    Gate(ReauthGateRefusal),
    /// 契約の操作の失敗。`Unknown` は反映済みかもしれず、削除済みとも未削除とも扱わない。
    Delete(StoreError),
}

/// 再認証を確かめてから、本人の passkey を失効させ、通知を記録する。
///
/// - 前提: CSRF の検査は呼び出し側。持ち主の照合は契約の操作が行う（他の本人と未知の credential は区別しない）。
/// - セッション: 操作中を残し、本人の他の全セッションが失効する。拒否ではどれも失効させない（`SESS-45`）。
///   照会から書き込みまでに操作中が失効するか値が替わると、残らず全て失効しうる（安全側）。
/// - エラー: `Err` は削除済みと扱わない。再試行しない（`AUDB-28`・`AUDB-30`）。
pub(crate) async fn delete_passkey_with_session<S: SessionStore, R: RevocationStore>(
    sessions: &S,
    revocations: &R,
    request: PasskeyDeleteRequest<'_>,
) -> Result<(), PasskeyDeleteError> {
    let PasskeyDeleteRequest {
        presented,
        credential_id,
        now_ms,
        window,
    } = request;
    let holder = require_fresh(sessions, presented, now_ms, window)
        .await
        .map_err(PasskeyDeleteError::Gate)?;
    // TODO(TASK-614): 最後の 1 つの拒否は契約の側で原子的に行う。一覧の件数を読んで判定しない。
    let (principal, session) = holder.into_principal_and_session();
    let target = CredentialRevocation::new(principal, credential_id, Some(session), now_ms);
    revocations
        .revoke_credential_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await
        .map_err(PasskeyDeleteError::Delete)
}
