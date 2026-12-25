//! 本人が passkey を削除する操作の判定の入口（`SESS-33`・`SESS-38`・`PKEY-26`・`TASK-234`）。
//!
//! 再認証の鮮度を確かめてから、契約の失効と通知の 1 操作を呼ぶ。確認で拒否した要求は保存先に書かない。
//! 再認証をしていなくても、ログインの `auth_time` が窓の内なら通る（`SESS-40`・検討中）。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`・`CSRF-2`）。
//! 最後の 1 つの削除の拒否（`PKEY-28`・`AUDB-66`）が無いので、`TASK-614` の前に本番の経路へつながない。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `SESS-33`・`SESS-38`・`PKEY-26` を満たしたことにはならない（`ACPT-7`）。

use std::time::Duration;

// TODO(TASK-236): 共通の鮮度の関門ができたら置き換える。
use crate::api_key::session_gate::{GateRefusal, check_recent_auth, resolve_session};
use crate::db_contract::{
    ChangeKind, CredentialId, CredentialRevocation, PresentedSession, Recorded, RevocationStore,
    SessionStore, StoreError,
};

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
    /// 未知・失効・期限切れ・復旧・スコープ未保存（区別しない）。
    SessionInvalid,
    /// 鮮度の起点が未来、または経過が窓以上。
    ReauthRequired,
    /// 窓の設定の誤り。再認証では直らない。
    WindowInvalid,
    /// 確認の照会の失敗。削除は始めていない。
    SessionStore(StoreError),
    /// 契約の操作の失敗。`Unknown` は反映済みかもしれず、削除済みとも未削除とも扱わない。
    Delete(StoreError),
}

// 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
fn refused(refusal: GateRefusal) -> PasskeyDeleteError {
    match refusal {
        GateRefusal::SessionInvalid | GateRefusal::HostDenied(_) => {
            PasskeyDeleteError::SessionInvalid
        }
        GateRefusal::SessionStore(e) => PasskeyDeleteError::SessionStore(e),
        GateRefusal::ReauthRequired => PasskeyDeleteError::ReauthRequired,
        GateRefusal::WindowInvalid => PasskeyDeleteError::WindowInvalid,
    }
}

/// 再認証を確かめてから、本人の passkey を失効させ、通知を記録する。
///
/// - 前提: CSRF の検査は呼び出し側。持ち主の照合は契約の操作が行う（他の本人と未知の credential は区別しない）。
/// - セッション: 操作中を含む本人の全セッションが失効する。拒否ではセッションを失効させない（`SESS-45`）。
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
    let holder = resolve_session(sessions, presented, now_ms)
        .await
        .map_err(refused)?;
    check_recent_auth(&holder, now_ms, window).map_err(refused)?;
    // TODO(TASK-614): 最後の 1 つの拒否は契約の側で原子的に行う。一覧の件数を読んで判定しない。
    // TODO(TASK-234): 操作中のセッションを残す形（`SESS-34`）は #1511。
    let target = CredentialRevocation::new(holder.into_principal(), credential_id, None, now_ms);
    revocations
        .revoke_credential_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await
        .map_err(PasskeyDeleteError::Delete)
}
