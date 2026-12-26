//! 本人が passkey を削除する操作の判定の入口（`SESS-33`・`SESS-38`・`PKEY-26`・`TASK-234`）。
//!
//! 再認証の鮮度を確かめてから、台帳先行の削除の入口（`ledger_append`）を通す。確認で拒否した要求は台帳にも保存先にも書かない。
//! DB の側では、削除と他セッションの失効はこの 1 操作の原子性に任せ、2 回の呼び出しに分けない（`SESS-33`・`AUDB-47`）。
//! 台帳の再適用は認証手段の印だけでセッションを失効させないので、解けるまで入口を外へつながない。TODO(#7896)
//! 再認証をしていなくても、ログインの `auth_time` が窓の内なら通る（`SESS-40`・検討中）。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`・`CSRF-2`）。
//! 最後の 1 つの削除の拒否（`PKEY-28`・`AUDB-66`）が無いので、`TASK-614` の前に本番の経路へつながない。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `SESS-33`・`SESS-38`・`PKEY-26` を満たしたことにはならない（`ACPT-7`）。

use std::time::Duration;

use crate::db_contract::{
    CredentialId, CredentialStore, LedgerWriterId, PresentedSession, RevocationStore, SessionStore,
    StoreError, TombstoneLedger,
};
use crate::ledger_append::{
    EntranceRefusal, LedgerWrite, LedgerWriteError, remove_credential_ledger_first,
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
    /// 台帳の記録の書き手の ID。
    pub(crate) writer: LedgerWriterId,
}

/// 拒否の内部の分類。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasskeyDeleteError {
    /// 未知・失効・期限切れ・復旧・スコープ未保存（区別しない）。
    SessionInvalid,
    /// 鮮度の起点が無いか未来、または経過が窓以上。
    ReauthRequired,
    /// 窓の設定の誤り。再認証では直らない。
    WindowInvalid,
    /// 確認の照会の失敗。削除は始めていない。
    SessionStore(StoreError),
    /// 台帳の入口の拒否。本人の passkey でない（他の本人と未知は区別しない。`THRT-25`）など。台帳にも書いていない。
    Denied,
    /// 台帳の入口の読み取りの失敗。台帳にも書いていない。
    Read(StoreError),
    /// 台帳へ追記できなかった。DB は更新していない。
    Ledger(StoreError),
    /// 台帳に書けた後の DB の更新の失敗。この時点では削除済みとも未削除とも扱わない。
    ///
    /// 台帳が先行し、再適用（`ORST-10`）は passkey を失効させるだけで、本人のセッションと refresh の系列は
    /// 残る（`SESS-33`）。再適用の後に入口から再試行しても [`Self::Denied`] で、残りの失効に届かない。
    /// 解けるまで入口を外へつながない。TODO(#7896)
    Delete(StoreError),
}

// 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
fn refused(refusal: ReauthGateRefusal) -> PasskeyDeleteError {
    match refusal {
        ReauthGateRefusal::SessionInvalid => PasskeyDeleteError::SessionInvalid,
        ReauthGateRefusal::SessionStore(e) => PasskeyDeleteError::SessionStore(e),
        ReauthGateRefusal::ReauthRequired => PasskeyDeleteError::ReauthRequired,
        ReauthGateRefusal::WindowInvalid => PasskeyDeleteError::WindowInvalid,
    }
}

fn failed(error: LedgerWriteError<EntranceRefusal>) -> PasskeyDeleteError {
    match error {
        LedgerWriteError::Refused(EntranceRefusal::Denied) => PasskeyDeleteError::Denied,
        LedgerWriteError::Refused(EntranceRefusal::Read(e)) => PasskeyDeleteError::Read(e),
        LedgerWriteError::Ledger(e) => PasskeyDeleteError::Ledger(e),
        LedgerWriteError::Update(e) => PasskeyDeleteError::Delete(e),
    }
}

/// 本人の passkey の削除のただ 1 つの入口。再認証を確かめてから、台帳先行で失効させ、通知を記録する。
///
/// - 前提: CSRF の検査は呼び出し側。持ち主の照合は台帳の追記の前に行う（他の本人と未知の credential は区別しない）。
/// - セッション: 操作中を含む本人の全セッションが失効する。拒否ではセッションを失効させない（`SESS-45`）。
/// - エラー: `Err` は削除済みと扱わない。再試行しない（`AUDB-28`・`AUDB-30`）。
pub(crate) async fn delete_passkey_with_session<L, S, C, R>(
    ledger: &L,
    sessions: &S,
    credentials: &C,
    revocations: &R,
    request: PasskeyDeleteRequest<'_>,
) -> Result<(), PasskeyDeleteError>
where
    L: TombstoneLedger,
    S: SessionStore,
    C: CredentialStore,
    R: RevocationStore,
{
    let PasskeyDeleteRequest {
        presented,
        credential_id,
        now_ms,
        window,
        writer,
    } = request;
    let holder = require_fresh(sessions, presented, now_ms, window)
        .await
        .map_err(refused)?;
    // TODO(TASK-614): 最後の 1 つの拒否は契約の側で原子的に行う。一覧の件数を読んで判定しない。
    // TODO(TASK-234): 操作中のセッションを残す形（`SESS-34`）は #1511。
    let write = LedgerWrite {
        ledger,
        at_ms: now_ms,
        writer,
    };
    remove_credential_ledger_first(
        write,
        sessions,
        credentials,
        revocations,
        holder.session(),
        credential_id,
    )
    .await
    .map_err(failed)
}
