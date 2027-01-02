//! 本人が復旧コードを発行し直す操作の入口（`SESS-38`・`LIFE-28`・`AUDB-49`。`TASK-236` 4/8）。最初の発行も同じ操作。
//!
//! 再認証の鮮度の共通の関門を通してから、契約の再発行の 1 操作を呼ぶ。関門の拒否では保存先に触れない。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`）。
//! コードは `recovery_code_issue` で中で生成し、呼び出し側は値も本数も渡せない。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use std::time::Duration;

use crate::db_contract::{
    ChangeKind, PresentedSession, Recorded, RecoveryCodeReissue, RecoveryCodeStore, SessionStore,
    StoreError,
};
use crate::ports::{Rng, RngError};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::reauth_gate::{ReauthGateRefusal, require_fresh};
use crate::recovery_code_issue::{IssuedRecoveryCodes, generate_recovery_codes};

#[cfg(test)]
mod tests;

/// 拒否の内部の分類。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryCodeReissueError {
    /// 関門の拒否。専用のエラーは [`ReauthGateRefusal::fold`] で得る（`SESS-45`）。
    Gate(ReauthGateRefusal),
    /// 乱数の失敗。保存先は呼んでいない（`HOST-2`）。
    Random(RngError),
    /// 生成した組の識別部が重複する。保存先は呼んでいない。
    InvalidCodes,
    /// 契約の操作の失敗。`Unknown` は反映済みかもしれず、成功と読まない（`AUDB-28`）。
    Reissue(StoreError),
}

impl RecoveryCodeReissueError {
    /// 関門と条件つきの再発行の拒否の外向きの種類。ほかは `None`（`THRT-25`）。
    pub(crate) fn session_rejection(self) -> Option<ReauthGateRejection> {
        match self {
            Self::Gate(refusal) => Some(refusal.fold()),
            Self::Reissue(error) => ReauthGateRejection::of_acting_write(error),
            Self::Random(_) | Self::InvalidCodes => None,
        }
    }
}

/// 再認証を確かめてから、本人の復旧コードを置き換える。
///
/// - 前提: CSRF の検査は呼び出し側。本人は引数で受けず、提示されたセッションからだけ取る。
/// - 前提: `now_ms` は呼ぶ直前に時計の口（`HOST-1`）から取り直す。古い値は再認証の窓を緩める（`AUDB-16`）。
/// - 戻り値: 保存に成功したときだけ平文の組。始まっている本人の復旧セッションは同じ操作で失効する。
/// - 保存先は書き込みの中で操作中のセッションの条件を確かめる。`Reissue(Rejected(AlreadyConsumed))` は書き込みの時点で
///   条件を満たさなかったことを表し、平文は捨て、再試行も再認証の促しもしない（`SESS-38`・`AUDB-2`）。
/// - エラー: `Err` は発行済みと扱わず平文を捨てる。再試行しない（`AUDB-30`）。拒否でセッションは失効させない（`SESS-45`）。
///   `Unknown` は反映済みかもしれず、本人は発行し直す（`AUDB-28`）。
pub(crate) async fn reissue_recovery_codes_with_session<S, R>(
    sessions: &S,
    store: &R,
    presented: &PresentedSession,
    rng: &dyn Rng,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<IssuedRecoveryCodes, RecoveryCodeReissueError>
where
    S: SessionStore,
    R: RecoveryCodeStore,
{
    let holder = require_fresh(sessions, presented, now_ms, window)
        .await
        .map_err(RecoveryCodeReissueError::Gate)?;
    let (codes, issued) = generate_recovery_codes(rng)
        .map_err(RecoveryCodeReissueError::Random)?
        .into_parts();
    let reissue = RecoveryCodeReissue::new(holder.into_acting_session(), codes)
        .ok_or(RecoveryCodeReissueError::InvalidCodes)?;
    store
        .reissue_recovery_codes(
            Recorded::new(reissue, ChangeKind::Revocation).with_kind(ChangeKind::Issuance),
        )
        .await
        .map_err(RecoveryCodeReissueError::Reissue)?;
    Ok(issued)
}
