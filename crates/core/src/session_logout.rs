//! 本人のログアウトの判定の入口（`SESS-27`・`SESS-28`・`SESS-31`・`AUDB-62`・`TASK-230`）。
//!
//! 操作中の認証セッションを対象に、契約の操作 [`RevocationStore::revoke_session_with_notice`] を呼ぶ薄い入口。
//! 通知の記録を約束しない `SessionStore` の失効の操作は使わない。
//! 操作中を残して本人の他の全セッションを失効させる入口は [`revoke_other_sessions`]（`SESS-28`）。
//! 識別子で指した本人の 1 件を失効させる入口は [`revoke_own_session`]（`SESS-29`）。
//! 失効は再認証の関門を通さない。`SESS-38` の 5 つの操作に入っておらず、`SESS-29` も再認証を求めないため。
//! 認証 Cookie の消去は指示（[`ClearSessionCookie`]）だけを返し、消去の値の組み立てと応答は持たない。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は入口の前に `csrf_gate` の `decide` を当て、`Allow` の要求だけを通す。
//! `NotChecked`（`rejection_status` は `None`）は通過を意味しないので通さない（`CSRF-1`・`CSRF-2`・`CSRF-4`）。
//! 別 origin の拒否の確認は `TASK-524` が持つ（`docs/records/task-230-logout.md`）。経路名は固定せず、個別失効は組込み先の設定を
//! `OwnRevokeRoute` で受ける（送信先は未定で、確定は `TASK-35`）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `SESS-27`〜`SESS-29` を満たしたことにはならない（`ACPT-7`）。

use crate::db_contract::{
    AuthenticatedSession, ChangeKind, OwnSessionRevocation, OwnSessionRevoked,
    PrincipalSessionsRevocation, Recorded, RevocationStore, SessionHandle, SessionRevocation,
    SessionScope, SessionStore, StoreError,
};
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::rejection::ReauthGateRejection;

mod own_revoke_route;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod old_value_tests;

#[cfg(test)]
mod revoke_others_tests;

#[cfg(test)]
mod revoke_own_tests;

/// 認証 Cookie を消去せよという呼び出し側への指示（`SESS-27`）。失効が成立したときだけ得られる。
///
/// 消去の値の組み立ては `session_cookie`、応答に付ける実行は組込み先。
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ClearSessionCookie(());

/// `current` の認証セッションを失効させ、通知を記録する。
///
/// - 前提: `current` は同じ要求の `SessionStore::authenticate_session` の戻り値。利用者の入力から組み立てた値を渡さない
///   （認可も持ち主の照合もせず、型でも縛れない）。
/// - 時刻は引数の `at_ms` だけで扱う（`AUDB-16`）。
/// - エラー: `Err` はログアウト済みと扱わず、消去を指示しない。この関数は再試行しない（`AUDB-28`・`AUDB-30`）。
/// - 未決（決める人は利用者）: 拒否（`StoreError::Rejected`）を「すでにログアウト済み」と読むか。暫定は指示しない。
pub(crate) async fn revoke_current_session<S: RevocationStore>(
    store: &S,
    current: &AuthenticatedSession,
    at_ms: i64,
) -> Result<ClearSessionCookie, StoreError> {
    let target = SessionRevocation::new(current.session().clone(), at_ms);
    store
        .revoke_session_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await?;
    Ok(ClearSessionCookie(()))
}

/// 他の全セッションの失効の失敗。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevokeOthersError {
    /// 操作中のセッションが有効でない、またはスコープが未保存（区別しない）。何も失効させていない。
    Invalid,
    /// 有効な復旧セッション。この操作は行えず、セッションは有効なまま（`LIFE-29`）。何も失効させていない。
    RecoverySession,
    /// 保存先の失敗。失効済みと扱わない。`Store(StoreError::Rejected(_))` は、操作中のセッションの無操作の期限切れ
    /// （`SESS-19`）・絶対期限切れ・通常でないスコープ（`SESS-28`）か未知の本人で、何も失効させていない。呼び出し側はログインし直させる。
    Store(StoreError),
}

impl RevokeOthersError {
    /// セッションを理由とする拒否の外向きの種類（`LIFE-29`・`IRUI-15`）。
    ///
    /// `None` はセッションの拒否の種類を持たないことで、成功を意味しない。
    pub(crate) fn session_rejection(self) -> Option<ReauthGateRejection> {
        match self {
            Self::Invalid => Some(ReauthGateRefusal::SessionInvalid.fold()),
            Self::RecoverySession => Some(ReauthGateRefusal::RecoverySession.fold()),
            Self::Store(_) => None,
        }
    }
}

/// `current` を残して、本人の他の全認証セッションを失効させ、通知を記録する（`SESS-28`）。
///
/// - 前提: `current` は同じ要求の `authenticate_session` の戻り値で、本人と残すセッションはここからだけ取る。CSRF の検査は呼び出し側。
/// - スコープ: 通常のスコープだけを通す（`LIFE-29`）。照会と失効の間に `current` が失効すると、本人の全セッションが失効する（安全側）。
/// - エラー: `Err` は失効済みと扱わない。再試行しない（`AUDB-28`・`AUDB-30`）。時刻は `at_ms` だけで扱う（`AUDB-16`）。
pub(crate) async fn revoke_other_sessions<S: SessionStore, R: RevocationStore>(
    sessions: &S,
    revocations: &R,
    current: &AuthenticatedSession,
    at_ms: i64,
) -> Result<(), RevokeOthersError> {
    let authentication = sessions
        .session_authentication(current.session(), at_ms)
        .await
        .map_err(RevokeOthersError::Store)?;
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    match authentication.and_then(|a| a.scope()) {
        Some(SessionScope::Standard) => {}
        Some(SessionScope::RecoveryPasskeyRegistration) => {
            return Err(RevokeOthersError::RecoverySession);
        }
        None => return Err(RevokeOthersError::Invalid),
    }
    let target = PrincipalSessionsRevocation::new(
        current.principal().clone(),
        Some(current.session().clone()),
        at_ms,
    );
    revocations
        .revoke_principal_sessions_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await
        .map_err(RevokeOthersError::Store)
}

/// 本人のセッション 1 件の失効の失敗。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevokeOwnSessionError {
    /// 操作中のセッションが有効でない、またはスコープが未保存（区別しない）。何も失効させていない。
    Invalid,
    /// 有効な復旧セッション。この操作は行えず、セッションは有効なまま（`LIFE-29`）。何も失効させていない。
    RecoverySession,
    /// 保存先が拒否した。対象の未知・他の本人・失効済みと、失効の時点で操作中のセッションが有効でないことを区別しない
    /// （`THRT-25`）。この呼び出しは何も失効させていない。
    Refused,
    /// 保存先の失敗（未対応の保存先を含む）。失効済みと扱わない。
    Store(StoreError),
}

impl RevokeOwnSessionError {
    /// セッションを理由とする拒否の外向きの種類（`LIFE-29`・`IRUI-15`）。
    ///
    /// `None` はセッションの拒否の種類を持たないことで、成功を意味しない。
    pub(crate) fn session_rejection(self) -> Option<ReauthGateRejection> {
        match self {
            Self::Invalid => Some(ReauthGateRefusal::SessionInvalid.fold()),
            Self::RecoverySession => Some(ReauthGateRefusal::RecoverySession.fold()),
            Self::Refused | Self::Store(_) => None,
        }
    }
}

/// `handle` が指す、本人の認証セッション 1 件を失効させ、通知を記録する（`SESS-29`）。
///
/// - 前提: `current` は同じ要求の認証結果で、本人はここからだけ取る。`handle` は利用者の入力でよい。CSRF の検査は呼び出し側。
/// - スコープ: 通常のスコープだけを通す（`LIFE-29`）。ここでの確認は早い拒否で、本人と識別子の一致と、`current` が
///   有効な通常のセッションであることは、保存先が失効と同じ操作の中で確かめる。
/// - エラー: `Err` は失効済みと扱わない。再試行しない（`AUDB-28`・`AUDB-30`）。時刻は `at_ms` だけで扱う（`AUDB-16`）。
/// - `Refused` は対象が有効である証拠ではない（先の呼び出しが反映済みのこともある）。`Unknown` の後は一覧で確かめる。
/// - 戻り値: 操作中のセッションを指したときだけ Cookie の消去の指示（`LGUI-22`）。ほかの行は `None`。
pub(crate) async fn revoke_own_session<S: SessionStore, R: RevocationStore>(
    sessions: &S,
    revocations: &R,
    current: &AuthenticatedSession,
    handle: SessionHandle,
    at_ms: i64,
) -> Result<Option<ClearSessionCookie>, RevokeOwnSessionError> {
    let authentication = sessions
        .session_authentication(current.session(), at_ms)
        .await
        .map_err(RevokeOwnSessionError::Store)?;
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    match authentication.and_then(|a| a.scope()) {
        Some(SessionScope::Standard) => {}
        Some(SessionScope::RecoveryPasskeyRegistration) => {
            return Err(RevokeOwnSessionError::RecoverySession);
        }
        None => return Err(RevokeOwnSessionError::Invalid),
    }
    let target = OwnSessionRevocation::new(
        current.principal().clone(),
        handle,
        current.session().clone(),
        at_ms,
    );
    match revocations
        .revoke_own_session_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await
    {
        Ok(OwnSessionRevoked::Current) => Ok(Some(ClearSessionCookie(()))),
        Ok(OwnSessionRevoked::Other) => Ok(None),
        Err(StoreError::Rejected(_)) => Err(RevokeOwnSessionError::Refused),
        Err(e) => Err(RevokeOwnSessionError::Store(e)),
    }
}
