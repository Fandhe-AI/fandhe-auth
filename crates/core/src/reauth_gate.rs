//! 重要な操作の入口に置く、再認証の鮮度の共通の関門（`SESS-38`。仮称で、置き場は `LIB-15` が未判定）。
//!
//! 本人性の証拠は提示されたセッションと `SessionStore` の 2 つの読み取りだけ。結果はキャッシュしない（`SESS-9`）。
//! 起点は `auth_time` で、無ければ拒否する。端（経過 = 窓）は拒否する（`SESS-13`・`SESS-39`・`IDLK-24`）。
//! ログインの完了の `auth_time` も再認証と同じく起点に数える（`SESS-40`。検討中）。
//! 復旧セッションと、スコープが未保存のセッションは通さない（`LIFE-29`・`AUDB-49`）。
//! 復旧セッションは、未知・失効と分けた理由で拒否し、[`ReauthGateRefusal::fold`] が 403 の種類にする。
//! API Key の操作は `fold` を通さず、外向き 1 種類のまま（`session_gate` の変換）。
//! 外へ返す種類は [`rejection`] が持つ。
//! 外部 IdP の step-up の検査（`external_login`）と承認の `recently_authenticated`（`TASK-238`）は別の判定。
//! `SESS-38` の 5 操作の入口は `passkey_add`・`passkey_delete`・`recovery_code_reissue`・`contact_change`・`invitation_issue`。

use core::fmt;
use std::time::Duration;

use crate::db_contract::{
    ActingSessionCondition, AuthenticatedSession, PresentedSession, PrincipalId, SessionScope,
    SessionStore, StoreError,
};
use window::ReauthWindow;

/// 有効な通常のセッションの本人。作れるのは [`resolve_session`] だけで、`Clone`・`Default`・`Display`・変換を持たない。
///
/// これだけでは鮮度を確かめていない。重要な操作の前に [`check_recent_auth`] を通す。
/// 照会で得たセッションと、照会に使った時刻も持つ（操作中を残す操作・条件にする操作が使う）。
pub(crate) struct SessionHolder {
    session: AuthenticatedSession,
    checked_at_ms: i64,
    auth_time_ms: Option<i64>,
}

impl SessionHolder {
    pub(crate) fn into_principal(self) -> PrincipalId {
        self.session.into_parts().1
    }

    pub(crate) fn principal(&self) -> &PrincipalId {
        self.session.principal()
    }

    /// 書き込みの条件。時刻は照会に使ったもの。
    ///
    /// 鮮度は確かめていない。重要な操作では [`check_recent_auth`] の後に呼ぶ。
    pub(crate) fn into_acting_session(self) -> ActingSessionCondition {
        ActingSessionCondition::new(self.session, self.checked_at_ms)
    }
}

// AAUD-42・SECR-23: 本人の内部 ID とセッションの ID を出さない固定の文字列。
impl fmt::Debug for SessionHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHolder(..)")
    }
}

/// 関門の拒否の内部の理由。外向きには出さず、呼び出し側が監査の理由へ写す（`THRT-25`）。
///
/// 専用のエラーを返す操作は [`ReauthGateRefusal::fold`] を通す。API Key の発行・失効は通さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReauthGateRefusal {
    SessionInvalid,
    /// 有効な復旧セッション。用途は新しい passkey の登録（復旧の完了）だけ（`LIFE-29`）。
    RecoverySession,
    SessionStore(StoreError),
    ReauthRequired,
    WindowInvalid,
}

/// セッションの有効性とスコープを確かめ、本人を返す。ストアの誤りも拒否で、通さない（`AUDB-28`）。
///
/// # Errors
///
/// 未提示・失効・未知・スコープ未保存・復旧セッション・ストアの誤り。
pub(crate) async fn resolve_session<S: SessionStore>(
    sessions: &S,
    presented: &PresentedSession,
    now_ms: i64,
) -> Result<SessionHolder, ReauthGateRefusal> {
    let session = sessions
        .authenticate_session(presented, now_ms)
        .await
        .map_err(ReauthGateRefusal::SessionStore)?
        .ok_or(ReauthGateRefusal::SessionInvalid)?;
    let auth = sessions
        .session_authentication(session.session(), now_ms)
        .await
        .map_err(ReauthGateRefusal::SessionStore)?
        .ok_or(ReauthGateRefusal::SessionInvalid)?;
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    match auth.scope() {
        Some(SessionScope::Standard) => {}
        None => return Err(ReauthGateRefusal::SessionInvalid),
        Some(SessionScope::RecoveryPasskeyRegistration) => {
            return Err(ReauthGateRefusal::RecoverySession);
        }
    }
    Ok(SessionHolder {
        session,
        checked_at_ms: now_ms,
        auth_time_ms: auth.auth_time_ms(),
    })
}

/// `auth_time` からの経過が窓の内かを確かめる。
/// - 前提: `window` は組込み先が設定で渡す再認証の窓（`AuthConfig::reauth_window`）
/// - 未設定と [`ReauthWindow`] の範囲の外（5 分超・1 ms 未満）は、起点の有無によらず拒否
///
/// # Errors
///
/// 窓が不正（`WindowInvalid`）。起点が無い・未来・経過が窓以上（`ReauthRequired`）。
pub(crate) fn check_recent_auth(
    holder: &SessionHolder,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<(), ReauthGateRefusal> {
    let window = window.ok_or(ReauthGateRefusal::WindowInvalid)?;
    let window_ms = ReauthWindow::new(window)
        .map_err(|_| ReauthGateRefusal::WindowInvalid)?
        .as_millis();
    let auth_time_ms = holder
        .auth_time_ms
        .ok_or(ReauthGateRefusal::ReauthRequired)?;
    let elapsed = now_ms
        .checked_sub(auth_time_ms)
        .ok_or(ReauthGateRefusal::ReauthRequired)?;
    if elapsed < 0 || elapsed >= window_ms {
        return Err(ReauthGateRefusal::ReauthRequired);
    }
    Ok(())
}

/// [`resolve_session`] と [`check_recent_auth`] を順に通す入口。操作の間に他の判定を挟まない呼び出し側が使う。
///
/// # Errors
///
/// 上の 2 つの誤り。
pub(crate) async fn require_fresh<S: SessionStore>(
    sessions: &S,
    presented: &PresentedSession,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<SessionHolder, ReauthGateRefusal> {
    let holder = resolve_session(sessions, presented, now_ms).await?;
    check_recent_auth(&holder, now_ms, window)?;
    Ok(holder)
}

pub(crate) mod rejection;
pub(crate) mod window;

#[cfg(test)]
pub(crate) mod fake_tests;
#[cfg(test)]
mod stale_session_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod window_tests;
