//! 発行・失効の前に、有効な本人のセッションと最近の認証を確かめる門（`AMTH-24`。`TASK-768` 4/6）。
//!
//! 本人性の証拠は提示されたセッションと `SessionStore` の 2 つの読み取りだけ。呼び出し側が作った
//! `AuthenticatedSession`・`ApiKeyPrincipal` は受けない（`AMTH-23`）。結果はキャッシュしない（`SESS-9`）。
//! 窓は `auth_time` からの経過で測り、端（経過 = 窓）は拒否する（`SESS-13`・`SESS-39`）。
//! 復旧セッションと、スコープが未保存のセッションは通さない（`LIFE-29`・`AUDB-49`）。
//! 理由は監査にだけ使い、外向きは 1 種類（`THRT-25`）。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::fmt;
use std::time::Duration;

use crate::db_contract::{PresentedSession, PrincipalId, SessionScope, SessionStore, StoreError};
use crate::host_authorizer::AdminDenyReason;

/// 門を通った本人。作れるのは `resolve_session` だけで、`Clone`・`Default`・`Display`・変換を持たない。
pub(crate) struct SessionHolder {
    principal: PrincipalId,
    auth_time_ms: i64,
}

impl SessionHolder {
    pub(crate) fn into_principal(self) -> PrincipalId {
        self.principal
    }

    pub(super) fn principal(&self) -> &PrincipalId {
        &self.principal
    }
}

// AAUD-42・SECR-23: 本人の内部 ID を出さない固定の文字列。
impl fmt::Debug for SessionHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHolder(..)")
    }
}

/// 門の拒否の内部の理由。外向きには出さず、監査の理由コードにだけ使う。
#[derive(Debug, Clone, Copy)]
pub(crate) enum GateRefusal {
    SessionInvalid,
    SessionStore(StoreError),
    ReauthRequired,
    WindowInvalid,
    /// 組込み先の認可の拒否（`HOST-14`・`HOST-15`）。分類は監査にだけ使う。
    HostDenied(AdminDenyReason),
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
) -> Result<SessionHolder, GateRefusal> {
    let session = sessions
        .authenticate_session(presented, now_ms)
        .await
        .map_err(GateRefusal::SessionStore)?
        .ok_or(GateRefusal::SessionInvalid)?;
    let auth = sessions
        .session_authentication(session.session(), now_ms)
        .await
        .map_err(GateRefusal::SessionStore)?
        .ok_or(GateRefusal::SessionInvalid)?;
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    match auth.scope() {
        Some(SessionScope::Standard) => {}
        None | Some(SessionScope::RecoveryPasskeyRegistration) => {
            return Err(GateRefusal::SessionInvalid);
        }
    }
    Ok(SessionHolder {
        principal: session.principal().clone(),
        auth_time_ms: auth.auth_time_ms(),
    })
}

/// `auth_time` からの経過が窓の内かを確かめる。
/// - 前提: `window` は組込み先が設定で渡す既存の再認証の窓。未設定・0・桁あふれは拒否
/// - 窓の上限（緩める側）は判定しない。値と出所は未決
///
/// # Errors
///
/// 窓が不正、`auth_time` が未来、経過が窓以上。
// TODO(TASK-236): 共通の鮮度の関門ができたら置き換える。
// TODO(TASK-237): 窓の設定の型・上限ができたら受け方を合わせる。
pub(crate) fn check_recent_auth(
    holder: &SessionHolder,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<(), GateRefusal> {
    let window = window.ok_or(GateRefusal::WindowInvalid)?;
    // 切り捨ては窓が短くなる側。
    let window_ms = i64::try_from(window.as_millis()).map_err(|_| GateRefusal::WindowInvalid)?;
    if window_ms == 0 {
        return Err(GateRefusal::WindowInvalid);
    }
    let elapsed = now_ms
        .checked_sub(holder.auth_time_ms)
        .ok_or(GateRefusal::ReauthRequired)?;
    if elapsed < 0 || elapsed >= window_ms {
        return Err(GateRefusal::ReauthRequired);
    }
    Ok(())
}
