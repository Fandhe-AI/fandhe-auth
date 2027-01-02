//! API Key の発行・失効の前の門（`AMTH-24`。`TASK-768` 4/6）。判定は共通の関門（`reauth_gate`）に委ねる。
//!
//! 本人性の証拠は提示されたセッションだけで、呼び出し側が作った `AuthenticatedSession`・`ApiKeyPrincipal` は受けない（`AMTH-23`）。
//! 理由は監査にだけ使い、外向きは 1 種類（`THRT-25`）。

use std::time::Duration;

use crate::db_contract::{PresentedSession, SessionStore, StoreError};
use crate::host_authorizer::AdminDenyReason;
use crate::reauth_gate::{self, ReauthGateRefusal};

pub(crate) use crate::reauth_gate::SessionHolder;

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

impl From<ReauthGateRefusal> for GateRefusal {
    fn from(refusal: ReauthGateRefusal) -> Self {
        // ワイルドカードを置かない。関門の理由が増えたら写し先を決めるまでコンパイルを止める。
        match refusal {
            // API Key は外向き 1 種類と監査の語を保つので、復旧セッションを分けない。
            ReauthGateRefusal::SessionInvalid | ReauthGateRefusal::RecoverySession => {
                Self::SessionInvalid
            }
            ReauthGateRefusal::SessionStore(e) => Self::SessionStore(e),
            ReauthGateRefusal::ReauthRequired => Self::ReauthRequired,
            ReauthGateRefusal::WindowInvalid => Self::WindowInvalid,
        }
    }
}

/// [`reauth_gate::resolve_session`] の拒否を API Key の理由へ写す。
///
/// # Errors
///
/// 委譲先と同じ。
pub(crate) async fn resolve_session<S: SessionStore>(
    sessions: &S,
    presented: &PresentedSession,
    now_ms: i64,
) -> Result<SessionHolder, GateRefusal> {
    Ok(reauth_gate::resolve_session(sessions, presented, now_ms).await?)
}

/// [`reauth_gate::check_recent_auth`] の拒否を API Key の理由へ写す。
///
/// # Errors
///
/// 委譲先と同じ。
pub(crate) fn check_recent_auth(
    holder: &SessionHolder,
    now_ms: i64,
    window: Option<Duration>,
) -> Result<(), GateRefusal> {
    Ok(reauth_gate::check_recent_auth(holder, now_ms, window)?)
}
