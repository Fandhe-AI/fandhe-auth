//! 確立した認証セッションから自社トークンの `auth_time` を決める判定（仮称。TASK-733 6/8）。
//!
//! 役割: 行の認証時刻があればそれを使う（`SESS-13`・`CLM-19`）。外部ログインで能動的な認証が無ければ、
//! 確立の時刻で代える（`PLG-17`）。この代えは暫定で、決定ではない（`docs/records/task-733-authn-strength.md`）。
//! 代えた値は再認証の鮮度の起点に使わない。行にも書かない（`IDLK-24`）。
//! 書かないことは、判定が行を受け取らない型で保つ（試験は置かない）。
//! 誤りの型は理由が同じなので、`acr` の [`AcrUndecided`] を使う。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。I/O・時刻・乱数・ログを持たない。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no token issuance path calls this yet (TASK-282); only tests call these"
    )
)]

use super::session_acr::AcrUndecided;
use crate::access_claims::ClaimsBuildError;
use crate::db_contract::{SessionAuthentication, SessionOrigin, SessionRecord, SessionScope};

// TODO(TASK-282): 発行への結線はこの型を使って足す。
// TODO(TASK-733): 外部ログインのセッションの値は利用者の決定待ち。追跡は #8018。

/// セッションを確立した時刻（UTC ミリ秒）。行の作成時刻からだけ作れる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionEstablishedAt(i64);

impl SessionEstablishedAt {
    /// 作成時刻は、確立の時に `Clock::now` が返した値を呼び出し元が行に入れたものである前提。
    pub(crate) fn of_record(record: &SessionRecord) -> Self {
        Self(record.created_at_ms())
    }
}

/// `auth_time` の値（UTC ミリ秒）と、その出所。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAuthTime {
    /// 最後の能動的な認証の時刻。
    ActiveAuthentication(i64),
    /// 能動的な認証が無く、確立の時刻で代えた値。鮮度の起点ではない。
    Establishment(i64),
}

/// セッションの確立の手段と認証の記録から `auth_time` を決める。`Err` のときは発行しない。
///
/// - 前提: `authentication` と `established_at` は同じセッションのもの（型では保証しない）
/// - 前提: `origin` は呼び出し元が明示して渡す（`decide_session_acr` と同じ）
/// - エラー: スコープが未保存、または外部ログインの通常のセッション以外で認証時刻が無い
pub(crate) fn decide_session_auth_time(
    origin: &SessionOrigin,
    authentication: &SessionAuthentication,
    established_at: SessionEstablishedAt,
) -> Result<SessionAuthTime, AcrUndecided> {
    let scope = authentication.scope().ok_or(AcrUndecided::ScopeMissing)?;
    if let Some(at_ms) = authentication.auth_time_ms() {
        return Ok(SessionAuthTime::ActiveAuthentication(at_ms));
    }
    match (origin, scope) {
        (SessionOrigin::ExternalLogin(_), SessionScope::Standard) => {
            Ok(SessionAuthTime::Establishment(established_at.0))
        }
        (SessionOrigin::ExternalLogin(_), SessionScope::RecoveryPasskeyRegistration)
        | (
            SessionOrigin::OtherMethod,
            SessionScope::Standard | SessionScope::RecoveryPasskeyRegistration,
        ) => Err(AcrUndecided::NoActiveAuthentication),
    }
}

impl SessionAuthTime {
    /// クレームに載せる秒。秒未満は切り捨て、実際より新しい時刻にしない。
    ///
    /// - エラー: 時刻が負
    pub(crate) fn claim_value(self) -> Result<u64, ClaimsBuildError> {
        let (Self::ActiveAuthentication(at_ms) | Self::Establishment(at_ms)) = self;
        let at_ms = u64::try_from(at_ms).map_err(|_| ClaimsBuildError)?;
        Ok(at_ms / 1000)
    }
}
