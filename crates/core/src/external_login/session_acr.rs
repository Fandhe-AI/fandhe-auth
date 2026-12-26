//! 確立した認証セッションから自社トークンの `acr` を決める判定（仮称。TASK-733 4/8）。
//!
//! 役割: 本体が確かめた認証手段だけから `acr` を決め、外部の値を受ける引数を持たない（`PLG-17`）。
//! 発行する値は 2 つに限る（`CLM-21`）。復旧セッションは再認証の後も `recovery` のままにする（`CLM-37`）。
//! 外部ログインで確立したセッションの値は未決のため「決められない」を返す。これは暫定で、決定ではない
//! （`docs/records/task-733-authn-strength.md`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。I/O・時刻・乱数・ログを持たない。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no token issuance path calls this yet (TASK-733, call site not assigned); only tests call these"
    )
)]

use crate::access_claims::ClaimsBuildError;
use crate::db_contract::{SessionAuthentication, SessionOrigin, SessionScope};

// TODO(TASK-341): 発行規則と値の形の検査はこの型を使って足す。
// TODO(TASK-733): 外部ログインのセッションの値は利用者の決定待ち。呼び出しを足す作業の受け先は未定。追跡は #8018。

const PASSKEY_UV_PATH: &str = "/acr/passkey-uv";
const RECOVERY_PATH: &str = "/acr/recovery";

/// 発行してよい `acr` の種類（`CLM-21`）。閉じた集合で、任意の文字列を持てない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAcr {
    PasskeyUv,
    Recovery,
}

/// `acr` を決められない理由。値を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcrUndecided {
    /// 外部ログインで確立した。値が未決。
    ExternalLogin,
    /// スコープが未保存（`AUDB-49`）。
    ScopeMissing,
    /// passkey の UV を伴う認証の記録が無い。
    NoActiveAuthentication,
}

/// セッションの確立の手段と認証の記録から `acr` を決める。`Err` のときは発行しない。
///
/// `origin` は呼び出し元が明示して渡す。認証時刻の有無から推測しない
/// （外部ログインの後の再認証でも認証時刻は入る）。
pub(crate) fn decide_session_acr(
    origin: &SessionOrigin,
    authentication: &SessionAuthentication,
) -> Result<SessionAcr, AcrUndecided> {
    match origin {
        SessionOrigin::ExternalLogin(_) => return Err(AcrUndecided::ExternalLogin),
        SessionOrigin::OtherMethod => {}
    }
    match authentication.scope() {
        None => Err(AcrUndecided::ScopeMissing),
        Some(SessionScope::RecoveryPasskeyRegistration) => Ok(SessionAcr::Recovery),
        // 認証時刻が入るのは passkey の UV を伴う認証だけ（`SessionAuthentication` の契約）。
        Some(SessionScope::Standard) => match authentication.auth_time_ms() {
            Some(_) => Ok(SessionAcr::PasskeyUv),
            None => Err(AcrUndecided::NoActiveAuthentication),
        },
    }
}

impl SessionAcr {
    /// `<iss>` に固定の末尾を続けた文字列。
    ///
    /// - エラー: `iss` が空、または `/` で終わる（補正しない）
    pub(crate) fn claim_value(self, iss: &str) -> Result<String, ClaimsBuildError> {
        if iss.is_empty() || iss.ends_with('/') {
            return Err(ClaimsBuildError);
        }
        let path = match self {
            Self::PasskeyUv => PASSKEY_UV_PATH,
            Self::Recovery => RECOVERY_PATH,
        };
        Ok(format!("{iss}{path}"))
    }
}
