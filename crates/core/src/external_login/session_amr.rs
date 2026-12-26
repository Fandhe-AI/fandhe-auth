//! 確立した認証セッションから自社トークンの `amr` を決める判定（仮称。TASK-733 5/8）。
//!
//! 役割: 本体が確かめた認証手段だけから `amr` を決め、外部の値を受ける引数を持たない（`PLG-17`）。
//! 判定は `session_acr` の結果から導き、`acr` と食い違わせない。passkey の UV は固定の値、復旧は載せない（`CLM-23`・`CLM-37`）。
//! 外部ログインで確立したセッションの値は未決のため「決められない」を返す。これは暫定で、決定ではない
//! （`docs/records/task-733-authn-strength.md`）。
//! 誤りの型は理由が同じなので、`acr` の [`AcrUndecided`] をそのまま使う。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。I/O・時刻・乱数・ログを持たない。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no token issuance path calls this yet (TASK-733, call site not assigned); only tests call these"
    )
)]

use super::session_acr::{AcrUndecided, SessionAcr, decide_session_acr};
use crate::db_contract::{SessionAuthentication, SessionOrigin};

// TODO(TASK-342): `amr` の発行規則の全体と、発行への結線はこの型を使って足す。
// TODO(TASK-733): 外部ログインのセッションの値は利用者の決定待ち。追跡は #8018。

const PASSKEY_UV_AMR: [&str; 2] = ["pop", "mfa"];

/// 発行してよい `amr` の扱い。閉じた集合で、任意の文字列を持てない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAmr {
    PasskeyUv,
    /// 復旧セッション。クレームを載せない。
    Omitted,
}

/// セッションの確立の手段と認証の記録から `amr` を決める。`Err` のときは発行しない。
///
/// `origin` の扱いは `decide_session_acr` と同じ（呼び出し元が明示して渡す）。
pub(crate) fn decide_session_amr(
    origin: &SessionOrigin,
    authentication: &SessionAuthentication,
) -> Result<SessionAmr, AcrUndecided> {
    match decide_session_acr(origin, authentication)? {
        SessionAcr::PasskeyUv => Ok(SessionAmr::PasskeyUv),
        SessionAcr::Recovery => Ok(SessionAmr::Omitted),
    }
}

impl SessionAmr {
    /// クレームに載せる値。`None` はクレームを載せない（空の配列では表さない）。
    pub(crate) fn claim_values(self) -> Option<&'static [&'static str]> {
        match self {
            Self::PasskeyUv => Some(&PASSKEY_UV_AMR),
            Self::Omitted => None,
        }
    }
}
